#!/usr/bin/env python3
"""Exercise two local ntwire binary directories with private loopback fixtures."""

import argparse
import base64
import hashlib
import json
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import time
from contextlib import ExitStack
from pathlib import Path


def available_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=4)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def start(stack, args, errors=subprocess.DEVNULL):
    process = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=errors)
    stack.callback(stop, process)
    return process


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(1024):
            self.request.sendall(data)


def provision(directory):
    keys = directory / "keys"
    keys.mkdir()
    key = directory / "client"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], check=True)
    (keys / "client.pub").write_bytes(key.with_suffix(".pub").read_bytes())
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
        "-keyout", directory / "tls.key", "-out", directory / "tls.crt",
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def wait_for_origin(process, address, ca):
    context = ssl.create_default_context(cafile=str(ca))
    for _ in range(120):
        if process.poll() is not None:
            raise RuntimeError(f"server exited during startup ({process.returncode})")
        try:
            with socket.create_connection(address, timeout=0.4) as raw:
                with context.wrap_socket(raw, server_hostname=address[0]):
                    return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("verified TLS origin did not become ready")


def relay_config(stack, root, relay, tls, port):
    agents = available_port()
    name = "home"
    public_key = (root / "keys/client.pub").read_text().strip()
    config = {
        "listen": {"public": f"127.0.0.1:{available_port()}", "agents": f"127.0.0.1:{agents}"},
        "tls": tls,
        "domain": "relay.example",
        "registrations": [{"name": name, "public_key": public_key, "listen": f"127.0.0.1:{port}"}],
    }
    path = root / "relay.yaml"
    path.write_text(json.dumps(config))
    start(stack, [relay / "ntwire-relay", "-config", path])
    der = ssl.PEM_cert_to_DER_cert((root / "tls.crt").read_text())
    fingerprint = base64.b64encode(hashlib.sha256(der).digest()).decode().rstrip("=")
    return {
        "enabled": True, "name": name, "url": f"wss://127.0.0.1:{agents}",
        "fingerprint": "SHA256:" + fingerprint, "identity_file": str(root / "client"),
    }


def exercise(root, server, client, mode, target, relay=None, expect_rejection=False):
    origin, local = available_port(), available_port()
    ca = root / "tls.crt"
    tls = {"cert_file": str(ca), "key_file": str(root / "tls.key")}
    with ExitStack() as stack:
        cfg = {
            "listen": {"https": f"127.0.0.1:{origin}", "wireguard": "127.0.0.1:0"},
            "network": {"tunnel_cidr": "100.91.0.0/24"},
            "tls": tls,
            "auth": {"authorized_keys_dir": str(root / "keys"), "session_ttl": "10m"},
            "tunnels": [{"name": "echo", "target": f"127.0.0.1:{target}", "virtual_port": 17201, "allow": ["*"]}],
        }
        if relay:
            cfg["relay"] = relay_config(stack, root, relay, tls, origin)
        if mode == "required":
            # The upgraded client has a real independent pin in both cases.
            origin_key = root / "origin.key"
            origin_cert = root / "origin.key.crt"
            origin_key.unlink(missing_ok=True)
            origin_cert.unlink(missing_ok=True)
            pin = subprocess.check_output(
                [client / "ntwire-server", "-generate-pq-origin", origin_key], text=True,
            ).strip()
            if not expect_rejection:
                tls.update(origin_key_file=str(origin_key), origin_cert_file=str(origin_cert))
        path = root / "server.yaml"
        path.write_text(json.dumps(cfg))
        srv = start(stack, [server / "ntwire-server", "-config", path])
        wait_for_origin(srv, ("127.0.0.1", origin), ca)
        args = [
            client / "ntwire", "connect", "--ca", ca, "--known-servers", root / "known",
            "--status-file", root / "status", "--no-browser", "--websocket",
            "-i", root / "client", "--port", f"echo={local}",
        ]
        if mode:
            args += ["--post-quantum", mode]
        if mode == "required":
            args += ["--origin-pin", pin]
        args.append(f"https://127.0.0.1:{origin}")
        cli = start(stack, args, subprocess.PIPE)
        stack.callback(cli.stderr.close)
        if expect_rejection:
            _, err = cli.communicate(timeout=10)
            if cli.returncode == 0 or (b"404" not in err and b"websocket" not in err.lower()):
                raise RuntimeError("required mode failed to reject the legacy server as expected")
            return
        payload = b"ntwire mixed-version echo"
        for _ in range(120):
            if cli.poll() is not None:
                raise RuntimeError(f"client exited before echo ({cli.returncode})")
            try:
                with socket.create_connection(("127.0.0.1", local), timeout=0.2) as sock:
                    sock.settimeout(4)
                    sock.sendall(payload)
                    with sock.makefile("rb") as stream:
                        if stream.read(len(payload)) == payload:
                            return
            except OSError:
                time.sleep(0.05)
        raise RuntimeError("application echo timed out")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path, help="directory with the three unchanged binaries")
    parser.add_argument("candidate", type=Path, help="directory with the three upgraded binaries")
    args = parser.parse_args()
    old, new = args.baseline.resolve(), args.candidate.resolve()
    cases = [
        ("new client, legacy server", old, new, "auto", None, False),
        ("required client, legacy server", old, new, "required", None, True),
        ("legacy client, new server", new, old, None, None, False),
        ("upgraded pair", new, new, "auto", None, False),
        ("new relay, legacy server", old, new, "auto", new, False),
        ("legacy relay, new server", new, new, "required", old, False),
    ]
    with tempfile.TemporaryDirectory(prefix="ntwire-interop-") as directory:
        root = Path(directory)
        provision(root)
        with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Echo) as echo:
            worker = threading.Thread(target=echo.serve_forever)
            worker.start()
            try:
                for label, server, client, mode, relay, reject in cases:
                    exercise(root, server, client, mode, echo.server_address[1], relay, reject)
                    print(f"PASS {label}", flush=True)
            finally:
                echo.shutdown()
                worker.join()


if __name__ == "__main__":
    main()
