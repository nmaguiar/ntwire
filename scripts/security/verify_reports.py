#!/usr/bin/env python3
"""Reject incomplete or mixed-revision report sets before publication."""
import hashlib
import json
from pathlib import Path
import sys

from report import parse


def targets():
    result = {f'image-{name}-linux-{arch}' for name in ('ntwire-client', 'ntwire-server', 'ntwire-relay') for arch in ('amd64', 'arm64')}
    result |= {f'binary-{name}-{os}-{arch}' for name in ('ntwire', 'ntwire-server', 'ntwire-relay', 'ntwire-gui') for os in ('linux', 'windows', 'darwin') for arch in ('amd64', 'arm64') if not (name == 'ntwire-gui' and os == 'darwin' and arch == 'amd64')}
    return result


def verify(directory, commit):
    expected = {name + ext for name in targets() for ext in ('.md', '.svg')}
    actual = {p.name for p in directory.iterdir() if p.is_file()}
    if actual != expected:
        raise ValueError(f'incomplete or unexpected reports: missing={sorted(expected - actual)}, extra={sorted(actual - expected)}')
    for name in targets():
        if f'Source commit: `{commit}`' not in (directory / (name + '.md')).read_text():
            raise ValueError(f'wrong source commit: {name}')
        if '<svg ' not in (directory / (name + '.svg')).read_text():
            raise ValueError(f'invalid badge: {name}')


def verify_release(bundle, tag, commit, records):
    """Check release-only report headers and scanner payloads against live inputs."""

    if set(records) != targets() or sorted(bundle.namelist()) != sorted(t + '.md' for t in targets()):
        raise ValueError('missing, duplicate or unexpected release targets')
    for target, record in records.items():
        data = bundle.read(target + '.md')
        lines = data.decode().splitlines()
        platform = '/'.join(target.rsplit('-', 2)[1:])
        kind = target.split('-', 1)[0]
        scanner = 'Trivy' if kind == 'image' else 'govulncheck (binary mode)'
        if lines[0] != f'# {target} — {platform}' or lines[3:7] != [
                f'- Source commit: `{commit}`', f'- Artifact: `{record["identity"]}`',
                f'- Scanner: {scanner}', f'- Release qualification: `{tag}`']:
            raise ValueError(f'wrong release report identity: {target}')
        raw = '\n'.join(lines[lines.index('```json') + 1:-2])
        parse(kind, raw)
        first, _ = json.JSONDecoder().raw_decode(raw)
        if kind == 'image' and first.get('ArtifactName') != record['identity']:
            raise ValueError(f'wrong Trivy artifact: {target}')
        if kind == 'binary' and first['config'].get('scan_mode') != 'binary':
            raise ValueError(f'wrong govulncheck mode: {target}')
        checksum = hashlib.sha256(data).hexdigest()
        if 'report_sha256' in record and record['report_sha256'] != checksum:
            raise ValueError(f'wrong report hash: {target}')
        record['report_sha256'] = checksum


if __name__ == '__main__':
    verify(Path(sys.argv[1]), sys.argv[2])
