"""Qualify staged release bytes and independently reconstruct their identities."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import stat
import subprocess
import tarfile
import tempfile
import zipfile

from report import render
from verify_reports import targets, verify_release

ARCHES = ('amd64', 'arm64')
PRODUCTS = ('ntwire-server', 'ntwire-client', 'ntwire-relay')
PROVENANCE = 'release-provenance.json'
REPORTS = 'release-reports.zip'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def archive_names(tag):
    for target in sorted(targets()):
        if not target.startswith('binary-'):
            continue
        product, system, arch = target[len('binary-'):].rsplit('-', 2)
        native = product == 'ntwire-gui' and system == 'darwin'
        version = tag if native else tag[1:]
        ext = 'zip' if native or system == 'windows' else 'tar.gz'
        member = product + ('.exe' if system == 'windows' else '')
        if native:
            member = 'ntwire-gui.app/Contents/MacOS/ntwire-gui'
        yield target, f'{product}_{version}_{system}_{arch}.{ext}', member


def executable(path, member):
    # Never unpack archive-controlled paths into the workspace.
    if path.suffix == '.zip':
        with zipfile.ZipFile(path) as archive:
            entry, = [e for e in archive.infolist() if e.filename == member]
            if stat.S_IFMT(entry.external_attr >> 16) not in (0, stat.S_IFREG):
                raise ValueError(f'not a regular file: {member}')
            return archive.read(entry)
    with tarfile.open(path, 'r:gz') as archive:
        entry, = [e for e in archive if e.name == member]
        if not entry.isfile():
            raise ValueError(f'not a regular file: {member}')
        return archive.extractfile(entry).read()


def binaries(directory, tag, scan=None):
    sums = {}
    for line in (directory / 'checksums.txt').read_text().splitlines():
        match = re.fullmatch(r'([a-f0-9]{64}) [ *](\S+)', line)
        if not match or match[2] in sums:
            raise ValueError(f'invalid or duplicate checksum: {line}')
        sums[match[2]] = match[1]
    expected = {name for _, name, _ in archive_names(tag)}
    actual = {p.name for p in directory.iterdir()
              if p.name.endswith(('.zip', '.tar.gz')) and p.name != REPORTS}
    if set(sums) != expected or actual != expected:
        raise ValueError('incomplete or unexpected release archives/checksums')
    records = {}
    for target, name, member in archive_names(tag):
        path = directory / name
        if sha(path.read_bytes()) != sums[name]:
            raise ValueError(f'checksum mismatch: {name}')
        data = executable(path, member)
        if not data:
            raise ValueError(f'empty executable: {member}')
        record = dict(archive=name, archive_sha256=sums[name], member=member,
                      identity='sha256:' + sha(data))
        records[target] = record
        if scan:
            scan(target, record, data)
    return records


def digest(value):
    if not re.fullmatch(r'sha256:[a-f0-9]{64}', value):
        raise ValueError(f'invalid digest: {value}')
    return value


def inspect(ref):
    raw = subprocess.check_output(['docker', 'buildx', 'imagetools', 'inspect', ref,
                                   '--format', '{{json .Manifest}}'])
    index = json.loads(raw)
    platforms = {}
    for descriptor in index['manifests']:
        platform = descriptor['platform']
        if platform.get('os') == 'unknown' and platform.get('architecture') == 'unknown':
            continue  # BuildKit attestations
        arch = platform['architecture']
        if platform['os'] != 'linux' or arch not in ARCHES or arch in platforms:
            raise ValueError(f'unexpected or duplicate platform: {ref}')
        platforms[arch] = digest(descriptor['digest'])
    if set(platforms) != set(ARCHES) or len(set(platforms.values())) != 2:
        raise ValueError(f'missing distinct linux/amd64 and linux/arm64 manifests: {ref}')
    return dict(index=digest(index['digest']), platforms=platforms)


def images(tag, owner, builds=None):
    indexes, records = {}, {}
    for product in PRODUCTS:
        hub = f'docker.io/nmaguiar/{product}'
        ghcr = f'ghcr.io/{owner.lower()}/{product}'
        for repo in (hub, ghcr):
            indexes[repo] = inspect(f'{repo}:{tag[1:]}')
        # Both tags are outputs of one multi-tag Buildx push. A divergent
        # registry is not another authorized build and must not be qualified.
        if indexes[hub] != indexes[ghcr]:
            raise ValueError(f'registry mismatch: {product}')
        if builds:
            built = digest((builds / product).read_text().strip())
            if indexes[hub]['index'] != built or inspect(f'{hub}@{built}') != indexes[hub]:
                raise ValueError(f'changed build digest or platforms: {product}')
        for arch, child in indexes[hub]['platforms'].items():
            records[f'image-{product}-linux-{arch}'] = dict(
                identity=f'{hub}@{child}', registries=[hub, ghcr], index=indexes[hub]['index'])
    return indexes, records


def scan_target(directory, tag, commit, target, record, data=None):
    platform = '/'.join(target.rsplit('-', 2)[1:])
    if data is not None:
        path = directory / 'artifact'
        path.write_bytes(data)
        raw = subprocess.check_output(['govulncheck', '-mode', 'binary', '-format', 'json', path])
        kind = 'binary'
    else:
        raw = subprocess.check_output([
            'docker', 'run', '--rm', '-v', 'ntwire-trivy:/root/.cache/trivy',
            'aquasec/trivy:0.76.1', 'image', '--image-src', 'remote', '--platform',
            platform, '--scanners', 'vuln', '--format', 'json', record['identity']])
        kind = 'image'
    render(kind, raw.decode(), target, platform, record['identity'], commit, directory, tag)


def evidence(directory, tag, commit, owner, builds=None):
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)

        def scan(target, record, data=None):
            scan_target(work, tag, commit, target, record, data)

        indexes, containers = images(tag, owner, builds)
        records = binaries(directory, tag, scan if builds else None)
        records.update(containers)
        reports = directory / REPORTS
        if builds:
            for target, record in containers.items():
                scan(target, record)
            with zipfile.ZipFile(reports, 'x', zipfile.ZIP_DEFLATED) as bundle:
                for target in sorted(records):
                    bundle.write(work / (target + '.md'), target + '.md')
        with zipfile.ZipFile(reports) as bundle:
            verify_release(bundle, tag, commit, records)
    chart = f'ntwire-{tag[1:]}.tgz'
    return dict(schema='ntwire-release-v1', tag=tag, commit=commit, images=indexes,
                targets=records, files={name: sha((directory / name).read_bytes())
                                       for name in ('checksums.txt', REPORTS, chart)})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('directory', type=Path)
    parser.add_argument('tag')
    parser.add_argument('commit')
    parser.add_argument('owner')
    parser.add_argument('--builds', type=Path, help='qualify using Buildx output digests')
    args = parser.parse_args()
    if not re.fullmatch(r'v[0-9][0-9A-Za-z.+-]*', args.tag) or not re.fullmatch('[a-f0-9]{40}', args.commit):
        parser.error('invalid release identity')
    result = evidence(**vars(args))
    path = args.directory / PROVENANCE
    if args.builds:
        path.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    elif json.loads(path.read_bytes()) != result:
        raise ValueError('release provenance mismatch')
    else:
        for repo, image in result['images'].items():
            print(repo, image['index'])


if __name__ == '__main__':
    main()
