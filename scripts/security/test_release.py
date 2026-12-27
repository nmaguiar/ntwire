import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import release
from verify_reports import verify_release

TAG = 'v1.2.3'
COMMIT = 'a' * 40
INDEX = 'sha256:' + '1'.zfill(64)
CHILDREN = ['sha256:' + str(n).zfill(64) for n in (3, 4)]
NATIVE = 'binary-ntwire-gui-darwin-arm64'


def manifest():
    return dict(digest=INDEX, manifests=[
        dict(platform=dict(os='linux', architecture=arch), digest=digest)
        for arch, digest in zip(('amd64', 'arm64'), CHILDREN)
    ])


def write_archive(path, member, data):
    if path.suffix == '.zip':
        with zipfile.ZipFile(path, 'w') as archive:
            archive.writestr(member, data)
    else:
        with tarfile.open(path, 'w:gz') as archive:
            entry = tarfile.TarInfo(member)
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))


def scanner(command):
    if command[0] == 'govulncheck':
        assert command[1:-1] == ['-mode', 'binary', '-format', 'json']
        return b'{"config":{"protocol_version":"v1.0.0","scan_mode":"binary"}}'
    if command[1] == 'buildx':
        return json.dumps(manifest()).encode()
    assert command[:2] == ['docker', 'run'] and '@sha256:' in command[-1]
    return json.dumps(dict(SchemaVersion=2, ArtifactName=command[-1], Results=[])).encode()


def fixture(directory):
    builds = directory / 'builds'
    builds.mkdir()
    for product in release.PRODUCTS:
        (builds / product).write_text(INDEX)
    (directory / 'ntwire-1.2.3.tgz').write_bytes(b'chart')
    with (directory / 'checksums.txt').open('w') as sums:
        for target, name, member in release.archive_names(TAG):
            path = directory / name
            write_archive(path, member, target.encode())
            print(release.sha(path.read_bytes()), name, sep='  ', file=sums)
    with patch('subprocess.check_output', side_effect=scanner) as calls:
        result = release.evidence(directory, TAG, COMMIT, 'example', builds)
    (directory / release.PROVENANCE).write_text(json.dumps(result))
    return result, [call.args[0] for call in calls.call_args_list]


class ReleaseTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.result, self.calls = fixture(self.directory)
        self.records = self.result['targets']

    def verify(self):
        with patch.object(sys, 'argv', ['release.py', str(self.directory), TAG, COMMIT, 'example']), \
                patch('subprocess.check_output', side_effect=scanner), patch('builtins.print'):
            release.main()

    def test_scans_and_verifies_all_distributed_targets(self):
        self.verify()
        self.assertEqual(len(self.records), 29)
        self.assertEqual(sum(cmd[0] == 'govulncheck' for cmd in self.calls), 23)
        trivy = [cmd for cmd in self.calls if cmd[1] == 'run']
        self.assertEqual(len(trivy), 6)
        self.assertEqual({cmd[-1] for cmd in trivy},
                         {f'docker.io/nmaguiar/{p}@{d}' for p in release.PRODUCTS for d in CHILDREN})
        native = self.records[NATIVE]
        self.assertEqual(native['archive'], 'ntwire-gui_v1.2.3_darwin_arm64.zip')
        self.assertEqual(native['member'], 'ntwire-gui.app/Contents/MacOS/ntwire-gui')
        for target, record in self.records.items():
            if target.startswith('binary-'):
                self.assertEqual(record['identity'], 'sha256:' + release.sha(target.encode()))

    def test_changed_archive_even_with_updated_checksums(self):
        native = self.records[NATIVE]
        path = self.directory / native['archive']
        for data in (NATIVE.encode(), b'new executable'):
            write_archive(path, native['member'], data)
            with zipfile.ZipFile(path, 'a') as archive:
                archive.writestr('metadata', b'changed')
            with self.assertRaisesRegex(ValueError, 'checksum mismatch'):
                self.verify()
            sums = self.directory / 'checksums.txt'
            new = release.sha(path.read_bytes())
            sums.write_text(sums.read_text().replace(native['archive_sha256'], new))
            native['archive_sha256'] = new
            with self.assertRaises(ValueError):
                self.verify()

    def test_registry_and_build_identity(self):
        for change in ('index', 'child', 'missing', 'duplicate', 'both moved'):
            with self.subTest(change=change):
                other = manifest()
                if change == 'missing':
                    other['manifests'].pop()
                elif change == 'duplicate':
                    other['manifests'] *= 2
                elif change == 'child':
                    other['manifests'][0]['digest'] = INDEX
                else:
                    other['digest'] = CHILDREN[0]
                first = other if change == 'both moved' else manifest()
                with patch('subprocess.check_output', side_effect=[json.dumps(first), json.dumps(other)]), \
                        self.assertRaises(ValueError):
                    release.images(TAG, 'example', self.directory / 'builds')

    def test_missing_stale_or_substituted_provenance(self):
        path = self.directory / release.PROVENANCE
        path.unlink()
        with self.assertRaises(FileNotFoundError):
            self.verify()
        for field in ('tag', 'commit', 'targets', 'images', 'files'):
            with self.subTest(field=field), self.assertRaises(ValueError):
                path.write_text(json.dumps({**self.result, field: 'stale'}))
                self.verify()
        for target in (NATIVE, 'image-ntwire-client-linux-arm64'):
            for field in ('identity', 'report_sha256'):
                changed = json.loads(json.dumps(self.result))
                changed['targets'][target][field] = 'substitute'
                path.write_text(json.dumps(changed))
                with self.assertRaises(ValueError):
                    self.verify()

    def test_reject_daily_missing_and_wrong_reports(self):
        with zipfile.ZipFile(self.directory / release.REPORTS) as archive:
            reports = {name: archive.read(name) for name in archive.namelist()}
        for name, old in [(NATIVE + '.md', b'Release qualification'),
                          (NATIVE + '.md', b'Artifact:'),
                          ('image-ntwire-server-linux-amd64.md', CHILDREN[0].encode()),
                          (NATIVE + '.md', None)]:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, 'w') as archive:
                for key, data in reports.items():
                    if name == key:
                        if old is None:
                            continue
                        data = data.replace(old, b'development')
                    archive.writestr(key, data)
            with zipfile.ZipFile(buf) as archive, self.assertRaises(ValueError):
                verify_release(archive, TAG, COMMIT, self.records)


if __name__ == '__main__':
    unittest.main()
