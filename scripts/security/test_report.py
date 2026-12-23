import json
from pathlib import Path
import tempfile
import unittest

from report import parse, render
from verify_reports import targets, verify


GO_CONFIG = {'config': {
    'protocol_version': 'v1.0.0', 'scanner_name': 'govulncheck',
    'scanner_version': 'v1.11.0', 'db': 'https://vuln.go.dev',
    'scan_level': 'symbol', 'scan_mode': 'binary',
}}
GO_ADVISORY = {'osv': {
    'schema_version': '1.3.1', 'id': 'GO-2026-9001',
    'modified': '2026-12-01T12:00:00Z',
    'affected': [
        {
            'package': {'name': 'example.org/parser', 'ecosystem': 'Go'},
            'ranges': [{'type': 'SEMVER', 'events': [{'introduced': '0'}, {'fixed': '1.2.4'}]}],
            'ecosystem_specific': {'imports': [{'path': 'example.org/parser/decode', 'symbols': ['Decode']}]},
        },
        {'package': {'name': 'example.org/parser/v2', 'ecosystem': 'Go'}},
    ],
}}
GO_OSV_ONLY = {'osv': {
    'schema_version': '1.3.1', 'id': 'GO-2026-7138',
    'affected': [{'package': {'name': 'github.com/go-openapi/swag/yamlutils', 'ecosystem': 'Go'}}],
}}
GO_FINDING = {'finding': {
    'osv': 'GO-2026-9001', 'fixed_version': 'v1.2.4',
    'trace': [{'module': 'example.org/parser', 'version': 'v1.2.3',
               'package': 'example.org/parser/decode', 'function': 'Decode'}],
}}


def go_scan(*messages):
    return '\n'.join(json.dumps(message, indent=2) for message in (GO_CONFIG, *messages)) + '\n'


class ReportTest(unittest.TestCase):
    def test_trivy_findings_and_empty(self):
        data = {'SchemaVersion': 2, 'Results': [{'Vulnerabilities': [{'VulnerabilityID': 'CVE-1', 'Severity': 'HIGH', 'PkgName': 'pkg'}]}]}
        self.assertEqual(parse('image', json.dumps(data))[0][:3], ('CVE-1', 'HIGH', 'pkg'))
        self.assertEqual(parse('image', json.dumps({'SchemaVersion': 2, 'Results': []})), [])
        self.assertEqual(parse('image', json.dumps({'SchemaVersion': 2, 'ArtifactName': 'example/image'})), [])

    def test_go_osv_only_is_not_a_finding(self):
        raw = go_scan({'SBOM': {'go_version': 'go1.27.5', 'modules': [
            {'path': 'github.com/go-openapi/swag/yamlutils', 'version': 'v0.29.2'},
        ]}}, GO_OSV_ONLY)
        self.assertEqual(parse('binary', raw), [])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            render('binary', raw, 'binary-test', 'linux/amd64', 'sha256:123', 'a' * 40, path)
            self.assertEqual(json.loads((path / 'binary-test.counts.json').read_text())['UNKNOWN'], 0)
            self.assertIn('No vulnerabilities reported.', (path / 'binary-test.md').read_text())

    def test_go_finding_uses_trace_and_fixed_version(self):
        rows = parse('binary', go_scan(GO_ADVISORY, GO_OSV_ONLY, GO_FINDING))
        self.assertEqual(rows, [(
            'GO-2026-9001', 'UNKNOWN', 'example.org/parser/decode', 'v1.2.3', 'v1.2.4',
            'https://pkg.go.dev/vuln/GO-2026-9001',
        )])

    def test_go_finding_with_missing_metadata(self):
        ident = 'GO-2026-9001'
        for affected, fields, expected in (
            (GO_ADVISORY['osv']['affected'][:1], {}, ('example.org/parser', '', '')),
            (GO_ADVISORY['osv']['affected'], {'fixed_version': 'v1.2.4'},
             ('example.org/parser or example.org/parser/v2', '', 'v1.2.4')),
            ([], {}, ('', '', '')),
            ([], {'trace': [{'module': 'example.org/parser'}], 'fixed_version': 'v1.2.4'},
             ('example.org/parser', '', 'v1.2.4')),
        ):
            with self.subTest(affected=affected, fields=fields):
                advisory = {'osv': dict(GO_ADVISORY['osv'], affected=affected)}
                finding = {'finding': {'osv': ident, **fields}}
                rows = parse('binary', go_scan(advisory, finding))
                self.assertEqual(rows, [(ident, 'UNKNOWN', *expected, 'https://pkg.go.dev/vuln/' + ident)])

    def test_go_finding_requires_advisory_record(self):
        with self.assertRaisesRegex(ValueError, 'missing advisory details'):
            parse('binary', go_scan(GO_FINDING))

    def test_bad_scans_rejected(self):
        for kind, raw in [('image', '{}'), ('image', 'bad'), ('binary', ''), ('binary', '{}'), ('binary', '{')]:
            with self.subTest(kind=kind, raw=raw), self.assertRaises(ValueError):
                parse(kind, raw)

    def test_render_and_complete_set(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            commit = 'a' * 40
            for name in targets():
                kind = 'image' if name.startswith('image-') else 'binary'
                raw = json.dumps({'SchemaVersion': 2, 'Results': []} if kind == 'image' else {'config': {'protocol_version': 'v1.0.0'}})
                render(kind, raw, name, 'linux/amd64', 'sha256:123', commit, path)
                counts = json.loads((path / (name + '.counts.json')).read_text())
                self.assertEqual(counts, dict.fromkeys(('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'), 0))
                (path / (name + '.counts.json')).unlink()
                (path / (name + '.svg')).write_text('<svg />')
            verify(path, commit)
            (path / (next(iter(targets())) + '.svg')).unlink()
            with self.assertRaises(ValueError):
                verify(path, commit)

    def test_image_counts_match_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            vulnerabilities = [{'VulnerabilityID': f'CVE-{i}', 'Severity': severity} for i, severity in enumerate(('CRITICAL', 'HIGH', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'))]
            render('image', json.dumps({'SchemaVersion': 2, 'Results': [{'Vulnerabilities': vulnerabilities}]}), 'image-test', 'linux/amd64', 'image', 'a' * 40, path)
            self.assertEqual(json.loads((path / 'image-test.counts.json').read_text()), {'CRITICAL': 1, 'HIGH': 2, 'MEDIUM': 1, 'LOW': 1, 'UNKNOWN': 1})
            self.assertIn('CRITICAL: 1 | HIGH: 2 | MEDIUM: 1 | LOW: 1 | UNKNOWN: 1', (path / 'image-test.md').read_text())

    def test_binary_counts_match_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            same_package = {'finding': dict(GO_FINDING['finding'], trace=[
                dict(GO_FINDING['finding']['trace'][0], function='DecodeAll'),
            ])}
            other_module = {'finding': {'osv': 'GO-2026-9001', 'trace': [
                {'module': 'example.org/parser/v2', 'version': 'v2.1.0'},
            ]}}
            raw = go_scan(GO_ADVISORY, GO_OSV_ONLY, GO_FINDING, GO_FINDING, same_package, other_module)
            render('binary', raw, 'binary-test', 'linux/amd64', 'sha256:123', 'a' * 40, path)
            self.assertEqual(json.loads((path / 'binary-test.counts.json').read_text()), {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'UNKNOWN': 1})
            report = (path / 'binary-test.md').read_text()
            self.assertIn('CRITICAL: 0 | HIGH: 0 | MEDIUM: 0 | LOW: 0 | UNKNOWN: 1', report)
            link = '[GO-2026-9001](https://pkg.go.dev/vuln/GO-2026-9001)'
            self.assertEqual(report.count(f'| {link} |'), 2)
            self.assertIn(f'| {link} | UNKNOWN | example.org/parser/decode | v1.2.3 | v1.2.4 |', report)
            self.assertIn(f'| {link} | UNKNOWN | example.org/parser/v2 | v2.1.0 |  |', report)
            self.assertIn(f'```json\n{raw}```', report)

if __name__ == '__main__':
    unittest.main()
