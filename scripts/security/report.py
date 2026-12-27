#!/usr/bin/env python3
"""Validate scanner output and render a Markdown report and badge counts."""
import argparse
import datetime
import json
from pathlib import Path
import re

LEVELS = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN')

def parse(kind, raw):
    if kind == 'image':
        data = json.loads(raw)
        if data.get('SchemaVersion') != 2 or not isinstance(data.get('Results', []), list) or ('Results' not in data and not data.get('ArtifactName')):
            raise ValueError('invalid Trivy report')
        findings = []
        for result in data.get('Results', []):
            for v in result.get('Vulnerabilities') or []:
                if not v.get('VulnerabilityID'):
                    raise ValueError('missing vulnerability ID')
                findings.append((v['VulnerabilityID'], v.get('Severity', 'UNKNOWN').upper(), v.get('PkgName', ''), v.get('InstalledVersion', ''), v.get('FixedVersion', ''), v.get('PrimaryURL', '')))
        return findings
    decoder = json.JSONDecoder()
    messages = []
    while raw.strip():
        raw = raw.lstrip()
        obj, end = decoder.raw_decode(raw)
        if not isinstance(obj, dict) or len(obj) != 1:
            raise ValueError('invalid govulncheck message')
        messages.append(obj)
        raw = raw[end:]
    if not messages or 'config' not in messages[0] or not messages[0]['config'].get('protocol_version'):
        raise ValueError('missing govulncheck config')
    osv = {m['osv']['id']: m['osv'] for m in messages if 'osv' in m}
    rows = set()
    for message in messages:
        if 'finding' not in message:
            continue
        finding = message['finding']
        ident = finding['osv']
        if ident not in osv:
            raise ValueError('missing advisory details')
        # Only the first frame describes the vulnerable code. Later frames are callers.
        trace = finding.get('trace') or []
        frame = trace[0] if trace else {}
        package = frame.get('package') or frame.get('module')
        if not package:
            names = {a.get('package', {}).get('name') for a in osv[ident].get('affected', [])}
            # With no trace name, these are possible matches for this finding.
            package = ' or '.join(sorted(name for name in names if name))
        installed = frame.get('version') or ''
        fixed = finding.get('fixed_version') or ''
        rows.add((ident, 'UNKNOWN', package, installed, fixed, 'https://pkg.go.dev/vuln/' + ident))
    return sorted(rows)

def render(kind, raw, target, platform, identity, commit, output, release_tag=None):
    findings = parse(kind, raw)
    counts = {level: 0 for level in LEVELS}
    if kind == 'binary':
        counts['UNKNOWN'] = len({row[0] for row in findings})
    else:
        for _, severity, *_ in findings:
            counts[severity if severity in counts else 'UNKNOWN'] += 1
    now = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d %H:%M UTC')
    def cell(v):
        return str(v).replace('|', '&#124;').replace('\n', ' ')
    lines = [f'# {target} — {platform}', '', f'- Scanned: {now}', f'- Source commit: `{commit}`', f'- Artifact: `{identity}`', f'- Scanner: {"Trivy" if kind == "image" else "govulncheck (binary mode)"}', '', ' | '.join(f'{k}: {v}' for k, v in counts.items()), '']
    if release_tag:
        lines.insert(6, f'- Release qualification: `{release_tag}`')
    if kind == 'binary':
        lines += ['Each Go advisory ID with a finding is counted once as unknown severity. Table rows show the reported package and version combinations. Binary analysis can include unreachable code.', '']
    if findings:
        lines += ['| Advisory | Severity | Package | Installed | Fixed |', '| --- | --- | --- | --- | --- |']
        for ident, severity, package, installed, fixed, url in findings:
            advisory = f'[{cell(ident)}]({url})' if url.startswith('https://') else cell(ident)
            lines.append(f'| {advisory} | {cell(severity)} | {cell(package)} | {cell(installed)} | {cell(fixed)} |')
    else:
        lines.append('No vulnerabilities reported.')
    lines += ['', '<details><summary>Full scanner output</summary>', '', '```json', raw.strip(), '```', '</details>']
    output.mkdir(parents=True, exist_ok=True)
    (output / (target + '.md')).write_text('\n'.join(lines) + '\n')
    (output / (target + '.counts.json')).write_text(json.dumps(counts))

if __name__ == '__main__':
    p = argparse.ArgumentParser()
    for name in ('kind', 'input', 'target', 'platform', 'identity', 'commit', 'output'):
        p.add_argument('--' + name, required=True)
    a = p.parse_args()
    if a.kind not in ('image', 'binary') or not re.fullmatch(r'[a-z0-9-]+', a.target) or not re.fullmatch(r'[0-9a-f]{40}', a.commit):
        p.error('invalid metadata')
    render(a.kind, Path(a.input).read_text(), a.target, a.platform, a.identity, a.commit, Path(a.output))
