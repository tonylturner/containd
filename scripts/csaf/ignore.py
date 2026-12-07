# SPDX-License-Identifier: Apache-2.0
"""Render a Trivy YAML ignorefile from release-scoped vendor triage."""
import argparse
from common import CONFIG, PRODUCTS, includes, load_triage, read_json, statement_id, version_key, write_json


def advisory_ids():
    identifiers = {}
    for path in sorted((CONFIG / 'advisories').glob('*.json')):
        doc = read_json(path)
        for vulnerability in doc.get('vulnerabilities', []):
            names = [entry['text'] for entry in vulnerability.get('ids', [])]
            if 'cve' in vulnerability:
                names.append(vulnerability['cve'])
            for name in names:
                identifiers.setdefault(name, set()).add(doc['document']['tracking']['id'])
    return identifiers


def ignorefile(statements, product, version):
    version_key(version)
    if product not in PRODUCTS:
        raise ValueError(f'Unknown product: {product}')
    scoped = sorted((s for s in statements if product in s['products'] and includes(s, version)),
                    key=statement_id)
    accepted = {statement_id(s) for s in scoped if s['status'] == 'known_affected' and
                any(r['category'] == 'none_available' for r in s.get('remediations', []))}
    references = advisory_ids() if accepted else {}
    findings = []
    for s in scoped:
        details = s['details']
        if statement_id(s) in accepted:
            details = 'Accepted as known affected with no fix available. ' + details
            advisories = sorted(references.get(statement_id(s), []))
            if advisories:
                details += ' Advisory: ' + ', '.join(advisories) + '.'
        elif s['status'] != 'known_not_affected':
            continue
        findings.append({'id': statement_id(s), 'statement': details})
    # JSON is YAML 1.2. The VEX status is independent of this gate acceptance.
    return {'vulnerabilities': findings}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--triage', default=CONFIG / 'triage.json')
    parser.add_argument('--product', choices=PRODUCTS, required=True)
    parser.add_argument('--version', required=True)
    parser.add_argument('--output', required=True, help='Must end in .yaml for Trivy')
    args = parser.parse_args()
    if not args.output.endswith('.yaml'):
        parser.error('Trivy YAML ignorefile output must end in .yaml')
    write_json(args.output, ignorefile(load_triage(args.triage), args.product, args.version))


if __name__ == '__main__':
    main()
