"""Build and check the offline ANAS index. Run at the repository root."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re

from jsonschema import Draft202012Validator

ROOT = Path('spec/anas')
INDEX = ROOT / 'requirements.json'
METHODS = {
    'source': ['static_analysis', 'manual_review'],
    'policy': ['repository_policy', 'manual_review'],
    'review': ['manual_review'],
    'live': ['runtime_probe'],
    'challenge': ['runtime_probe', 'independent_challenge'],
    'artifact': ['artifact_inspection', 'independent_challenge'],
    'external': ['independent_challenge', 'evidence_verification', 'provenance_verification'],
    'evidence': ['evidence_verification'],
    'provenance': ['provenance_verification'],
}
OTHER_SOURCES = {
    'TRUST-01': 'GOVERNANCE.md §1', 'TRUST-02': 'GOVERNANCE.md §2',
    'VERIFY-01': 'PLATINUM.md §8.2', 'CALIB-01': 'SCORING.md §7',
    'COV-01': 'COVERAGE.md §3', 'GOV-01': 'GOVERNANCE.md §4',
}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def read(path):
    return json.loads(Path(path).read_text())


def sources():
    return dict(book=(ROOT/'ANAS.md').read_text(), rules=(ROOT/'RULES.md').read_text(),
                failures=(ROOT/'FAILURES.md').read_text(), identifiers=read(ROOT/'ids.json'),
                ledger=read('spec/ledger.json'), rubric=read('spec/v1.0/rubric.json'))


def check_authorities(rubric):
    total = rubric['scoring']['aggregate']
    require(total['rounding'] == 'integer_half_up' and total['zero_denominator'] == 0
            and total['include'] == 'max_applicable > 0'
            and total['formula'] == 'floor((10 * sum(included scores) + floor(n / 2)) / n)',
            'aggregate scoring conflict')
    platinum = Path('spec/v1.0/PLATINUM.md').read_text()
    coverage = Path('spec/coverage/COVERAGE.md').read_text()
    require('Optional breadth and exposure standard' in coverage and
            'Black-box certification never requires source code.' in coverage,
            'coverage independence')
    require(f"**Standard version:** `{rubric['standard_version']}`" in platinum and
            f"AXP `{rubric['protocol_version']}`" in platinum, 'version conflict')
    required = {i['id'] for i in rubric['platinum_invariants']}
    require(set(rubric['tiers']['platinum']['required_invariants']) == required,
            'Platinum invariant conflict')
    for tier, policy in rubric['tiers'].items():
        score = f"`{policy['min_score']}+`" if policy['min_score'] else 'n/a'
        prefix = f"| `{tier}` | `{policy['label']}` | {score} |"
        require(prefix in platinum, f'{tier} threshold conflict')
        rule = platinum.split(prefix)[1].splitlines()[0]
        floor = policy['min_dimension_score']
        if floor:
            require(f'all applicable areas >= {floor}' in rule, f'{tier} floor conflict')
        for dimension, points in re.findall(r'(D\d+) >= (\d+)',rule):
            require(policy['dimension_floors'].get(dimension) == int(points),
                    f'{tier} {dimension} floor conflict')


def evidence_methods():
    methods = {}
    for line in (ROOT/'GUIDE.md').read_text().splitlines():
        if line.startswith('| ') and line.split('|')[1].strip() in METHODS:
            _, key, record, shortcut, _ = [x.strip() for x in line.split('|')]
            require(key not in methods and record and shortcut, 'invalid evidence method')
            methods[key] = (record,shortcut)
    require(methods.keys() == METHODS.keys(), 'missing evidence method')
    return methods


def check_ledger(ledger, rubric):
    checks = {c['id']: c for d in rubric['dimensions'] for c in d['checks']}
    invariants = {i['code']: i for i in rubric['platinum_invariants']}
    require(len(checks) == sum(len(d['checks']) for d in rubric['dimensions']) and
            len(invariants) == len(rubric['platinum_invariants']), 'duplicate rubric ID')
    require(set(invariants) == {f'HI-{n}' for n in range(1, 9)}, 'invariant set')
    expected = {**checks, **invariants, **{d['id']: d for d in rubric['dimensions']}}
    rows = {r['id']: r for r in ledger['rows']}
    require(len(rows) == len(ledger['rows']) and set(rows) == set(expected) | set(OTHER_SOURCES),
            'ledger membership')
    for key, row in rows.items():
        source = OTHER_SOURCES.get(key, ('PLATINUM.md §2 / ' if key in invariants else '')
                                   + 'rubric.json ' + key)
        require(row['source_clause'] == source, f'{key} source clause')
        if '§' in source:
            name, section = source.split(' / ')[0].split(' §')
            document, = Path('spec').rglob(name)
            content = document.read_text()
            require(re.search(r'^#+ '+re.escape(section)+r'(?:\.)? ', content, re.M), source)
            if key in invariants:
                require(f'| `{key}` |' in content.split('## 2. ')[1].split('### 2.1')[0], key)
        if key in expected:
            scope = expected[key].get('applies_when', 'always')
            require(row['applicability'] == ('all_apps' if scope == 'always' else scope),
                    f'{key} contradictory applicability')
        require(row['positive_tests'] and row['negative_tests'] and row['evidence'].strip(),
                f'{key} missing regression evidence')
        require(f"  {row['ci_job']}:\n" in Path('.github/workflows/ci.yml').read_text(),
                f'{key} missing CI job')
        if row['status'] == 'implemented':
            require(Path(row['enforcement'].split(':')[0]).is_file() and
                    not row['enforcement'].endswith('.md'), f'{key} documentation-only')
    return checks, invariants


def cells(line, size):
    fields = [x.strip() for x in line.strip('|').split('|')]
    require(len(fields) == size and all(fields[:7]), f'incomplete row {line}')
    anchor, key = re.fullmatch(r'<a id="([^"]+)"></a>([A-Z0-9.-]+)', fields[0]).groups()
    require(anchor == key.lower(), f'{key} anchor')
    return key, *fields[1:]


# RULES.md owns the wording. These lists select clauses, never restate them.
PR_RULES = '04.01 16.05 21.05 21.01 06.03 06.07 19.11 19.05 16.06 19.08 19.09 19.10 21.02 10.01 20.03 20.07 20.04 18.11 20.06'
AGENT_RULES = '01.04 02.01 04.01 04.03 05.04 06.07 16.01 16.05 19.01 19.11 19.05 19.08 19.09 19.10 21.01 21.05 21.02 17.06 20.02 20.04 18.15'
VERSION = '0.3.0'
GLOSSARY = """| **MUST** | Follow the rule whenever its stated conditions apply. |
| **MUST NOT** | Reject the prohibited behaviour. |
| **SHOULD** | Follow the recommendation or document why another approach provides equivalent protection. |
| **MAY** | Choose whether to use the option. |"""


# Keep sensitive inline requirements as exact projections of the rulebook.
INLINE = ('04.03','19.08','19.09','19.10','21.01')


def inline_rule(records, suffix):
    entry = records['ANAS-'+suffix]
    text = entry['summary']
    word = {'mandatory':'MUST', 'conditional_mandatory':'MUST',
            'recommendation':'SHOULD', 'optional':'MAY'}[entry['strength']]
    if word == 'MUST' and text.startswith('Never '):
        word, text = 'MUST NOT', text[6:]
    return f"> [{suffix}](RULES.md#anas-{suffix}) **{word}** — {text[0].upper()}{text[1:]}"


def templates(records):
    def render(ids, prefix):
        lines = []
        for suffix in ids.split():
            r = records['ANAS-'+suffix]
            word = {'mandatory':'MUST', 'conditional_mandatory':'MUST',
                    'recommendation':'SHOULD', 'optional':'MAY'}[r['strength']]
            link = f"[{r['id']}](RULES.md#{r['id'].lower()})"
            scope = '' if r['applicability'] == 'all' else f" ({r['applicability'].split(':')[-1]})"
            model = ' See [OPERATIONS.md](OPERATIONS.md).' if suffix == '19.11' else ''
            lines.append(f"{prefix}{link} **{word}**{scope} — {r['summary']}{model}")
        return '\n'.join(lines)

    return f"""### 16.2 Pull request checklist (mandatory)

Check every applicable item. For a recommendation, record the equivalent protection if you use another approach.

{render(PR_RULES, '- [ ] ')}

### 16.3 Mandatory instructions for developers and coding agents

Use this mandate verbatim or link directly to this section in `AGENTS.md` and `CONTRIBUTING.md`.

> Follow ANAS {VERSION} (draft). Before editing, trace the user action to its owner, its state consumers and an independent way to verify the result. Apply all relevant rules.
>
{render(AGENT_RULES, '> - ')}

"""


def sync_templates(book, records):
    start = book.index('### 16.2 ')
    end = book.index('### 16.4 ', start)
    before = book[:start]
    for suffix in INLINE:
        label = f"> [{suffix}](RULES.md#anas-{suffix})"
        matches = [line for line in before.splitlines() if line.startswith(label)]
        require(len(matches) == 1, f'incorrect rule association {suffix}')
        before = before.replace(matches[0], inline_rule(records, suffix))
    return before + templates(records) + book[end:]


def check_book(book, records):
    require(book == sync_templates(book, records), 'template drift')
    require(book.count(GLOSSARY) == 1, 'normative glossary changed')
    editorial = book.replace(GLOSSARY, '').replace(templates(records), '')
    for suffix in INLINE:
        editorial = editorial.replace(inline_rule(records,suffix), '')
    require(not re.search(r'\b(MUST|MAY|SHOULD)\b', editorial), 'unassigned normative text')
    for label, suffix in re.findall(r'\[([\d.]+)\]\(RULES\.md#anas-([\d.]+)\)', editorial):
        require(label == suffix and 'ANAS-'+suffix in records, 'incorrect rule association')
    for ref in re.findall(r'ANAS-\d\d(?:\.\d\d)?', book):
        require(ref in records or any(x['parent'] == ref for x in records.values()),
                f'unknown textbook reference {ref}')


def check_links():
    for doc in [*ROOT.glob('*.md'),Path('spec/MATRIX.md')]:
        for link in re.findall(r'\]\(([^)]+)\)', doc.read_text()):
            if '://' in link:
                continue
            path, _, anchor = link.partition('#')
            target = doc.parent/path if path else doc
            require(target.is_file(), f'{doc} missing {target}')
            if anchor:
                text = target.read_text()
                headings = re.findall(r'^#+ (.+)$', text, re.M)
                slugs = [re.sub(r'[^\w -]', '', re.sub(r'\]\([^)]+\)', '', h.lower())).replace(' ','-')
                         for h in headings]
                require(anchor in slugs or f'<a id="{anchor}"></a>' in text,
                        f'{doc} broken link {link}')


def check_cases(ledger):
    calibration = ledger['calibration']
    workflow = Path('.github/workflows/ci.yml').read_text().split('  rust:\n',1)[1].split('  badges:\n',1)[0]
    require(calibration['ci_job'] == 'rust' and 'cargo test --workspace' in workflow
            and 'calibrate-mutations --output target/calibration.json' in workflow
            and 'scripts/standards.py --calibration target/calibration.json' in workflow,
            'calibration job')
    test = calibration['test']
    implementation = Path('crates/axp-assess/src/mutation_calibration.rs').read_text()
    require(test.startswith('mutation_calibration::tests::') and
            '#[test]\n    fn '+test.split('::')[-1]+'(' in implementation, 'calibration regression')
    mapped = set()
    for key, row in ledger['engineering'].items():
        for kind in ['positive','negative']:
            for case in row.get(kind, []):
                record = calibration['cases'][case]
                require(record['is_positive_control'] == (kind == 'positive') and
                        record['evidence_ref'].strip() and f'"{case}"' in implementation,
                        f'{key} invalid {kind} calibration {case}')
                mapped.add(case)
    require(mapped == calibration['cases'].keys(), 'missing calibration link')


def check_ids(previous, current):
    reserved = set(current['active']) | current['retired'].keys()
    require(set(previous['active']) <= reserved, 'removed ID without retirement')
    for key, record in previous['retired'].items():
        require(current['retired'].get(key) == record, 'retirement changed')


def build(book, rules, failures, identifiers, ledger, rubric, *, regenerate=False):
    check_authorities(rubric)
    evidence = evidence_methods()
    checks, invariants = check_ledger(ledger, rubric)
    require(f'Draft {VERSION}' in book and f'Draft {VERSION}' in rules, 'incorrect draft version')
    parents = {f'ANAS-{i:02}' for i in range(1, 22)}
    records, categories, defects = {}, {}, {}
    parent = None
    for line in rules.splitlines():
        if line.startswith('## '):
            parent, anchor, title = re.fullmatch(r'## \[(ANAS-\d+)\]\(ANAS.md#(.*?)\) (.+)', line).groups()
            require(parent in parents and parent not in categories and anchor == parent.lower(),
                    f'{parent} invalid parent')
            require(book.count(f'<a id="{anchor}"></a>') == 1 and
                    f'[{parent}](RULES.md#{anchor}-{title.lower().replace(" ", "-")})' in book,
                    f'{parent} textbook anchor')
            categories[parent] = title
        elif line.startswith('| <'):
            key, title, strength, scope, method, summary, repair, refs = cells(line, 8)
            require(key.split('.')[0] == parent and key not in records, f'{key} orphan or duplicate')
            surface, _, trigger = scope.partition(':')
            require(surface == 'all' or surface in rubric['app_surfaces'], f'{key} scope')
            require(scope == surface or trigger.strip(), f'{key} empty condition')
            if strength == 'MUST' and scope != 'all':
                strength = 'conditional_mandatory'
            else:
                strength = {'MUST':'mandatory', 'SHOULD':'recommendation', 'MAY':'optional'}[strength]
            links = refs.split()
            coverage = [x for x in links if re.fullmatch('C[3456]', x)]
            for ref in coverage:
                require(f'## {ref[1:]}. ' in Path('spec/coverage/COVERAGE.md').read_text(), ref)
            require(set(links) <= checks.keys() | invariants.keys() | set(coverage), f'{key} references')
            methods = METHODS[method]
            classes = (['independent_challenge'] if 'independent_challenge' in methods
                       else ['live_production'] if method == 'live' else [])
            source = f'spec/anas/RULES.md#{key.lower()}'
            records[key] = dict(id=key, parent=parent, category=categories[parent], title=title,
                strength=strength, applicability=scope, surface=surface, summary=summary,
                source=source, remediation=repair, remediation_ref=source,
                required_evidence=evidence[method][0], insufficient_evidence=evidence[method][1],
                verification=method, methods=methods, enforcement='combined' if len(methods)>1 else methods[0],
                evidence_classes=classes, assurance_levels=['E1','E2','E3'] if classes else [],
                invariants=[x for x in links if x in invariants],
                checks=[x for x in links if x in checks], coverage=coverage, failures=[])
        elif re.search(r'\b(MUST|SHOULD|MAY)\b', line):
            raise ValueError('unassigned normative text')
    require({x['parent'] for x in records.values()} == parents, 'empty parent')
    active = identifiers['active']
    retired = identifiers['retired']
    require(len(set(active)) == len(active) and set(active) == records.keys()
            and not records.keys() & retired.keys(), 'missing ID or retirement')
    for key, record in retired.items():
        require(record['reason'].strip() and record['replacement'] in [None, *records],
                f'{key} invalid retirement')
    for line in failures.splitlines():
        if not line.startswith('| <'):
            continue
        key, symptom, related, cause, challenge, fix, evidence = cells(line, 7)
        require(key not in defects, f'{key} duplicate')
        ids = re.findall(r'\[(ANAS-\d+\.\d+)\]', related)
        require(ids and related == ' '.join(f'[{x}](RULES.md#{x.lower()})' for x in ids),
                f'{key} invalid failure link')
        for x in ids:
            records[x]['failures'].append(key)
        defects[key] = dict(id=key, symptom=symptom, requirements=ids, possible_cause=cause,
                            challenge=challenge, remediation=fix, evidence=evidence,
                            source=f'spec/anas/FAILURES.md#{key.lower()}')
    require(set(defects) == {f'AF-{i:03}' for i in range(1,24)}, 'failure inventory')
    if regenerate:
        book = sync_templates(book, records)
    check_book(book, records)
    for doc in ROOT.glob('*.md'):
        for ref in re.findall(r'\b(?:ANAS-\d{2}(?:\.\d{2})?|AF-\d{3}|HI-\d+)\b',doc.read_text()):
            require(ref in parents or ref in records or ref in defects or ref in invariants
                    or ref in retired, f'{doc} unknown reference {ref}')
    check_cases(ledger)
    linked = {ref for r in records.values() for ref in r['checks'] + r['invariants']}
    exceptions = ledger['engineering_exceptions']
    require(set(exceptions) == (checks.keys() | invariants.keys()) - linked and
            all(x.strip() for x in exceptions.values()), 'missing trace or stale exception')
    validate_status(records, ledger['engineering'], ledger['calibration'])
    for key, status in ledger['engineering'].items():
        if status.get('manual_boundary') and 'manual_review' not in records[key]['methods']:
            records[key]['methods'] = [*records[key]['methods'], 'manual_review']
            records[key]['enforcement'] = 'combined'
    return dict(standard='ANAS',version=VERSION,status='draft', requirements=list(records.values()), failures=list(defects.values()),
                exceptions=exceptions, implementation=ledger['engineering'])


def validate_status(records, rows, calibration=None):
    if calibration is None:
        calibration = read('spec/ledger.json')['calibration']
    require(records.keys() == rows.keys(), 'engineering ledger mismatch')
    for key, row in rows.items():
        status = row['status']
        manual = 'manual_review' in records[key]['methods']
        if status == 'implemented':
            require(not manual and not row.get('manual_boundary'), f'{key} unsupported implementation')
        if status in ('partial','implemented'):
            require(row.get('negative') and (not manual or
                    (status == 'partial' and row.get('manual_boundary','').strip())),
                    f'{key} missing regression or unsupported automation')
            if status == 'partial':
                require(set(row) <= {'status','negative','positive','manual_boundary'},
                        f'{key} unsupported automation fields')
                continue
            require(row.get('positive') and row.get('gaps') == []
                    and row.get('boundary','').strip() and row.get('ci_job') == calibration['ci_job']
                    and row.get('evidence_refs'), f'{key} unsupported implementation')
            verifier = row.get('verifier','')
            symbol = re.fullmatch(r'([a-z_]+)::([a-z0-9_]+)', verifier)
            require(symbol and symbol[1] in {'probes','evidence','scenarios','external_evidence',
                    'conformance','supervisor','main','trust'}, f'{key} production verifier')
            source = Path(f'crates/axp-assess/src/{symbol[1]}.rs').read_text()
            require(re.search(r'\bfn '+symbol[2]+r'\(',source.split('#[cfg(test)]\nmod tests')[0]),
                    f'{key} missing verifier')
            for kind in ('positive','negative'):
                cases = [calibration['cases'][case] for case in row[kind]]
                require(any(c['mechanism'] in ('behavioural_http','production_cli_e2e') and
                            c['evidence_ref'] == verifier and c.get('affected_assertion') == key
                            for c in cases),
                        f'{key} missing {kind} verifier calibration')
            require(set(row['evidence_refs']) == {calibration['cases'][case]['evidence_ref']
                    for case in row['positive'] + row['negative']}, f'{key} evidence mismatch')
        else:
            require(row == dict(status='manual_review' if manual else 'unimplemented'),
                    f'{key} unsupported implementation')


def check_calibration(index, report, calibration):
    cases = {x['defect_id']:x for x in report['records']}
    require(report['passed'] and len(cases) == len(report['records']), 'calibration failed')
    require(cases.keys() == calibration['cases'].keys(), 'calibration inventory')
    for case, fields in calibration['cases'].items():
        require(all(cases[case][k] == v for k,v in fields.items()), f'{case} calibration drift')
    for key, row in index['implementation'].items():
        for kind in ('positive','negative'):
            for case in row.get(kind, []):
                item = cases[case]
                require(item['is_positive_control'] == (kind == 'positive') and
                        item['outcome'] == 'detected' and item['evidence_ref'].strip(),
                        f'{key} invalid {kind} calibration {case}')


def validate(index, expected):
    schema = read('spec/schemas/anas-requirements.schema.json')
    Draft202012Validator.check_schema(schema)
    Draft202012Validator(schema).validate(index)
    require(index == expected, 'registry drift: review changes and run scripts/standards.py --write')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--calibration')
    parser.add_argument('--previous-ids')
    args = parser.parse_args()
    check_links()
    if args.previous_ids:
        check_ids(read(args.previous_ids),read(ROOT/'ids.json'))
    expected = build(**sources(),regenerate=args.write)
    index = expected if args.write else read(INDEX)
    validate(index, expected)
    if any(x['status']=='implemented' for x in index['implementation'].values()):
        require(args.calibration, 'implemented status requires a passing calibration run')
    if args.calibration:
        check_calibration(index, read(args.calibration), read('spec/ledger.json')['calibration'])
    if args.write:
        book = ROOT/'ANAS.md'
        book.write_text(sync_templates(book.read_text(), {r['id']:r for r in index['requirements']}))
        INDEX.write_text(json.dumps(index, indent=2, ensure_ascii=False)+'\n')
    rows = index['implementation']
    print('ANAS', VERSION, 'draft', 'traceable', len(rows), 'of', len(index['requirements']),
          'fully automated', sum(x['status']=='implemented' for x in rows.values()),
          dict(Counter(x['status'] for x in rows.values())))
    print('Manual review required',sum('manual_review' in r['methods'] or 'manual_boundary' in rows[r['id']]
          for r in index['requirements']))
    print('Rubric checks linked', len({k for r in index['requirements'] for k in r['checks']}),
          'exceptions', list(index['exceptions']),
          'invariants linked', len({k for r in index['requirements'] for k in r['invariants']}))
    print('Strengths', dict(Counter(x['strength'] for x in index['requirements'])))
    for kind in ('positive','negative'):
        print(kind, 'obligations', sum(kind in x for x in rows.values()), 'distinct cases',
              len({case for x in rows.values() for case in x.get(kind, [])}))


if __name__ == '__main__':
    main()
