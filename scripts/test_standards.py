"""Negative calibration runs through the same compiler and checks used by CI."""
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import unittest

from jsonschema import ValidationError

import standards as std


class Standards(unittest.TestCase):
    def setUp(self):
        self.src = std.sources()
        self.index = std.read(std.INDEX)

    def reject(self, reason):
        with self.assertRaisesRegex(ValueError, reason):
            std.build(**self.src)

    def test_current_draft(self):
        std.check_links()
        std.validate(self.index, std.build(**self.src))

    def test_registry_mutants(self):
        for field, value in std.read('fixtures/anas/broken.json').items():
            with self.subTest(field=field):
                broken = deepcopy(self.index)
                broken['requirements'][0][field] = value
                with self.assertRaises((ValueError, ValidationError)):
                    std.validate(broken, self.index)
        del self.index['requirements'][0]['methods']
        with self.assertRaises(ValidationError):
            std.validate(self.index, self.index)

    def test_rule_mutants(self):
        rules = self.src['rules']
        first = next(x for x in rules.splitlines() if x.startswith('| <'))
        for bad, reason in [
            (Path('fixtures/anas/broken.md').read_text(), 'anchor'),
            (first+'\n'+first, 'duplicate'), ('', 'missing ID'),
            (first.replace('01.01', '02.99'), 'orphan'),
            (first.replace(' |  |', ' | HI-9 |'), 'references'),
            (first.replace(' |  |', ' | d1.fake |'), 'references'),
            (first.replace(' | all |', ' | nonexistent |'), 'scope'),
            (first+'\nThis MUST escape review.', 'unassigned'),
        ]:
            with self.subTest(bad=bad):
                self.src['rules'] = rules.replace(first,bad)
                self.reject(reason)
        self.src['rules'] = rules.replace('ANAS-01]', 'ANAS-99]', 1)
        self.reject('invalid parent')

    def test_textbook_and_failures(self):
        book = self.src['book']
        self.src['book'] = book.replace('id="anas-19"', 'id="removed"')
        self.reject('textbook anchor')
        self.src['book'] = book+'\nEveryone MUST implement a new unregistered rule.'
        self.reject('unassigned')
        self.src['book'] = book
        self.src['failures'] = self.src['failures'].replace('md#anas-04.01','md#missing')
        self.reject('failure link')

    def test_trace_and_claims(self):
        ledger = self.src['ledger']
        for field,value,reason in [('source_clause','PLATINUM.md §3.1','source clause'),
                                   ('applicability','never','contradictory'),
                                   ('negative_tests',[],'regression evidence'),
                                   ('ci_job','imaginary','CI job')]:
            with self.subTest(field=field):
                self.src['ledger'] = deepcopy(ledger)
                self.src['ledger']['rows'][0][field] = value
                self.reject(reason)
        self.src['ledger'] = ledger
        ledger['engineering']['ANAS-01.01']['status'] = 'implemented'
        self.reject('unsupported implementation')
        ledger['engineering']['ANAS-01.01']['status'] = 'manual_review'
        ledger['engineering']['ANAS-19.02']['negative'] = ['M24']
        self.reject('invalid negative')

    def test_reserved_ids(self):
        old = self.src['identifiers']
        changed = deepcopy(old)
        key = changed['active'].pop()
        with self.assertRaisesRegex(ValueError, 'removed ID'):
            std.check_ids(old,changed)
        changed['retired'][key] = dict(reason='duplicate rule', replacement=None)
        std.check_ids(old,changed)
        old['retired'][key] = changed['retired'][key]
        self.reject('retirement')

    def test_authority_conflicts(self):
        rubric = self.src['rubric']
        for field, value in [('min_score',89), ('min_dimension_score',7),
                             ('dimension_floors',{'D9':8}), ('required_invariants',[])]:
            with self.subTest(field=field):
                self.src['rubric'] = deepcopy(rubric)
                self.src['rubric']['tiers']['platinum'][field] = value
                self.reject('conflict')

    def test_missing_evidence_and_false_status(self):
        original = self.src['ledger']
        for key, value, reason in [
            ('ANAS-19.02', {'status':'partial'}, 'calibration link|missing regression'),
            ('ANAS-04.03', {'status':'partial','negative':['M01']}, 'unsupported automation'),
            ('ANAS-19.09', {'status':'implemented'}, 'unsupported implementation'),
        ]:
            with self.subTest(key=key):
                self.src['ledger'] = deepcopy(original)
                self.src['ledger']['engineering'][key] = value
                self.reject(reason)
        self.src['ledger'] = original
        original['engineering_exceptions'].clear()
        self.reject('missing trace')

    def test_calibration_records(self):
        calibration = self.src['ledger']['calibration']
        records = [dict(defect_id=k,outcome='detected',**v)
                   for k,v in calibration['cases'].items()]
        report = dict(passed=True,records=records)
        std.check_calibration(self.index,report,calibration)
        records[0]['outcome'] = 'escaped'
        with self.assertRaisesRegex(ValueError,'invalid negative'):
            std.check_calibration(self.index,report,calibration)
        records[0]['mechanism'] = 'production_cli_e2e'
        with self.assertRaisesRegex(ValueError,'drift'):
            std.check_calibration(self.index,report,calibration)

    def test_synchronization(self):
        self.src['rules'] = self.src['rules'].replace('Describe starting state', 'Specify initial state')
        with self.assertRaisesRegex(ValueError,'registry drift'):
            std.validate(self.index,std.build(**self.src))

    def test_normative_mutations(self):
        original = self.src['book']
        for name, old, new in std.read('fixtures/anas/contradictions.json'):
            with self.subTest(name=name):
                self.assertIn(old,original)
                self.src['book'] = new.join(original.rsplit(old,1)) if old else original+'\n'+new
                self.reject('template drift|unassigned normative|incorrect rule association')

    def test_inline_fragments_are_exact(self):
        original = self.src['book']
        self.src['book'] = original.replace('Never substitute mock adapters','You may use mock adapters',1)
        self.reject('template drift')
        self.src['book'] = original.replace('**MUST NOT** — Report success','**MAY** — Report success',1)
        self.reject('template drift')

    def test_implemented_evidence_contract(self):
        # A synthetic promotion tests representability. No ledger status is changed.
        ledger = self.src['ledger']
        key = 'ANAS-19.01'
        row = dict(status='implemented', verifier='scenarios::verifies_seeded_transition',
                   positive=['M57'], negative=['M58'], ci_job='rust', gaps=[],
                   boundary='String replacements with a pinned run and independent observer',
                   evidence_refs=['scenarios::verifies_seeded_transition'])
        ledger['engineering'][key] = row
        index = std.build(**self.src)
        std.validate(index,index)
        for field,value in [('positive',[]),('negative',[]),('boundary',' '),('gaps',['untested']),
                            ('verifier','scenarios::nonexistent'),('evidence_refs',['invented']),
                            ('positive',['M59']),('ci_job','badges')]:
            with self.subTest(field=field):
                ledger['engineering'][key] = {**row,field:value}
                with self.assertRaises(ValueError):
                    std.build(**self.src)

    def test_mixed_review_does_not_earn_full_credit(self):
        row = self.src['ledger']['engineering']['ANAS-19.09']
        row.update(status='partial',negative=['M58'],manual_boundary='Review injection boundary')
        index = std.build(**self.src)
        std.validate(index,index)
        row['status']='implemented'
        self.reject('unsupported implementation')

    def test_score_contract(self):
        self.src['rubric']['scoring']['aggregate']['rounding']='truncate'
        self.reject('aggregate scoring')

    def test_report_metadata_is_optional_but_structured(self):
        schema = std.read('spec/schemas/audit-report.schema.json')
        self.assertNotIn('anas',schema['required'])
        validate = std.Draft202012Validator(schema['properties']['anas'])
        metadata = {k:self.index[k] for k in ['standard','status','version']}
        self.assertTrue(validate.is_valid(metadata))
        self.assertFalse(validate.is_valid({**metadata,'version':'latest'}))

    def test_cli(self):
        def explain(query):
            return subprocess.run(['target/debug/axp-assess','explain',query,'--json'],
                                  text=True,capture_output=True)
        for query in ['ANAS-19','ANAS-19.08','AF-009','surface:gui','HI-7','d2.no_noop_stubs']:
            with self.subTest(query=query):
                result = explain(query)
                self.assertEqual(result.returncode,0,result.stderr)
                data = json.loads(result.stdout)
                self.assertTrue(data['requirements'])
                self.assertEqual(data['status'],'draft')
                self.assertEqual(data['version'],std.VERSION)
                for rule in data['requirements']:
                    self.assertEqual(rule['implementation'],self.index['implementation'][rule['id']])
                    if query=='surface:gui':
                        self.assertIn(rule['surface'],['gui','all'])
        for query in ['ANAS-99','AF-000','surface:bogus','HI-9']:
            self.assertNotEqual(explain(query).returncode,0)


if __name__ == '__main__':
    unittest.main()
