from pathlib import Path
import tempfile
import unittest

from agent.controller import check_candidate, scan
from agent.feeds import FeedError
from agent.inventory import collect
from agent.policy import evaluate, event


class Unavailable:
    def scan(self, inventory):
        raise FeedError('offline test')


def report(findings=(), packages=('demo',), status='findings'):
    return {
        'status': status,
        'inventory': {
            'manifests': ['bom.json'],
            'dependencies': [{'ecosystem': 'npm', 'name': item} for item in packages],
        },
        'findings': list(findings),
    }


class ControllerTests(unittest.TestCase):
    finding = {'ecosystem': 'npm', 'package': 'demo', 'id': 'TEST-1'}

    def test_feed_error_blocks(self):
        result = scan(Path('fixtures/baseline'), feeds=Unavailable())
        self.assertEqual('incomplete', result['status'])
        self.assertIn('block_deployment', result['scan_policy']['actions'])

    def test_candidate_needs_healthy_tests_and_preserved_coverage(self):
        baseline = report([self.finding])
        clean = report(status='clean')
        self.assertEqual('eligible', check_candidate(baseline, clean, tests_passed=True, health_ok=True)['status'])
        self.assertEqual('blocked', check_candidate(baseline, clean, tests_passed=False, health_ok=True)['status'])
        self.assertEqual('blocked', check_candidate(baseline, clean, tests_passed=True, health_ok=False)['status'])
        removed_dependency = report(packages=(), status='clean')
        self.assertEqual('blocked', check_candidate(baseline, removed_dependency, tests_passed=True, health_ok=True)['status'])

    def test_unknown_scores_go_to_a_human_and_measured_zero_does_not(self):
        base = self.finding | {'fixed_versions': ['2.0.0'], 'cvss': 0.0, 'epss': 0.0}
        cases = [base, base | {'cvss': None}, base | {'epss': None}]
        results = evaluate([event(finding) for finding in cases] + [event(), event({'package': 'candidate'})])
        self.assertEqual([False, True, True, False],
                         ['manual_review' in result['actions'] for result in results[:4]])
        self.assertFalse([name for name in results[4]['matchedRules'] if 'unknown' in name])

    def test_partial_fix_needs_fewer_advisories_and_no_new_one(self):
        second, new = self.finding | {'id': 'TEST-2'}, self.finding | {'id': 'TEST-3'}
        baseline = report([self.finding, second])

        def check(*findings):
            return check_candidate(baseline, report(findings), tests_passed=True, health_ok=True)

        partial = check(second)
        self.assertEqual('eligible', partial['status'])
        self.assertIn('manual_review', partial['policy']['actions'])
        for findings in ((self.finding, second), (new,), (second, new)):
            self.assertEqual('blocked', check(*findings)['status'], findings)

    def test_unresolved_python_inputs_are_reported(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'requirements.txt').write_text('Django>=3\nRequests==1.2.3\n')
            inventory = collect(root)
            self.assertEqual(['requests'], [item.name for item in inventory.dependencies])
            self.assertTrue(any('Unresolved requirements' in item for item in inventory.warnings))
