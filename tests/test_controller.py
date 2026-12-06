from pathlib import Path
import tempfile
import unittest

from agent.controller import check_candidate, scan
from agent.feeds import FeedError
from agent.inventory import collect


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

    def test_remaining_advisory_prevents_promotion(self):
        baseline = report([self.finding])
        self.assertEqual('blocked', check_candidate(baseline, baseline, tests_passed=True, health_ok=True)['status'])

    def test_unresolved_python_inputs_are_reported(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'requirements.txt').write_text('Django>=3\nRequests==1.2.3\n')
            inventory = collect(root)
            self.assertEqual(['requests'], [item.name for item in inventory.dependencies])
            self.assertTrue(any('Unresolved requirements' in item for item in inventory.warnings))
