"""Planning partitions for the opt-in cross-major path."""
from inspect import signature
import unittest
from unittest.mock import Mock

from agent.sandbox_update import plan_updates


class LlmUpgradePlanTest(unittest.TestCase):
    def plan(self, versions, lookup, *, fixes):
        self.assertIn('allow_major_upgrade', signature(plan_updates).parameters)
        report = {
            'status': 'findings',
            'inventory': {'dependencies': [{'ecosystem': 'npm', 'name': 'marked', 'version': '2.1.3'}]},
            'findings': [
                {'ecosystem': 'npm', 'package': 'marked', 'version': '2.1.3',
                 'id': 'FIXTURE-ADVISORY', 'fixed_versions': fixes,
                 'policy': {'actions': ['stage_patch']}},
            ],
        }
        changes, self.skipped = plan_updates(report, {('npm', 'marked')}, lambda *_: versions,
                                             lookup=lookup, allow_major_upgrade=True)
        return changes

    def test_verified_same_major_wins_without_querying_new_major(self):
        lookup = Mock(return_value=set())
        self.assertEqual([{'ecosystem': 'npm', 'package': 'marked', 'from': '2.1.3', 'to': '2.2.0',
                           'advisories': ['FIXTURE-ADVISORY']}],
                         self.plan(['4.0.10', '2.2.0'], lookup, fixes=['2.2.0', '4.0.10']))
        lookup.assert_called_once_with('npm', 'marked', '2.2.0')

    def test_verified_new_major_is_marked_when_same_major_is_unavailable_or_vulnerable(self):
        for same_major in ([], ['2.2.0']):
            with self.subTest(same_major=same_major):
                lookup = Mock(side_effect=lambda _, __, version: set() if version == '4.0.10' else {'FIXTURE-ADVISORY'})
                self.assertEqual([{'ecosystem': 'npm', 'package': 'marked', 'from': '2.1.3', 'to': '4.0.10',
                                   'advisories': ['FIXTURE-ADVISORY'], 'major_upgrade': True}],
                                 self.plan([*same_major, '4.0.10'], lookup, fixes=['2.2.0', '4.0.10']))
                self.assertEqual([('npm', 'marked', v) for v in [*same_major, '4.0.10']],
                                 [call.args for call in lookup.call_args_list])

    def test_rejects_unpublished_or_unverified_major(self):
        for versions, outcome in (([], True), (['4.0.10'], True), (['4.0.10'], ValueError('OSV unavailable'))):
            with self.subTest(versions=versions, outcome=outcome):
                lookup = Mock(side_effect=outcome if isinstance(outcome, Exception) else None, return_value={'FIXTURE-ADVISORY'})
                self.assertEqual([], self.plan(versions, lookup, fixes=['4.0.10']))
                self.assertEqual(1, len(self.skipped))
                self.assertEqual([('npm', 'marked', v) for v in versions],
                                 [call.args for call in lookup.call_args_list])

    def test_osv_can_verify_published_major_beyond_unavailable_listed_fix(self):
        lookup = Mock(return_value=set())
        change, = self.plan(['4.0.10'], lookup, fixes=['4.0.1'])
        self.assertEqual('4.0.10', change['to'])
        self.assertIs(change['major_upgrade'], True)
        lookup.assert_called_once_with('npm', 'marked', '4.0.10')
