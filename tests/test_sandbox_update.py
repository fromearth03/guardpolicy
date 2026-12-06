import unittest

from agent.sandbox_update import plan_updates


class SandboxUpdateTests(unittest.TestCase):
    def report(self, fixes, status='findings'):
        return {
            'status': status,
            'inventory': {'dependencies': [
                {'ecosystem': 'npm', 'name': 'example', 'version': '1.0.0'},
            ]},
            'findings': [
                {'ecosystem': 'npm', 'package': 'example', 'version': '1.0.0',
                 'id': f'FIXTURE-{index}', 'fixed_versions': [fix],
                 'policy': {'actions': ['stage_patch']}}
                for index, fix in enumerate(fixes)
            ],
        }

    def test_rechecks_listed_fixes_and_uses_newer_published_patch(self):
        queried = []

        def advisories(ecosystem, package, version):
            queried.append(version)
            return version != '1.0.3'

        updates = plan_updates(
            self.report(['1.0.1', '1.0.2']),
            {('npm', 'example')},
            lambda *_: ['1.0.0', '1.0.1', '1.0.2', '1.0.3', '2.0.0'],
            lookup=advisories,
        )
        self.assertEqual(queried, ['1.0.1', '1.0.2', '1.0.3'])
        self.assertEqual(updates[0]['to'], '1.0.3')
        self.assertEqual(updates[0]['advisories'], ['FIXTURE-0', 'FIXTURE-1'])

    def test_does_not_cross_major_under_sandbox_policy(self):
        with self.assertRaisesRegex(ValueError, 'same-major'):
            plan_updates(self.report(['2.0.0']), {('npm', 'example')},
                         lambda *_: ['2.0.0'], lookup=lambda *_: False)

    def test_does_not_use_unpublished_fix(self):
        with self.assertRaisesRegex(ValueError, 'same-major'):
            plan_updates(self.report(['1.0.5']), {('npm', 'example')},
                         lambda *_: ['1.0.1'], lookup=lambda *_: False)
