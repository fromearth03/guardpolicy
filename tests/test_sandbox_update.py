from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from agent.sandbox_packages import direct_dependencies, update_pin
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

    def test_maven_numeric_release_without_patch_component(self):
        report = self.report(['2.7.0'])
        dependency = {'ecosystem': 'Maven', 'name': 'commons-io:commons-io', 'version': '2.6'}
        report['inventory']['dependencies'] = [dependency]
        report['findings'][0].update(ecosystem='Maven', package=dependency['name'], version='2.6')
        changes = plan_updates(report, {('Maven', dependency['name'])},
                               lambda *_: ['2.7', '2.8.0'], lookup=lambda *_: False)
        self.assertEqual(changes[0]['to'], '2.7')

    def test_pin_updates_preserve_other_dependency_declarations(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            cargo = root / 'rust' / 'Cargo.toml'
            nuget = root / 'dotnet' / 'Sandbox.csproj'
            cargo.parent.mkdir()
            nuget.parent.mkdir()
            cargo.write_text('[dependencies]\nregex = "=1.5.4"\n\n[dev-dependencies]\nregex = "=1.5.4"\n')
            nuget.write_text('<Project><ItemGroup><PackageReference Include="Npgsql" Version="[8.0.0]" />'
                             '<PackageReference Include="AnotherPackage" Version="[1.0.0]" /></ItemGroup></Project>')
            self.assertIn(('NuGet', 'npgsql'), direct_dependencies(root))
            update_pin(root, 'crates.io', 'regex', '1.5.5')
            update_pin(root, 'NuGet', 'Npgsql', '8.0.3')
            self.assertIn('regex = "=1.5.5"\n\n[dev-dependencies]\nregex = "=1.5.4"', cargo.read_text())
            self.assertIn('Include="Npgsql" Version="[8.0.3]"', nuget.read_text())
            self.assertIn('Include="AnotherPackage" Version="[1.0.0]"', nuget.read_text())
