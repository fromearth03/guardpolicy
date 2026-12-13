import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from agent import sandbox_update
from agent.feeds import FeedError
from agent.release import activate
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
            return set() if version == '1.0.3' else {'FIXTURE-0'}

        updates, skipped = plan_updates(
            self.report(['1.0.1', '1.0.2']),
            {('npm', 'example')},
            lambda *_: ['1.0.0', '1.0.1', '1.0.2', '1.0.3', '2.0.0'],
            lookup=advisories,
        )
        self.assertEqual(queried, ['1.0.1', '1.0.2', '1.0.3'])
        self.assertEqual({}, skipped)
        self.assertEqual(updates[0]['to'], '1.0.3')
        self.assertEqual(updates[0]['advisories'], ['FIXTURE-0', 'FIXTURE-1'])

    def test_does_not_cross_major_under_sandbox_policy(self):
        changes, skipped = plan_updates(self.report(['2.0.0']), {('npm', 'example')},
                                        lambda *_: ['2.0.0'], lookup=lambda *_: set())
        self.assertEqual([], changes)
        self.assertIn('same major', skipped['npm', 'example', '1.0.0'])

    def test_does_not_use_unpublished_fix(self):
        changes, skipped = plan_updates(self.report(['1.0.5']), {('npm', 'example')},
                                        lambda *_: ['1.0.1'], lookup=lambda *_: {'FIXTURE-0'})
        self.assertEqual([], changes)
        self.assertEqual(1, len(skipped))

    def test_one_package_without_a_fix_does_not_stop_the_others(self):
        report = self.report(['1.0.1'])
        for name, fixes in (('transitive', ['1.0.1']), ('abandoned', []), ('offline', ['1.0.1'])):
            report['inventory']['dependencies'].append({'ecosystem': 'npm', 'name': name, 'version': '1.0.0'})
            report['findings'].append(report['findings'][0] | {'package': name, 'fixed_versions': fixes})

        def lookup(_, name, __):
            if name == 'offline':
                raise FeedError('no answer')
            return set()

        changes, skipped = plan_updates(report, {('npm', name) for name in ('example', 'abandoned', 'offline')},
                                        lambda *_: ['1.0.1'], lookup=lookup)
        self.assertEqual(['example'], [change['package'] for change in changes])
        self.assertEqual(['abandoned', 'offline', 'transitive'], [name for _, name, _ in skipped])

    def test_uses_the_best_partial_fix_and_never_a_version_with_a_new_advisory(self):
        left = {'1.0.1': {'FIXTURE-0', 'FIXTURE-1'}, '1.0.2': {'FIXTURE-1'}, '1.0.3': {'FIXTURE-2', 'NEW'}}
        report = self.report(['1.0.1', '1.0.2', '1.0.3'])
        (change,), skipped = plan_updates(report, {('npm', 'example')}, lambda *_: list(left),
                                          lookup=lambda _, __, version: left[version])
        self.assertEqual(('1.0.2', ['FIXTURE-1']), (change['to'], change['remaining']))
        self.assertEqual({}, skipped)
        changes, skipped = plan_updates(report, {('npm', 'example')}, lambda *_: ['1.0.3'],
                                        lookup=lambda _, __, version: left[version])
        self.assertEqual(([], 1), (changes, len(skipped)))

    def test_build_keeps_the_updates_that_install(self):
        changes = [{'ecosystem': 'npm', 'package': name, 'from': '1.0.0', 'to': '1.0.1'} for name in 'abc']
        built = []

        def build(_, candidate, selected):
            names = [item['package'] for item in selected]
            candidate.mkdir(exist_ok=True)
            if 'b' in names:
                raise subprocess.CalledProcessError(1, 'npm')
            built.append(names)
            return {('npm', 'b', (1, 0, 0, 0))}

        with TemporaryDirectory() as temporary, patch.object(sandbox_update, '_build', build), \
                patch.object(sandbox_update, 'direct_dependencies', return_value=set()), \
                patch.object(sandbox_update, 'plan_updates', side_effect=lambda *_, **__: (
                    list(changes), {('npm', 'removed-with-a', '1.0.0'): 'not direct'})):
            baseline = Path(temporary) / 'versions/baseline'
            baseline.mkdir(parents=True)
            accepted, skipped = sandbox_update._stage(baseline, {}, 'candidate')
            self.assertEqual(['a', 'c'], [item['package'] for item in accepted])
            self.assertEqual(['a', 'c'], built[-1])
            self.assertEqual(['npm b 1.0.0 was not updated: the package manager reported an error'], skipped)
            changes[:] = changes[1:2]
            accepted, skipped = sandbox_update._stage(baseline, {}, 'candidate')
            self.assertEqual(([], 2), (accepted, len(skipped)))
            self.assertFalse((baseline.parent / 'candidate').exists())

    def test_cleanup_keeps_releases_that_are_still_needed(self):
        with TemporaryDirectory() as temporary:
            store = Path(temporary)
            names = [f'candidate-{index:012x}' for index in range(10)]
            for index, name in enumerate([*names, 'baseline', 'operator-copy']):
                path = store / 'versions' / name
                path.mkdir(parents=True)
                os.utime(path, (index, index))
            (store / 'active').symlink_to(store / 'versions' / names[0])
            (store / 'previous').symlink_to(store / 'versions' / names[1])
            reviews = store / 'llm-repair/reviews'
            reviews.mkdir(parents=True)
            (reviews / f'{names[0]}.json').write_text('not json')
            sandbox_update.remove_old_candidates(store, keep=3)
            self.assertEqual(12, len(list((store / 'versions').iterdir())))
            (reviews / f'{names[0]}.json').write_text(json.dumps({'candidate': names[2]}))
            sandbox_update.remove_old_candidates(store, keep=3)
            self.assertEqual({*names[:3], *names[7:], 'baseline', 'operator-copy'},
                             {path.name for path in (store / 'versions').iterdir()})

    def test_activation_remembers_the_previous_release(self):
        with TemporaryDirectory() as temporary:
            store = Path(temporary)
            for name in ('baseline', 'candidate-000000000001'):
                (store / 'versions' / name).mkdir(parents=True)
                activate(store, store / 'versions' / name)
            activate(store, store / 'versions' / name)
            self.assertEqual(['candidate-000000000001', 'baseline'],
                             [(store / pointer).resolve().name for pointer in ('active', 'previous')])

    def test_maven_numeric_release_without_patch_component(self):
        report = self.report(['2.7.0'])
        dependency = {'ecosystem': 'Maven', 'name': 'commons-io:commons-io', 'version': '2.6'}
        report['inventory']['dependencies'] = [dependency]
        report['findings'][0].update(ecosystem='Maven', package=dependency['name'], version='2.6')
        changes, _ = plan_updates(report, {('Maven', dependency['name'])},
                               lambda *_: ['2.7', '2.8.0'], lookup=lambda *_: set())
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
