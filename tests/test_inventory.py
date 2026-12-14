from pathlib import Path
import json
import tempfile
import unittest

from agent.inventory import collect
from agent.java_tools import dependency_graph


class InventoryAdapters(unittest.TestCase):
    def test_eight_package_ecosystems_share_the_same_inventory_model(self):
        cases = {
            'package-lock.json': ('npm', '{"packages":{"":{"dependencies":{"demo":"1.0.0"}},"node_modules/demo":{"version":"1.0.0"}}}'),
            'requirements.txt': ('PyPI', 'Demo==1.0.0'),
            'go.mod': ('Go', 'require example.org/demo v1.0.0\n'),
            'Cargo.lock': ('crates.io', '[[package]]\nname="demo"\nversion="1.0.0"\nsource="registry+https://example.org/index"'),
            'pom.xml': ('Maven', '<project><dependencies><dependency><groupId>test</groupId><artifactId>demo</artifactId><version>1.0.0</version></dependency></dependencies></project>'),
            'packages.lock.json': ('NuGet', '{"dependencies":{"net8.0":{"demo":{"resolved":"1.0.0","type":"Direct"}}}}'),
            'composer.lock': ('Packagist', '{"packages":[{"name":"example/demo","version":"v1.0.0"}]}'),
            'Gemfile.lock': ('RubyGems', 'GEM\n  specs:\n    demo (1.0.0)\n'),
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for filename, (_, data) in cases.items():
                (root / filename).write_text(data)
            inventory = collect(root)
            self.assertEqual({ecosystem for ecosystem, _ in cases.values()},
                             {dep.ecosystem for dep in inventory.dependencies})
            self.assertEqual({'1.0.0'}, {dep.version for dep in inventory.dependencies})

    def test_cyclonedx_graph_retains_explicit_edges_and_scopes_repeated_references(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for index in range(2):
                sbom = root / str(index) / 'bom.json'
                sbom.parent.mkdir()
                sbom.write_text(json.dumps({
                    'bomFormat': 'CycloneDX',
                    'metadata': {'component': {'bom-ref': 'app'}},
                    'components': [{'bom-ref': 'parent', 'purl': 'pkg:npm/parent@1'},
                                   {'bom-ref': 'child', 'purl': f'pkg:pypi/A_Package@{index + 1}'}],
                    'dependencies': [{'ref': 'app', 'dependsOn': ['parent']},
                                     {'ref': 'parent', 'dependsOn': ['child']}],
                }))
            graph = dependency_graph(root, collect(root).json())
            self.assertEqual(['0:app', '1:app'], graph['roots'])
            self.assertEqual(['0:child'], graph['edges']['0:parent'])
            self.assertEqual(['1:child'], graph['edges']['1:parent'])
            self.assertEqual({'ecosystem': 'PyPI', 'name': 'a-package', 'version': '2'}, graph['nodes']['1:child'])


class InventoryCoverage(unittest.TestCase):
    """
    Testing strategy: for each format, partition into a file that already lists every package and
    a file that cannot. Complete files must not warn, incomplete files must say what is missing.
    Check SBOM coverage for a matching, stale, missing, parent-folder and damaged SBOM.
    """
    def collect(self, files):
        with tempfile.TemporaryDirectory() as directory:
            for name, text in files.items():
                path = Path(directory) / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
            return collect(Path(directory))

    def packages(self, inventory):
        return {(item.name, item.version) for item in inventory.dependencies}

    def sbom(self, *purls):
        return json.dumps({'bomFormat': 'CycloneDX', 'components': [
            {'type': 'library', 'name': purl, 'purl': purl} for purl in purls]})

    def test_tidy_go_module_is_complete(self):
        inventory = self.collect({'go.mod': (
            'module example.org/app // the app\n\ngo 1.21.0\ntoolchain go1.22.1\n\n'
            'require example.org/one v1.0.0\n\nrequire (\n\texample.org/two v2.0.0+incompatible // indirect\n'
            '\t"example.org/three" v0.0.0-20200101000000-abcdefabcdef\n)\n'
            'exclude example.org/two v1.9.0\nretract (\n\tv1.0.0 // bad\n)\ntool example.org/one/cmd\n')})
        self.assertEqual((), inventory.warnings)
        self.assertEqual({('example.org/one', '1.0.0'), ('example.org/two', '2.0.0+incompatible'),
                          ('example.org/three', '0.0.0-20200101000000-abcdefabcdef')}, self.packages(inventory))
        self.assertEqual({'example.org/two': False, 'example.org/one': True, 'example.org/three': True},
                         {item.name: item.direct for item in inventory.dependencies})

    def test_old_or_undeclared_go_version_is_incomplete(self):
        for version in ('', 'go 1.16\n', 'go 1.9\n'):
            with self.subTest(version=version):
                inventory = self.collect({'go.mod': version + 'require example.org/one v1.0.0\n'})
                self.assertIn('go mod tidy', ' '.join(inventory.warnings))

    def test_go_replacements(self):
        base = 'go 1.20\nrequire (\n example.org/one v1.0.0\n example.org/two v1.0.0\n)\n'
        same = self.collect({'go.mod': base + 'replace example.org/one => example.org/one v1.2.0\n'})
        self.assertEqual((), same.warnings)
        self.assertEqual({('example.org/one', '1.2.0'), ('example.org/two', '1.0.0')}, self.packages(same))
        unused = self.collect({'go.mod': base + 'replace example.org/one v0.9.0 => example.org/one v1.2.0\n'})
        self.assertEqual((), unused.warnings)
        self.assertIn(('example.org/one', '1.0.0'), self.packages(unused))
        for target in ('../local', 'example.org/fork v1.2.0'):
            for text in (f'replace example.org/one => {target}\n', f'replace (\n example.org/one => {target}\n)\n'):
                with self.subTest(text=text):
                    self.assertIn('example.org/one', ' '.join(self.collect({'go.mod': base + text}).warnings))

    def test_unreadable_go_line_and_workspace_are_incomplete(self):
        self.assertTrue(self.collect({'go.mod': 'go 1.20\nrequire example.org/one\n'}).warnings)
        self.assertTrue(self.collect({'go.work': 'go 1.20\nuse ./a\n', 'a/go.mod': 'go 1.20\n'}).warnings)

    def test_python_lockfiles_are_complete_without_external_sources(self):
        poetry = '[[package]]\nname = "Demo"\nversion = "1.0.0"\noptional = true\n'
        inventory = self.collect({'poetry.lock': poetry})
        self.assertEqual((), inventory.warnings)
        self.assertEqual({('demo', '1.0.0')}, self.packages(inventory))
        uv = ('[[package]]\nname = "app"\nversion = "0.1.0"\nsource = { virtual = "." }\n'
              '[[package]]\nname = "dynamic"\nsource = { editable = "lib" }\n'
              '[[package]]\nname = "demo"\nversion = "1.0.0"\nsource = { registry = "https://pypi.org/simple" }\n')
        inventory = self.collect({'uv.lock': uv})
        self.assertEqual((), inventory.warnings)
        self.assertEqual({('demo', '1.0.0')}, self.packages(inventory), 'The project itself is not a PyPI package')

    def test_python_lockfile_external_sources_are_incomplete(self):
        for name, source in (('uv.lock', 'source = { git = "https://example.org/x" }'),
                             ('uv.lock', 'source = { url = "https://example.org/x.whl" }'),
                             ('uv.lock', 'source = { path = "x.whl" }'),
                             ('uv.lock', 'source = { directory = "../x" }'),
                             ('poetry.lock', '[package.source]\ntype = "git"\nurl = "https://example.org/x"'),
                             ('poetry.lock', '[package.source]\ntype = "file"\nurl = "x.whl"')):
            with self.subTest(name=name, source=source):
                inventory = self.collect({name: f'[[package]]\nname = "demo"\nversion = "1.0.0"\n{source}\n'})
                self.assertIn('demo', ' '.join(inventory.warnings))

    def test_requirements_are_complete_only_when_every_line_has_a_hash(self):
        hashed = ('--index-url https://pypi.org/simple\n# comment\nDemo[extra]==1.0.0 ; python_version >= "3.8" \\\n'
                  '    --hash=sha256:aa \\\n    --hash=sha256:bb\n    # via app\nother==2.0 --hash=sha256:cc\n')
        inventory = self.collect({'requirements.txt': hashed})
        self.assertEqual((), inventory.warnings)
        self.assertEqual({('demo', '1.0.0'), ('other', '2.0')}, self.packages(inventory))
        self.assertEqual((), self.collect({'requirements.txt': 'De_mo==1.0.0\n',
                                           'bom.json': self.sbom('pkg:pypi/de-mo@1.0.0')}).warnings)
        for extra in ('third==3.0\n', '-r base.txt\n', '-e .\n', 'third>=3\n', 'git+https://example.org/x\n'):
            with self.subTest(extra=extra):
                self.assertTrue(self.collect({'requirements.txt': hashed + extra}).warnings)
        self.assertIn('--generate-hashes', ' '.join(self.collect({'requirements.txt': 'demo==1.0.0\n'}).warnings))

    def test_matching_sbom_completes_a_partial_manifest(self):
        def pom(version, scope=''):
            return ('<project><dependencies><dependency><groupId>g</groupId><artifactId>one</artifactId>'
                    f'<version>{version}</version></dependency><dependency><groupId>g</groupId>'
                    f'<artifactId>managed</artifactId>{scope}</dependency></dependencies></project>')
        full = self.sbom('pkg:maven/g/one@1.0.0?type=jar', 'pkg:maven/g/managed@3.0', 'pkg:maven/g/deep@2.0')
        self.assertEqual((), self.collect({'pom.xml': pom('1.0.0'), 'bom.json': full}).warnings)
        self.assertEqual((), self.collect({'a/pom.xml': pom('1.0.0'), 'sbom.json': full}).warnings)
        partial = self.sbom('pkg:maven/g/one@1.0.0')
        self.assertEqual((), self.collect({'pom.xml': pom('1.0.0', '<scope>test</scope>'), 'bom.json': partial}).warnings)
        for files in ({'pom.xml': pom('1.0.0')}, {'pom.xml': pom('1.1.0'), 'bom.json': full},
                      {'pom.xml': pom('1.0.0'), 'bom.json': partial}, {'pom.xml': pom('1.0.0'), 'other/bom.json': full},
                      {'pom.xml': pom('1.0.0'), 'bom.json': '{}'},
                      {'go.work': 'use ./a', 'bom.json': full}, {'yarn.lock': '', 'bom.json': full}):
            with self.subTest(files=files):
                self.assertTrue(self.collect(files).warnings)

    def test_unsupported_manifest_is_disclosed_next_to_a_supported_one(self):
        lock = '{"packages":{"node_modules/demo":{"version":"1.0.0"}}}'
        for name in ('yarn.lock', 'pnpm-lock.yaml', 'build.gradle', 'build.gradle.kts'):
            with self.subTest(name=name):
                self.assertIn(name, ' '.join(self.collect({'package-lock.json': lock, name: ''}).warnings))
