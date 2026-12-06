from pathlib import Path
import tempfile
import unittest

from agent.inventory import collect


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
