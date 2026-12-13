"""Maven resolution: full list, modules, failures, and the limits of the container."""
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from agent.inventory import collect

POM = """<project xmlns="http://maven.apache.org/POM/4.0.0">{parent}<artifactId>{name}</artifactId>
<dependencies><dependency><groupId>org.demo</groupId><artifactId>direct</artifactId>
<version>1.0</version></dependency></dependencies></project>"""
PARENT = '<parent><groupId>shop</groupId><artifactId>root</artifactId></parent>'


def node(name, *children, group='org.demo', version='1.0'):
    return {'groupId': group, 'artifactId': name, 'version': version, 'children': list(children)}


class MavenTest(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        for path, name, parent in (('', 'root', '<groupId>shop</groupId>'), ('web', 'web', PARENT),
                                   ('tools', 'tools', PARENT)):
            (self.root / path).mkdir(exist_ok=True)
            (self.root / path / 'pom.xml').write_text(POM.format(name=name, parent=parent))
        (self.root / 'secret.env').write_text('KEY=value')
        self.commands = []

    def collect(self, *results, enabled='1'):
        replies = iter(results)

        def run(command, **options):
            self.commands.append((command, options))
            if command[1] == 'rm':
                return subprocess.CompletedProcess(command, 0)
            reply = next(replies)
            if isinstance(reply, Exception):
                raise reply
            code, output, log = reply
            return subprocess.CompletedProcess(command, code, output.encode(), log.encode())

        with patch.dict(os.environ, {'GP_RESOLVE_MAVEN': enabled}), patch('agent.maven.subprocess.run', run):
            return collect(self.root)

    def test_lists_nested_libraries_of_every_module_and_standalone_project(self):
        first = json.dumps(node('root', node('direct', node('deep')), group='shop')) + '\n' + json.dumps(
            node('web', node('root', group='shop'), node('deep', version='2.0'), group='shop'))
        inventory = self.collect((0, first, ''), (0, json.dumps(node('tools', node('direct'), group='shop')), ''))
        self.assertEqual([('org.demo:deep', '1.0', 'pom.xml', None), ('org.demo:deep', '2.0', 'pom.xml', None),
                          ('org.demo:direct', '1.0', 'pom.xml', True), ('org.demo:direct', '1.0', 'tools/pom.xml', True)],
                         [(dep.name, dep.version, dep.manifest, dep.direct) for dep in inventory.dependencies])
        self.assertEqual((), inventory.warnings)

    def test_container_gets_only_pom_files_and_has_limits(self):
        self.collect((1, '', ''))
        command, options = self.commands[0]
        self.assertEqual(['pom.xml', 'tools/pom.xml', 'web/pom.xml'],
                         sorted(tarfile.open(fileobj=BytesIO(options['input'])).getnames()))
        self.assertTrue({'-v', '--volume', '--mount', '--privileged'}.isdisjoint(command))
        for option in ('--read-only', '--memory', '--pids-limit', '--cap-drop', '--user'):
            self.assertIn(option, command)

    def test_failures_keep_the_scan_incomplete_and_give_the_reason(self):
        tree = json.dumps(node('root', node('direct'), group='shop'))
        cases = [
            ((1, '', '[INFO] Scanning\n[ERROR] Could not resolve shop:missing'), 'Could not resolve shop:missing'),
            ((0, tree, '[WARNING] The POM for org.demo:direct:jar:1.0 is missing, no dependency information'),
             'could not read org.demo:direct:jar:1.0'),
            ((0, 'not json', ''), 'unreadable'), ((0, '', ''), 'unreadable'),
            (FileNotFoundError(), 'Docker is not installed'),
            (subprocess.TimeoutExpired('docker', 1), 'did not finish'),
        ]
        for reply, expected in cases:
            with self.subTest(expected=expected):
                inventory = self.collect(reply)
                self.assertTrue(any(expected in text for text in inventory.warnings), inventory.warnings)
                self.assertTrue(any('direct dependencies only' in text for text in inventory.warnings))
                self.assertEqual({'org.demo:direct'}, {dep.name for dep in inventory.dependencies})
        self.assertEqual('rm', self.commands[-1][0][1])

    def test_maven_does_not_run_without_the_option(self):
        self.assertTrue(self.collect(enabled='').warnings)
        self.assertEqual([], self.commands)


if __name__ == '__main__':
    unittest.main()
