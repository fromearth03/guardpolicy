"""Exercise proposal staging and its persistent deployment guard with a fake API."""
from contextlib import contextmanager, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from agent.java_tools import release_session
from agent.llm_repair import npm_release_notes
from agent.release import REVIEW_ONLY, promote
from deploy.bin import control
from fake_gemini import fake_gemini, patch_response


class LlmSessionTest(unittest.TestCase):
    def test_release_ready_includes_cooldown_attempt_when_repair_is_unavailable(self):
        candidate = 'candidate-0123456789ab'
        with TemporaryDirectory() as directory, fake_gemini() as gemini:
            store = Path(directory).resolve()
            prior = store / 'versions' / 'baseline'
            staged = store / 'versions' / candidate
            prior.mkdir(parents=True)
            (store / 'active').symlink_to(prior)
            (staged / 'scan').mkdir(parents=True)
            (staged / 'update-plan.json').write_text(json.dumps([
                {'ecosystem': 'npm', 'package': 'marked', 'from': '2.1.3', 'to': '4.0.10'},
            ]))
            state = store / 'llm-repair'
            state.mkdir()
            (state / 'cooldown.json').write_text('{"until": 1800001800}')
            key = store / 'key'
            key.write_text('local-fixture-key')
            config = {'GP_GEMINI_KEY_FILE': str(key), 'GP_GEMINI_BASE_URL': gemini.url,
                      'NO_PROXY': '127.0.0.1'}
            replies = StringIO()
            with patch.dict(os.environ, config, clear=True), redirect_stdout(replies), \
                    patch('agent.llm_repair.time', return_value=1_800_000_000), \
                    patch('sys.stdin', StringIO()):
                release_session(store, candidate, 'baseline', external_checks=True)
            ready = json.loads(replies.getvalue())
            self.assertFalse(ready['llm_available'])
            self.assertEqual([{'outcome': 'cooldown',
                               'reason': 'Gemini cool-down until 2027-01-15T08:30:00+00:00'}],
                             ready.get('llm_attempts', []))
            self.assertEqual([], gemini.requests)

    def test_applied_patch_cannot_be_activated_after_session_restart(self):
        baseline = 'baseline'
        candidate = 'candidate-0123456789ab'
        replacement = "const { marked } = require('marked');"
        response = patch_response([{'path': 'server.cjs', 'contents': replacement}])
        with TemporaryDirectory() as directory, fake_gemini((200, response)) as gemini:
            store = Path(directory).resolve()
            prior = store / 'versions' / baseline
            staged = store / 'versions' / candidate
            prior.mkdir(parents=True)
            (store / 'active').symlink_to(prior)
            (staged / 'scan').mkdir(parents=True)
            npm = staged / 'npm'
            npm.mkdir()
            source = npm / 'server.cjs'
            source.write_text("const marked = require('marked');")
            (staged / 'update-plan.json').write_text(json.dumps([
                {'ecosystem': 'npm', 'package': 'marked', 'from': '2.1.3', 'to': '4.0.10',
                 'major_upgrade': True},
            ]))
            key = store / 'key'
            key.write_text('local-fixture-key')
            config = {'GP_GEMINI_KEY_FILE': str(key), 'GP_GEMINI_BASE_URL': gemini.url,
                      'NO_PROXY': '127.0.0.1'}
            repair = json.dumps({'operation': 'llm_repair', 'test_output': 'initial test failed'})
            replies = StringIO()
            with patch.dict(os.environ, config, clear=True), redirect_stdout(replies), \
                    patch('agent.java_tools.npm_release_notes', return_value='Named export'), \
                    patch('sys.stdin', StringIO(repair + '\n')):
                release_session(store, candidate, baseline, external_checks=True)
            ready, outcome = map(json.loads, replies.getvalue().splitlines())
            self.assertTrue(ready['major_upgrade'] and ready['llm_available'])
            self.assertGreaterEqual(ready['llm_request_budget_seconds'], 3 * 60)
            self.assertEqual([('gemini-2.5-flash', 'ok')],
                             [(row['model'], row['outcome']) for row in outcome['llm_attempts']])
            self.assertEqual({'server.cjs': replacement}, outcome['patch']['files'])
            self.assertEqual(replacement, source.read_text())
            self.assertTrue((staged / REVIEW_ONLY).is_file())
            self.assertEqual(1, len(gemini.requests))

            with patch('sys.stdin', StringIO('activate\n')), redirect_stdout(StringIO()):
                with self.assertRaisesRegex(ValueError, 'human review'):
                    release_session(store, candidate, baseline, external_checks=True)
            checks = store / 'checks.json'
            checks.write_text('{}')
            with self.assertRaisesRegex(ValueError, 'human review'):
                promote(store, candidate, checks)
            with patch.object(control, 'release_dir', return_value=npm), patch.object(control, 'docker') as docker:
                for operation in (control.build, control.switch, lambda release: control.start('green', release)):
                    with self.assertRaisesRegex(ValueError, 'human review'):
                        operation(candidate)
                docker.assert_not_called()
            self.assertEqual(prior, (store / 'active').resolve())

    @contextmanager
    def repair_session(self, operations, *responses, files=None):
        files = files or {'server.cjs': 'original server', 'lib.cjs': 'original lib'}
        candidate = 'candidate-0123456789ab'
        with TemporaryDirectory() as directory, fake_gemini(*responses) as gemini:
            store = Path(directory).resolve()
            (store / 'versions' / 'baseline').mkdir(parents=True)
            (store / 'active').symlink_to(store / 'versions' / 'baseline')
            staged = store / 'versions' / candidate
            (staged / 'scan').mkdir(parents=True)
            (staged / 'npm').mkdir()
            for name, text in files.items():
                (staged / 'npm' / name).write_text(text)
            (staged / 'update-plan.json').write_text(json.dumps([
                {'ecosystem': 'npm', 'package': 'marked', 'from': '2.1.3', 'to': '4.0.10'}]))
            key = store / 'key'
            key.write_text('local-fixture-key')
            config = {'GP_GEMINI_KEY_FILE': str(key), 'GP_GEMINI_BASE_URL': gemini.url,
                      'NO_PROXY': '127.0.0.1', 'GP_LLM_MODELS': 'fixture'}
            replies = StringIO()
            with patch.dict(os.environ, config, clear=True), redirect_stdout(replies), \
                    patch('agent.java_tools.npm_release_notes', return_value=''), \
                    patch('sys.stdin', StringIO(''.join(json.dumps(item) + '\n' for item in operations))):
                try:
                    release_session(store, candidate, 'baseline', external_checks=True)
                    error = None
                except ValueError as raised:
                    error = raised
            yield staged / 'npm', list(map(json.loads, replies.getvalue().splitlines()))[1:], gemini.requests, error

    def test_second_try_starts_from_the_original_source_and_is_remembered_only_after_passing(self):
        first = patch_response([{'path': 'server.cjs', 'contents': 'bad server'}])
        second = patch_response([{'path': 'lib.cjs', 'contents': 'good lib'}])
        operations = [{'operation': 'llm_repair', 'test_output': 'first error'},
                      {'operation': 'llm_repair', 'test_output': 'second error'},
                      {'operation': 'llm_result', 'tests_passed': True}]
        with self.repair_session(operations, (200, first), (200, second)) as (root, replies, requests, error):
            self.assertIsNone(error)
            self.assertEqual('original server', (root / 'server.cjs').read_text())
            self.assertEqual('good lib', (root / 'lib.cjs').read_text())
            self.assertEqual({'lib.cjs': 'good lib'}, replies[1]['patch']['files'])
            self.assertIn(b'second error', requests[1][2])
            self.assertEqual(['tests_failed', 'ok'], [row['outcome'] for row in replies[2]['llm_attempts']])
            self.assertEqual(1, len(list((root.parents[2] / 'llm-repair' / 'cache').glob('*.json'))))

    def test_session_stops_after_three_tries(self):
        reply = (200, patch_response([{'path': 'server.cjs', 'contents': 'bad server'}]))
        repair = {'operation': 'llm_repair', 'test_output': 'same error'}
        with self.repair_session([repair] * 4, *[reply] * 4) as (root, replies, requests, error):
            self.assertIsNotNone(error)
            self.assertEqual(3, len(requests))

    def test_result_without_a_repair_is_rejected(self):
        with self.repair_session([{'operation': 'llm_result', 'tests_passed': True}]) as (_, _, requests, error):
            self.assertIsNotNone(error)
            self.assertEqual([], requests)

    def test_notes_use_npm_repository_and_limit_the_version_range(self):
        replies = [
            {'repository': {'url': 'git+https://github.com/demo/shop.git'}},
            [{'tag_name': 'v4.0.11', 'body': 'Later'},
             {'tag_name': 'v4.0.10', 'body': 'Use the named export'},
             {'tag_name': 'v3.0.0', 'body': 'Intermediate release'},
             {'tag_name': 'v2.1.3', 'body': 'Baseline'}],
        ]
        with patch('agent.llm_repair._public_json', side_effect=replies) as fetch:
            notes = npm_release_notes({'package': 'marked', 'from': '2.1.3', 'to': '4.0.10'})
        self.assertEqual('v4.0.10\nUse the named export\n\nv3.0.0\nIntermediate release', notes)
        self.assertEqual(['https://registry.npmjs.org/marked/4.0.10',
                          'https://api.github.com/repos/demo/shop/releases?per_page=50&page=1'],
                         [call.args[0] for call in fetch.call_args_list])
