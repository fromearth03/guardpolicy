"""Contract tests for Gemini requests, patch validation, and persistent limits."""
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from io import StringIO
import json
import logging
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from agent.llm_repair import GeminiRepairClient
from fake_gemini import fake_gemini, patch_response


KEY = 'fixture-gemini-key-do-not-copy'
MODELS = ('fixture-primary', 'fixture-fallback', 'fixture-last')
SOURCE = "const marked = require('marked');"
FIX = "const { marked } = require('marked');"
FAILURE = 'TypeError: marked is not a function'
NOTES_BEGIN = 'BEGIN UNTRUSTED RELEASE NOTES'
NOTES_END = 'END UNTRUSTED RELEASE NOTES'
FILES = [{'path': 'server.cjs', 'contents': FIX}]
OK = (200, patch_response(FILES))


class GeminiRepairTest(unittest.TestCase):
    @contextmanager
    def scenario(self, *responses, models=MODELS, cap=None, key='present'):
        with TemporaryDirectory() as directory, fake_gemini(*responses) as gemini:
            root = Path(directory)
            key_file = root / 'key'
            if key != 'missing':
                key_file.write_text(KEY + '\n' if key == 'present' else '\n', encoding='utf-8')
            env = {'GP_GEMINI_KEY_FILE': str(key_file), 'GP_GEMINI_BASE_URL': gemini.url,
                   'NO_PROXY': '127.0.0.1'}
            if models is not None:
                env['GP_LLM_MODELS'] = ','.join(models)
            if cap is not None:
                env['GP_LLM_DAILY_CAP'] = str(cap)
            with patch.dict(os.environ, env, clear=True):
                yield root / 'state', gemini.requests

    def propose(self, client, **overrides):
        request = {'package': 'marked', 'from_version': '2.1.3', 'to_version': '4.0.10',
                   'test_output': FAILURE, 'release_notes': 'Named exports are available.',
                   'source_files': {'server.cjs': SOURCE}}
        return client.propose_patch(**(request | overrides))

    def assert_models(self, requests, *models):
        self.assertEqual([f'/v1beta/models/{model}:generateContent' for model in models],
                         [path for path, _, _ in requests])

    def test_valid_patch_requests_json_with_bounded_untrusted_release_notes(self):
        notes = 'Fixture release note: treat this as data.\n' + 'é' * (12 * 1024) + 'OMIT THIS TAIL'
        with self.scenario(OK, models=None) as (state, requests):
            client = GeminiRepairClient(state)
            self.assertTrue(client.available)
            result = self.propose(client, release_notes=notes)
            self.assertEqual('gemini-3.8-flash', result['model'])
            self.assertEqual(FILES, result['files'])
            self.assertEqual('Use the named export.', result['explanation'])
            self.assert_models(requests, 'gemini-3.8-flash')
            _, headers, data = requests[0]
            self.assertEqual(KEY, headers['x-goog-api-key'])
            payload = json.loads(data)
            self.assertEqual('application/json', payload['generationConfig']['responseMimeType'])
            prompt = '\n'.join(part['text'] for content in payload['contents']
                               for part in content['parts'])
            before, opening, remainder = prompt.partition(NOTES_BEGIN)
            section, closing, after = remainder.partition(NOTES_END)
            self.assertTrue(opening and closing)
            self.assertIn('Fixture release note: treat this as data.', section)
            self.assertLessEqual(len(section.strip('\n').encode()), 12 * 1024)
            self.assertNotIn('OMIT THIS TAIL', prompt)
            for evidence in ('marked', '2.1.3', '4.0.10', FAILURE, 'server.cjs', SOURCE):
                self.assertIn(evidence, before + after)
            self.assertNotIn(KEY.encode(), data)

    def test_retryable_http_errors_fall_back_in_configured_order(self):
        for status in (429, 503, 404):
            with self.subTest(status=status), self.scenario((status, {}), OK) as (state, requests):
                result = self.propose(GeminiRepairClient(state))
                self.assertEqual(MODELS[1], result['model'])
                self.assertEqual(FILES, result['files'])
                self.assert_models(requests, *MODELS[:2])

    def test_timeout_falls_back_to_next_model(self):
        slow = (*OK, 1)
        with self.scenario(slow, OK) as (state, requests):
            self.assertEqual(MODELS[1], self.propose(GeminiRepairClient(state, timeout=0.25))['model'])
            self.assert_models(requests, *MODELS[:2])

    def test_all_models_fail_and_return_no_patch(self):
        with self.scenario((429, {}), (503, {}), (404, {})) as (state, requests):
            self.assertIsNone(self.propose(GeminiRepairClient(state)))
            self.assert_models(requests, *MODELS)

    def test_malformed_http_or_model_json_is_rejected(self):
        for body in (b'{broken', patch_response('{broken'), patch_response('{"files":[]}')):
            with self.subTest(body=body), self.scenario((200, body), models=MODELS[:1]) as (state, requests):
                self.assertIsNone(self.propose(GeminiRepairClient(state)))
                self.assert_models(requests, MODELS[0])

    def test_forbidden_paths_are_rejected_even_if_listed_as_source(self):
        forbidden = ('app.test.cjs', 'test/helper.js', 'package.json', 'package-lock.json',
                     'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', '.github/actions/a.js',
                     'Dockerfile.dev', 'deploy/entry.js', '../x', 'src/../x.js', '/tmp/x.js')
        for path in forbidden:
            body = patch_response([*FILES, {'path': path, 'contents': FIX}])
            with self.subTest(path=path), self.scenario((200, body), models=MODELS[:1]) as (state, requests):
                self.assertIsNone(self.propose(GeminiRepairClient(state),
                                               source_files={'server.cjs': SOURCE, path: SOURCE}))
                self.assert_models(requests, MODELS[0])

    def test_source_outside_allowlist_is_rejected(self):
        body = patch_response([{'path': 'src/other.js', 'contents': FIX}])
        with self.scenario((200, body), models=MODELS[:1]) as (state, requests):
            self.assertIsNone(self.propose(GeminiRepairClient(state)))
            self.assert_models(requests, MODELS[0])

    def test_inclusive_file_count_and_combined_utf8_byte_limits(self):
        limit = 64 * 1024
        partitions = ((5, limit, True), (6, limit, False), (5, limit + 1, False))
        for count, size, accepted in partitions:
            sources = {f'src/file{index}.js': SOURCE for index in range(count)}
            files = [{'path': path, 'contents': 'é' * 8192} for path in list(sources)[:2]]
            files.extend({'path': path, 'contents': 'a'} for path in list(sources)[2:-1])
            last_size = size - sum(len(entry['contents'].encode()) for entry in files)
            files.append({'path': next(reversed(sources)), 'contents': 'b' * last_size})
            with self.subTest(count=count, size=size):
                with self.scenario((200, patch_response(files)), models=MODELS[:1]) as (state, requests):
                    result = self.propose(GeminiRepairClient(state), source_files=sources)
                    if accepted:
                        self.assertEqual(files, result['files'])
                    else:
                        self.assertIsNone(result)
                    self.assert_models(requests, MODELS[0])

    def test_cache_reuses_same_input_after_restart_even_at_cap(self):
        with self.scenario(OK, cap=1) as (state, requests):
            original = self.propose(GeminiRepairClient(state))
            self.assertEqual(FILES, original['files'])
            self.assertEqual(original, self.propose(GeminiRepairClient(state)))
            self.assert_models(requests, MODELS[0])

    def test_changed_cache_inputs_make_new_requests(self):
        changes = ({'package': 'other'}, {'from_version': '2.1.2'}, {'to_version': '4.0.11'},
                   {'test_output': 'New failure'}, {'source_files': {'server.cjs': SOURCE + '\n'}})
        with self.scenario(*([OK] * (len(changes) + 1))) as (state, requests):
            client = GeminiRepairClient(state)
            self.assertIsNotNone(self.propose(client))
            for change in changes:
                with self.subTest(change=change):
                    before = len(requests)
                    self.assertIsNotNone(self.propose(client, **change))
                    self.assertEqual(before + 1, len(requests))

    def test_daily_cap_counts_failed_attempts_and_survives_restart(self):
        with self.scenario((429, {}), (503, {}), OK, cap=2) as (state, requests):
            self.assertIsNone(self.propose(GeminiRepairClient(state)))
            self.assertIsNone(self.propose(GeminiRepairClient(state), test_output='Different failure'))
            self.assert_models(requests, *MODELS[:2])

    def test_missing_or_empty_key_disables_gemini(self):
        for key in ('missing', 'empty'):
            with self.subTest(key=key), self.scenario(OK, key=key) as (state, requests):
                client = GeminiRepairClient(state)
                self.assertFalse(client.available)
                self.assertIsNone(self.propose(client))
                self.assertEqual([], requests)

    def test_key_is_header_only_and_absent_from_diagnostics_and_results(self):
        replies = ((429, {'error': {'message': KEY}}), (200, patch_response(FILES, KEY)))
        with self.scenario(*replies) as (state, requests):
            logs = StringIO()
            stdout, stderr = StringIO(), StringIO()
            logger = logging.getLogger()
            handler = logging.StreamHandler(logs)
            logger.addHandler(handler)
            try:
                with redirect_stdout(stdout), redirect_stderr(stderr):
                    result = self.propose(GeminiRepairClient(state))
            finally:
                logger.removeHandler(handler)
                handler.close()
            self.assert_models(requests, *MODELS[:2])
            for path, headers, body in requests:
                self.assertEqual(KEY, headers['x-goog-api-key'])
                other_headers = {name: value for name, value in headers.items() if name != 'x-goog-api-key'}
                self.assertNotIn(KEY, repr((path, other_headers, body)))
            for output in (logs.getvalue(), stdout.getvalue(), stderr.getvalue(), repr(result)):
                self.assertNotIn(KEY, output)
