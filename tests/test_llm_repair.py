"""Contract tests for Gemini requests, patch validation, and persistent limits."""
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from datetime import datetime, timezone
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
            self.assertEqual(('gemini-2.5-flash', 'gemini-3-flash-preview', 'gemini-3.8-flash'), client.models)
            self.assertEqual(120, client.timeout)
            self.assertEqual('gemini-2.5-flash', result['model'])
            self.assertEqual(FILES, result['files'])
            self.assertEqual('Use the named export.', result['explanation'])
            self.assert_models(requests, 'gemini-2.5-flash')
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

    def test_attempt_evidence_records_each_outcome_without_response_text(self):
        models = tuple(f'fixture-{i}' for i in range(8))
        responses = ((*OK, 2), (429, {'error': KEY}), (503, {}), (404, {}), (500, {}),
                     (200, patch_response('broken ' + KEY)),
                     (200, patch_response([{'path': 'package.json', 'contents': KEY}])), OK)
        with self.scenario(*responses, models=models) as (state, requests):
            with patch.dict(os.environ, {'GP_LLM_TIMEOUT': '1'}):
                client = GeminiRepairClient(state)
                self.assertEqual(1, client.timeout)
                self.assertEqual(models[-1], self.propose(client)['model'])
            self.assert_models(requests, *models)
            self.assertEqual(list(models), [attempt['model'] for attempt in client.attempts])
            self.assertEqual(['timeout', 'http 429', 'http 503', 'http 404', 'http 500',
                              'invalid_json', 'rejected_patch', 'ok'],
                             [attempt['outcome'] for attempt in client.attempts])
            self.assertIn('path', client.attempts[-2]['reason'])
            self.assertTrue(all(attempt['elapsed_seconds'] >= 0 for attempt in client.attempts))
            self.assertGreaterEqual(client.attempts[0]['elapsed_seconds'], 0.9)
            self.assertNotIn(KEY, json.dumps(client.attempts))
            self.assertNotIn('broken', json.dumps(client.attempts))

    def test_all_failures_start_persistent_cooldown_and_retry_after_expiry(self):
        with self.scenario((503, {}), OK, models=MODELS[:1]) as (state, requests):
            now = 1_800_000_000
            with patch('agent.llm_repair.time', return_value=now):
                self.assertIsNone(self.propose(GeminiRepairClient(state)))
            with patch('agent.llm_repair.time', return_value=now + 5 * 60):
                restarted = GeminiRepairClient(state)
                self.assertFalse(restarted.available)
                self.assertIn('cool-down', restarted.unavailable_reason)
                self.assertIsNone(self.propose(restarted))
                self.assert_models(requests, MODELS[0])
                until = datetime.fromtimestamp(now + 30 * 60, timezone.utc).isoformat()
                self.assertEqual([{'outcome': 'cooldown', 'reason': f'Gemini cool-down until {until}'}],
                                 restarted.attempts)
            with patch('agent.llm_repair.time', return_value=now + 30 * 60):
                restarted = GeminiRepairClient(state)
                self.assertTrue(restarted.available)
                self.assertIsNotNone(self.propose(restarted))
                self.assert_models(requests, MODELS[0], MODELS[0])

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
            client = GeminiRepairClient(state)
            original = self.propose(client)
            self.assertEqual(FILES, original['files'])
            client.settle(True)
            restarted = GeminiRepairClient(state)
            self.assertEqual(original, self.propose(restarted))
            self.assertEqual(client.attempts, restarted.attempts)
            self.assert_models(requests, MODELS[0])

    def test_untested_or_rejected_answers_are_never_reused(self):
        for outcome in (None, False):
            with self.subTest(outcome=outcome), self.scenario(OK, OK) as (state, requests), \
                    patch.dict(os.environ, {'GP_LLM_COOLDOWN_MINUTES': '0'}):
                client = GeminiRepairClient(state)
                self.propose(client)
                if outcome is not None:
                    client.settle(outcome)
                    self.assertEqual(['tests_failed'], [attempt['outcome'] for attempt in client.attempts])
                self.assertIsNotNone(self.propose(GeminiRepairClient(state)))
                self.assertEqual(2, len(requests))

    def test_answer_saved_before_tests_were_required_is_ignored(self):
        with self.scenario(OK, OK) as (state, requests):
            client = GeminiRepairClient(state)
            self.propose(client)
            client.settle(True)
            saved = next((state / 'cache').glob('*.json'))
            legacy = json.loads(saved.read_text())
            del legacy['tests_passed']
            saved.write_text(json.dumps(legacy))
            self.assertIsNotNone(self.propose(GeminiRepairClient(state)))
            self.assertEqual(2, len(requests))

    def test_retry_sends_the_failed_answer_and_its_test_error(self):
        better = [{'path': 'server.cjs', 'contents': FIX + '\n// second'}]
        with self.scenario(OK, (200, patch_response(better))) as (state, requests):
            client = GeminiRepairClient(state)
            first = self.propose(client)
            failed = [{'files': first['files'], 'test_output': 'ReferenceError: second problem'}]
            second = self.propose(client, previous=failed)
            self.assertEqual(better, second['files'])
            prompt = json.loads(requests[1][2])['contents'][0]['parts'][0]['text']
            evidence = json.loads(prompt.partition(NOTES_END + '\n')[2])
            self.assertEqual(failed, evidence['previous_answers'])
            self.assertEqual({'server.cjs': SOURCE}, evidence['source_files'])
            self.assertEqual(['tests_failed', 'ok'], [attempt['outcome'] for attempt in client.attempts])
            client.settle(True)
            # The tested answer is reused for the original failure, without the failed try.
            self.assertEqual(second, self.propose(GeminiRepairClient(state)))
            self.assertEqual(2, len(requests))

    def test_a_reused_answer_that_now_fails_is_deleted(self):
        with self.scenario(OK, OK) as (state, requests), \
                patch.dict(os.environ, {'GP_LLM_COOLDOWN_MINUTES': '0'}):
            client = GeminiRepairClient(state)
            self.propose(client)
            client.settle(True)
            restarted = GeminiRepairClient(state)
            self.propose(restarted)
            restarted.settle(False)
            self.assertEqual([], list((state / 'cache').glob('*.json')))

    def test_rejected_answers_start_the_cooldown(self):
        with self.scenario(OK) as (state, requests):
            client = GeminiRepairClient(state)
            self.propose(client)
            client.settle(False)
            self.assertFalse(GeminiRepairClient(state).available)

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

    def test_cache_reuses_failure_despite_volatile_test_output(self):
        first = (f'✖ render markdown (2.866064ms)\n{FAILURE}\n'
                 '    at render (/tmp/gp-run-x12/server.cjs:7:9)\n'
                 '  duration_ms: 2.866064\nℹ duration_ms 101.06853\n# duration_ms 101.06853\n')
        timing_only = first.replace('2.866064', '4.753002').replace('101.06853', '205.731')
        other_noise = timing_only.replace('render markdown', '\x1b[31mrender markdown\x1b[0m').replace(
            '/tmp/gp-run-x12/', '/tmp/gp-run-y34/').replace('\n', ' \t\r\n') + '\n'
        for second in (timing_only, other_noise):
            with self.subTest(second=second), self.scenario(OK, OK) as (state, requests):
                client = GeminiRepairClient(state)
                original = self.propose(client, test_output=first)
                client.settle(True)
                self.assertEqual(FILES, original['files'])
                self.assert_models(requests, MODELS[0])
                payload = json.loads(requests.pop()[2])
                prompt = payload['contents'][0]['parts'][0]['text']
                evidence = json.loads(prompt.partition(NOTES_END + '\n')[2])
                self.assertEqual(first, evidence['test_output'])
                restarted = GeminiRepairClient(state)
                self.assertEqual(original, self.propose(restarted, test_output=second))
                self.assertEqual([], requests)
                self.assertEqual(1, len(list((state / 'cache').glob('*.json'))))

    def test_daily_cap_counts_failed_attempts_and_survives_restart(self):
        with self.scenario((429, {}), (503, {}), OK, cap=2) as (state, requests), \
                patch.dict(os.environ, {'GP_LLM_COOLDOWN_MINUTES': '0'}):
            self.assertIsNone(self.propose(GeminiRepairClient(state)))
            self.assert_models(requests, *MODELS[:2])
            requests.clear()
            restarted = GeminiRepairClient(state)
            self.assertIsNone(self.propose(restarted, test_output='Different failure'))
            self.assertEqual([], requests)
            self.assertEqual([{'outcome': 'daily_cap_reached'}], restarted.attempts)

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
