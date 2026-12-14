"""Review-only publication and isolated test runner boundaries."""
from contextlib import redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from agent import java_tools, source_fix
from agent.github import GitHubError
from agent.release import REVIEW_ONLY, require_deployable
from deploy.bin import control


BASE = 'a' * 40
HEAD = 'b' * 40
BASE_TREE = 'c' * 40
FIX_TREE = 'd' * 40
BASELINE = 'baseline'
CANDIDATE = 'candidate-0123456789ab'
BEFORE = "const marked = require('marked');"
AFTER = "const { marked } = require('marked');"
ADVISORY = 'FIXTURE-ADVISORY'


class ReviewGitHub:
    repository = 'owner/shop'

    def __init__(self, source, mergeable_state):
        self.source = source
        self.files = dict(source)
        self.mergeable_state = mergeable_state
        self.calls = []
        self.pull = {'number': 7, 'state': 'open', 'merged': False, 'head': {'sha': HEAD}}

    def pages(self, path, **_):
        if path != '/pulls':
            raise AssertionError(path)
        return iter(())

    def request(self, path='', *, method='GET', body=None):
        self.calls.append((method, path, body))
        if path == '':
            return {'default_branch': 'main', 'allow_auto_merge': True}
        if path == '/git/ref/heads/main':
            return {'object': {'sha': BASE}}
        if path.startswith('/git/ref/heads/'):
            raise GitHubError('No branch yet', status=404)
        if path == '/git/commits/' + BASE:
            return {'tree': {'sha': BASE_TREE}}
        if path == '/git/commits/' + HEAD:
            return {'tree': {'sha': FIX_TREE}}
        if path in ('/git/trees/' + BASE_TREE, '/git/trees/' + FIX_TREE):
            files = self.source if path.endswith(BASE_TREE) else self.files
            return {'tree': [{'path': name, 'type': 'blob', 'mode': '100644',
                              'sha': source_fix.blob_sha(contents)} for name, contents in files.items()]}
        if path == '/git/trees' and method == 'POST':
            self.files.update({entry['path']: entry['content'] for entry in body['tree']})
            return {'sha': FIX_TREE}
        if path == '/git/commits' and method == 'POST':
            return {'sha': HEAD}
        if path == '/git/refs' and method == 'POST':
            return {'object': {'sha': HEAD}}
        if path == f'/compare/{BASE}...{HEAD}':
            return {'ahead_by': 1, 'files': [{'filename': name, 'status': 'modified'}
                                            for name, contents in self.files.items()
                                            if contents != self.source.get(name)]}
        if path == '/pulls' and method == 'POST':
            return {'number': 7, 'state': 'open', 'head': {'sha': HEAD}}
        if path == '/pulls/7' and method == 'GET':
            return {**self.pull, 'node_id': 'PR_7', 'mergeable': True, 'mergeable_state': self.mergeable_state}
        if path == '/pulls/7/merge':
            raise AssertionError('An LLM patch reached the direct merge endpoint')
        if path == '/issues/7/labels' and method == 'POST':
            return []
        raise AssertionError((method, path))

    def enable_squash_auto_merge(self, node):
        raise AssertionError(f'An LLM patch was queued for auto-merge: {node}')


class LlmReleaseSafetyTest(unittest.TestCase):
    def test_review_session_checks_exact_published_pull_head_before_reusing_candidate(self):
        for state, merged, head, tampered, status in (
            ('open', False, HEAD, False, 'open'),
            ('closed', True, HEAD, False, 'merged'),
            ('closed', True, BASE, False, 'head_changed'),
            ('closed', False, HEAD, False, 'closed'),
            ('closed', True, HEAD, True, 'failed'),
        ):
            with self.subTest(status=status), TemporaryDirectory() as directory:
                store = Path(directory).resolve()
                prior = store / 'versions' / BASELINE
                candidate = prior.with_name(CANDIDATE)
                for release, version, code in ((prior, '2.1.3', BEFORE), (candidate, '4.0.10', AFTER)):
                    npm = release / 'npm'
                    npm.mkdir(parents=True)
                    (npm / 'package.json').write_text(json.dumps({'dependencies': {'marked': version}}))
                    (npm / 'package-lock.json').write_text(json.dumps(
                        {'packages': {'node_modules/marked': {'version': version}}}))
                    (npm / 'server.cjs').write_text(code)
                (candidate / 'scan').mkdir()
                (candidate / REVIEW_ONLY).write_text('{}')
                (store / 'active').symlink_to(prior)
                github = ReviewGitHub({path.name: path.read_text() for path in (prior / 'npm').iterdir()}, 'clean')
                evidence = {
                    'llm_patch': True, 'llm_patch_verified': True, 'model': 'fixture-model',
                    'files': {'server.cjs': AFTER}, 'test_output_before': 'failed',
                    'test_output_after': 'passed', 'llm_attempts': [
                        {'model': 'fixture-primary', 'outcome': 'http 503', 'elapsed_seconds': 2.5},
                        {'model': 'fixture-model', 'outcome': 'ok', 'elapsed_seconds': 3.0},
                    ],
                    'changes': [{'ecosystem': 'npm', 'package': 'marked', 'from': '2.1.3', 'to': '4.0.10'}],
                    'cleared': [['npm', 'marked', ADVISORY]], 'scans_complete': True,
                    'tests_passed': True, 'remaining_findings': [],
                }
                result = source_fix.SourceFix(github).publish(store, BASELINE, CANDIDATE, evidence)
                self.assertEqual('open', result['status'], result)
                with self.assertRaisesRegex(ValueError, 'human review'):
                    require_deployable(candidate)
                body = next(body['body'] for method, path, body in github.calls if (method, path) == ('POST', '/pulls'))
                self.assertIn('fixture-primary', body)
                self.assertIn('http 503', body)
                self.assertIn('2.5', body)
                github.pull.update(state=state, merged=merged, head={'sha': head})
                github.calls.clear()
                if tampered:
                    (candidate / 'npm' / 'server.cjs').write_text(BEFORE)
                replies = StringIO()
                with patch.dict(os.environ, {'GP_REPO': github.repository}, clear=True), \
                        patch.object(source_fix, 'GitHub', return_value=github), \
                        patch('sys.stdin', StringIO()), redirect_stdout(replies):
                    java_tools.review_session(store, BASELINE)
                ready = json.loads(replies.getvalue())
                self.assertEqual(CANDIDATE, ready['candidate'])
                self.assertEqual(status, ready['llm_review']['status'])
                if not tampered:
                    self.assertEqual([('GET', '/pulls/7', None)], github.calls)
                if status == 'merged':
                    require_deployable(candidate)
                    with patch.object(control, 'release_dir', return_value=candidate / 'npm'), \
                            patch.object(control, 'docker') as docker:
                        control.build(CANDIDATE)
                        self.assertEqual('build', docker.call_args_list[0].args[0])
                    (candidate / 'npm' / 'server.cjs').write_text(BEFORE)
                    with self.assertRaisesRegex(ValueError, 'human review'):
                        require_deployable(candidate)
                else:
                    with self.assertRaisesRegex(ValueError, 'human review'):
                        require_deployable(candidate)
                self.assertEqual(prior, (store / 'active').resolve())

    def test_verified_llm_patch_stays_open_with_auto_merge_enabled(self):
        for checks in ('clean', 'blocked'):
            with self.subTest(checks=checks), TemporaryDirectory() as temporary:
                store = Path(temporary).resolve()
                versions = store / 'versions'
                for release, version, code in ((BASELINE, '2.1.3', BEFORE), (CANDIDATE, '4.0.10', AFTER)):
                    npm = versions / release / 'npm'
                    npm.mkdir(parents=True)
                    (npm / 'package.json').write_text(json.dumps({'dependencies': {'marked': version}}))
                    (npm / 'package-lock.json').write_text(json.dumps(
                        {'packages': {'node_modules/marked': {'version': version}}}))
                    (npm / 'server.cjs').write_text(code)
                active = store / 'active'
                (versions / CANDIDATE / 'scan').mkdir()
                (versions / CANDIDATE / REVIEW_ONLY).write_text('{}')
                active.symlink_to(versions / BASELINE)
                original = {file.name: file.read_text() for file in (versions / BASELINE / 'npm').iterdir()}
                github = ReviewGitHub(original, checks)
                evidence = {
                    'llm_patch': True, 'llm_patch_verified': True, 'model': 'fixture-model',
                    'files': {'server.cjs': AFTER}, 'test_output_before': 'test failed before patch',
                    'test_output_after': 'all tests passed after patch',
                    'changes': [{'ecosystem': 'npm', 'package': 'marked', 'from': '2.1.3', 'to': '4.0.10'}],
                    'cleared': [['npm', 'marked', ADVISORY]], 'scans_complete': True,
                    'tests_passed': True, 'remaining_findings': [],
                }
                env = {'GP_AUTO_MERGE': '1', 'GP_REPO': github.repository,
                       'GUARDPOLICY_RELEASE_STORE': str(store), 'GUARDPOLICY_BASELINE': BASELINE,
                       'GUARDPOLICY_CANDIDATE': CANDIDATE}
                stdout = StringIO()
                with patch.dict(os.environ, env, clear=True), patch.object(source_fix, 'GitHub', return_value=github), \
                        patch('sys.stdin', StringIO(json.dumps(evidence))), redirect_stdout(stdout):
                    source_fix.main()
                result = json.loads(stdout.getvalue())
                self.assertEqual(('open', 7), (result['status'], result.get('number')), result)
                self.assertEqual(versions / BASELINE, active.resolve())
                self.assertEqual(AFTER, github.files['server.cjs'])
                self.assertEqual('4.0.10', json.loads(github.files['package.json'])['dependencies']['marked'])
                pull, = [body for method, path, body in github.calls if (method, path) == ('POST', '/pulls')]
                self.assertIn('llm patch', pull['title'].lower())
                self.assertIn('needs review', pull['title'].lower())
                labels = [label for method, path, body in github.calls
                          if (method, path) == ('POST', '/issues/7/labels')
                          for label in (body['labels'] if isinstance(body, dict) else body)]
                self.assertIn('llm patch', ' '.join(labels).lower())
                self.assertIn('needs review', ' '.join(labels).lower())
                for detail in ('fixture-model', evidence['test_output_before'], evidence['test_output_after'],
                               ADVISORY, 'server.cjs', '-' + BEFORE, '+' + AFTER):
                    self.assertIn(detail, pull['body'])

    def test_candidate_test_container_has_no_network_or_secret_mounts_and_is_bounded(self):
        env = {'GP_HOST_STATE': '/fake/guardpolicy/state', 'GP_GEMINI_KEY_FILE': '/run/secrets/gemini-api-key'}
        with patch.dict(os.environ, env, clear=True), patch.object(control, 'release_dir'), \
                patch.object(control, 'route', return_value={'release': BASELINE, 'colour': 'blue'}), \
                patch.object(control, 'active_sandbox', return_value=Path(BASELINE)), \
                patch.object(control, 'inspect', return_value=None), patch.object(control, 'docker') as docker:
            control.run_test(CANDIDATE)
        docker.assert_called_once()
        args = docker.call_args.args
        image = args.index(control.NODE)
        options, command = args[:image], args[image + 1:]
        self.assertEqual('run', options[0])
        self.assertEqual('none', options[options.index('--network') + 1])
        self.assertIn('--read-only', options)
        self.assertGreater(int(options[options.index('--pids-limit') + 1]), 0)
        self.assertRegex(options[options.index('--memory') + 1], r'^[1-9][0-9]*[kmg]?$')
        self.assertIn('--cpus', options)
        self.assertGreater(float(options[options.index('--cpus') + 1]), 0)
        self.assertEqual('timeout', command[0])
        self.assertGreater(int(command[1]), 0)
        self.assertEqual(('npm', '--ignore-scripts', 'test'), command[2:])
        mounts = [options[i + 1] for i, arg in enumerate(options) if arg == '--mount']
        mount, = mounts
        self.assertIn(f"src={env['GP_HOST_STATE']}/releases/versions/{CANDIDATE}/npm", mount.split(','))
        self.assertIn('dst=/shop', mount.split(','))
        self.assertTrue({'-v', '--volume', '--volumes-from', '--env-file', '--privileged'}.isdisjoint(options))
        self.assertNotIn('/run/secrets', ' '.join(options))
        self.assertNotIn('GP_GEMINI_KEY_FILE', ' '.join(options))

    def test_image_cleanup_only_removes_images_of_deleted_candidates(self):
        kept, deleted = 'candidate-aaaaaaaaaaaa', 'candidate-bbbbbbbbbbbb'
        with TemporaryDirectory() as temporary, patch.object(control, 'STORE', Path(temporary)), \
                patch.object(control, 'docker') as docker:
            (Path(temporary) / 'versions' / kept).mkdir(parents=True)
            docker.return_value.stdout = f'baseline\n{kept}\n{deleted}\n<none>\n'
            control.remove_old_images()
            removed = [call.args[2] for call in docker.call_args_list if call.args[:2] == ('image', 'rm')]
        self.assertEqual([f'gp-demo-app:{deleted}'], removed)

