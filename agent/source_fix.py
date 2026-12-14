"""Publish verified npm dependency updates and review-only source repairs."""
from base64 import b64decode
from difflib import unified_diff
from hashlib import sha1
import json
import os
from pathlib import Path
import re
import sys
from time import sleep
from urllib.parse import quote

from .config import ADMIN_MODEL_NAME, MODEL_NAME, effective_settings, state_directory
from .controller import write_report
from .github import GitHub, GitHubError
from .llm_repair import bounded_text, checked_files, read_app_file
from .release import REVIEW_APPROVED, REVIEW_ONLY, require_deployable, review_fingerprint, review_path

FILES = ('package.json', 'package-lock.json')
DEPENDENCY_GROUPS = ('dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies')
RELEASE = re.compile(r'(?:baseline|candidate-[0-9a-f]{12})')
SHA = re.compile(r'[0-9a-f]{40}')
NPM_NAME = re.compile(r'@?[A-Za-z0-9_][A-Za-z0-9_.-]*(?:/[A-Za-z0-9_][A-Za-z0-9_.-]*)?')
NPM_VERSION = re.compile(r'[0-9]+(?:\.[0-9]+){0,3}')
REVIEW_LABELS = ('LLM patch', 'needs review')


def git_sha(value):
    if not isinstance(value, str) or not SHA.fullmatch(value):
        raise GitHubError('GitHub returned an invalid Git object ID.')
    return value


def blob_sha(content):
    data = content.encode('utf-8')
    return sha1(f'blob {len(data)}\0'.encode() + data, usedforsecurity=False).hexdigest()


def release_files(store, name, sources=()):
    if not RELEASE.fullmatch(name or ''):
        raise ValueError('Invalid release ID.')
    root = store / 'versions' / name / 'npm'
    if root.resolve(strict=True) != root or not root.is_dir():
        raise ValueError('Invalid release source directory.')
    result = {}
    for file in FILES:
        path = root / file
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 1024 * 1024:
            raise ValueError('Invalid or oversized npm manifest.')
        result[file] = path.read_bytes().decode('utf-8')
    result.update({file: read_app_file(root, file) for file in sources})
    return result


def read_evidence(evidence, llm_patch):
    checks = ['tests_passed', 'scans_complete']
    checks.extend(['llm_patch_verified'] if llm_patch else ['preflight_passed', 'activation_healthy'])
    if any(evidence[key] is not True for key in checks):
        raise ValueError('Unverified release.')
    cleared, remaining = ({tuple(row) for row in evidence[key]} for key in ('cleared', 'remaining_findings'))
    if not cleared or cleared & remaining:
        raise ValueError('The release did not remove an advisory.')
    changes = sorted((row['package'], row['from'], row['to']) for row in evidence['changes']
                     if row['ecosystem'] == 'npm')
    if not changes or any(not NPM_NAME.fullmatch(name) or not NPM_VERSION.fullmatch(old)
                          or not NPM_VERSION.fullmatch(new) for name, old, new in changes):
        raise ValueError('Missing or invalid npm version evidence.')
    return changes


def pull_body(changes, evidence, release, llm_patch, prior, fixed):
    alert = evidence.get('alert') or {}
    number = alert.get('number')
    advisories = ', '.join(f'`{item}`' for item in alert.get('advisoryIds', ()))
    trigger = f'Dependabot alert #{number}' if number else 'Scan with no recorded alert number'
    lines = [f'Verified GuardPolicy release `{release}`.', '',
             f'- Alert: {trigger}', f'- Advisory IDs: {advisories or "See cleared advisories below"}',
             '', '## Dependency updates']
    lines.extend(f'- `{name}`: `{old}` -> `{new}`' for name, old, new in changes)
    lines.extend(['', '## Cleared advisories'])
    lines.extend(f'- `{advisory}` for `{package}` ({ecosystem})'
                 for ecosystem, package, advisory in sorted(evidence['cleared']))
    remaining = sorted(evidence['remaining_findings'])
    if remaining:
        lines.extend(['', '## Still open, needs a person'])
        lines.extend(f'- `{advisory}` for `{package}` ({ecosystem})' for ecosystem, package, advisory in remaining)
    lines.extend(['', '## Verification', '- npm test: passed',
                  f'- Rescan: complete, no new advisories, {len(remaining)} remaining'])
    if llm_patch:
        lines.extend(['', 'This LLM patch needs human review. The baseline is still active.',
                      f'Model: `{evidence["model"]}`',
                      '', '### Model attempts', '', attempt_log(evidence.get('llm_attempts', [])),
                      '', '### Test output before repair', '', code_block(evidence['test_output_before'], 8192),
                      '', '### Test output after repair', '', code_block(evidence['test_output_after'], 8192),
                      '', '### Diff', '', code_block(patch_diff(prior, fixed), 32 * 1024)])
    else:
        lines.extend(['- Candidate health: passed', '- Post-switch proxy health: passed'])
    return '\n'.join(lines)


def patch_diff(prior, fixed):
    lines = []
    for file in sorted(fixed, key=lambda name: (name in FILES, name)):
        lines.extend(unified_diff(prior[file].splitlines(), fixed[file].splitlines(),
                                  fromfile=f'a/{file}', tofile=f'b/{file}', lineterm=''))
    return '\n'.join(lines)


def code_block(value, limit):
    # Indented code blocks keep Markdown in untrusted output inert.
    indent = '\n'.join('    ' + line for line in bounded_text(value, limit).splitlines())
    text = bounded_text(indent, limit)
    return text if text == indent and len(value.encode('utf-8')) <= limit else text + '\n    [output truncated]'


def attempt_log(attempts):
    lines = []
    for attempt in attempts:
        reason = attempt.get('reason')
        line = f'{attempt["model"]}: {attempt["outcome"]} ({attempt["elapsed_seconds"]} s)'
        lines.append(f'{line} - {reason}' if reason else line)
    return code_block('\n'.join(lines), 8192) if lines else 'No model requests recorded for this proposal.'


def npm_pins(manifest):
    return {name: version for group in DEPENDENCY_GROUPS
            for name, version in manifest.get(group, {}).items()}


class SourceFix:
    def __init__(self, github, *, auto_merge=True, wait=sleep):
        self.github = github
        self.auto_merge = auto_merge
        self.wait = wait
        self.number = None

    def result(self, status, message):
        result = {'status': status, 'message': message}
        if self.number is not None:
            result.update(number=self.number, url=f'https://github.com/{self.github.repository}/pull/{self.number}')
        return result

    def publish(self, store, baseline, release, evidence):
        self.number = None
        try:
            llm_patch = evidence.get('llm_patch', False)
            if type(llm_patch) is not bool:
                raise ValueError('Invalid LLM patch flag.')
            changes = read_evidence(evidence, llm_patch)
            if not RELEASE.fullmatch(baseline or '') or not RELEASE.fullmatch(release or '') or release == baseline:
                raise ValueError('Invalid candidate release.')
            active = baseline if llm_patch else release
            if (store / 'active').resolve(strict=True) != store / 'versions' / active:
                raise ValueError('Unexpected active release.')
            sources = {}
            review = None
            if llm_patch:
                sources = evidence['files']
                checked_files([{'path': path, 'contents': text} for path, text in sources.items()], sources)
                if not (MODEL_NAME.fullmatch(evidence['model']) or ADMIN_MODEL_NAME.fullmatch(evidence['model'])):
                    raise ValueError('Invalid repair model.')
                staged = store / 'versions' / release
                if not (staged / REVIEW_ONLY).is_file():
                    raise ValueError('Missing staged LLM review marker.')
                review = {
                    'candidate': release, 'repository': self.github.repository,
                    'fingerprint': review_fingerprint(staged), 'attempts': evidence.get('llm_attempts', []),
                }
            else:
                require_deployable(store / 'versions' / release)
            prior = release_files(store, baseline, sources)
            fixed = release_files(store, release, sources)
            if llm_patch and (any(fixed[file] != contents for file, contents in sources.items())
                              or all(prior[file] == fixed[file] for file in sources)):
                raise ValueError('The candidate does not contain the verified source changes.')
            fixed_pins = npm_pins(json.loads(fixed['package.json']))
            direct = [(name, new) for name, _, new in changes if fixed_pins.get(name) == new]
            if not direct:
                raise ValueError('No updated npm pin.')
            name, version = direct[0]
            branch = name.lstrip('@').replace('/', '-') + '-' + version
            title = f'Fix {name} to {version}' if len(changes) == 1 else f'Fix npm dependencies including {name} {version}'
            if llm_patch:
                branch = 'guardpolicy/llm-' + branch + '-' + release.removeprefix('candidate-')
                title = 'LLM patch, needs review: ' + title
            else:
                branch = 'guardpolicy/fix-' + branch
            body = pull_body(changes, evidence, release, llm_patch, prior, fixed)
            record = (review_path(store, baseline), review) if review is not None else None
            return self._publish(branch, title, body, prior, fixed, direct, record)
        except GitHubError as error:
            return self.result('failed', str(error))
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
            return self.result('failed', 'Source fix evidence or GitHub response was invalid.')

    def _publish(self, branch, title, body, prior, fixed, direct, review):
        llm_patch = review is not None
        request = self.github.request
        repo = request()
        default = repo['default_branch']
        base = self._ref(default)
        recursive = any('/' in file for file in fixed)
        tree_sha, entries = self._tree(base, recursive=recursive)
        fixed_blobs = {file: blob_sha(contents) for file, contents in fixed.items()}
        prior_blobs = {file: blob_sha(contents) for file, contents in prior.items()}
        source_blobs = {file: self._regular_blob(entries, file) for file in fixed}
        existing = self._existing_pull(branch, default)
        changed = [file for file in fixed if source_blobs[file] not in (prior_blobs[file], fixed_blobs[file])]
        if llm_patch and changed:
            raise GitHubError('The app repository diverged from the verified baseline.')
        current = {file: self._read_blob(source_blobs[file]) for file in changed}
        if changed:
            for file in FILES:
                if file not in current:
                    current[file] = json.loads(fixed[file] if source_blobs[file] == fixed_blobs[file] else prior[file])
        if source_blobs == fixed_blobs or (changed and self._already_fixed(current, direct)):
            if not llm_patch and existing and existing['state'] == 'closed':
                self._use_number(existing)
                if request(f'/pulls/{self.number}').get('merged') is True:
                    return self.result('merged', 'The source fix was already merged.')
                self.number = None
            return self.result('already_fixed', 'The default branch already has the source fix.')
        if existing and existing['state'] == 'closed':
            self._use_number(existing)
            return self.result('closed', 'The existing pull request is closed.')
        if existing:
            self._use_number(existing)
        if any(current[file] not in (json.loads(prior[file]), json.loads(fixed[file])) for file in changed):
            raise GitHubError('Source manifests diverged from the deployed baseline.')

        head = self._ref(branch, absent=True)
        if llm_patch and head is not None:
            raise GitHubError('The review branch already exists without a recorded agent push.')
        if head is None:
            tree = request('/git/trees', method='POST', body={
                'base_tree': tree_sha,
                'tree': [{'path': file, 'mode': entries[file]['mode'], 'type': 'blob', 'content': fixed[file]}
                         for file in fixed if source_blobs[file] != fixed_blobs[file]],
            })
            commit = request('/git/commits', method='POST', body={
                'message': title, 'tree': git_sha(tree['sha']), 'parents': [base],
            })
            head = git_sha(commit['sha'])
            try:
                request('/git/refs', method='POST', body={'ref': 'refs/heads/' + branch, 'sha': head})
            except GitHubError as error:
                if llm_patch or error.status != 422 or (head := self._ref(branch, absent=True)) is None:
                    raise
        self._verify_branch(base, head, fixed_blobs, recursive=recursive)

        if existing is None:
            try:
                existing = request('/pulls', method='POST', body={
                    'head': branch, 'base': default, 'title': title, 'body': body,
                })
            except GitHubError as error:
                if error.status != 422 or (existing := self._existing_pull(branch, default)) is None:
                    raise
        self._use_number(existing)
        if llm_patch:
            path, receipt = review
            write_report(path, {**receipt, 'number': self.number, 'head': head})
            return self._review(head)
        if not self.auto_merge:
            return self.result('open', 'Pull request ready for review.')
        return self._merge(head, repo.get('allow_auto_merge') is True)

    def _ref(self, branch, *, absent=False):
        try:
            ref = self.github.request('/git/ref/heads/' + quote(branch, safe='/'))
            return git_sha(ref['object']['sha'])
        except GitHubError as error:
            if absent and error.status == 404:
                return None
            raise

    def _tree(self, commit, *, recursive=False):
        obj = self.github.request('/git/commits/' + commit)
        tree_sha = git_sha(obj['tree']['sha'])
        path = '/git/trees/' + tree_sha
        tree = self.github.request(path, query={'recursive': 1}) if recursive else self.github.request(path)
        if tree.get('truncated'):
            raise GitHubError('GitHub returned a truncated repository tree.')
        return tree_sha, {entry['path']: entry for entry in tree['tree']}

    @staticmethod
    def _regular_blob(entries, file):
        entry = entries.get(file, {})
        if entry.get('type') != 'blob' or entry.get('mode') not in ('100644', '100755'):
            raise GitHubError('The repository is missing a regular file from the verified release.')
        return git_sha(entry['sha'])

    @staticmethod
    def _already_fixed(current, direct):
        pins = npm_pins(current['package.json'])
        packages = current['package-lock.json'].get('packages', {})
        return all(pins.get(name) == version
                   and packages.get('node_modules/' + name, {}).get('version') == version
                   for name, version in direct)

    def _read_blob(self, sha):
        blob = self.github.request('/git/blobs/' + sha)
        if blob['encoding'] != 'base64':
            raise GitHubError('GitHub returned an unsupported manifest encoding.')
        return json.loads(b64decode(blob['content']))

    def _existing_pull(self, branch, default):
        owner = self.github.repository.split('/')[0]
        return next(self.github.pages('/pulls', head=f'{owner}:{branch}', base=default, state='all'), None)

    def _use_number(self, pull):
        number = pull['number']
        if type(number) is not int or number < 1:
            raise GitHubError('GitHub returned an invalid pull request number.')
        self.number = number

    def _verify_branch(self, base, head, fixed_blobs, *, recursive):
        diff = self.github.request(f'/compare/{base}...{head}')
        if (diff['ahead_by'] != 1 or not diff['files']
                or any(file['filename'] not in fixed_blobs or file['status'] != 'modified' for file in diff['files'])):
            raise GitHubError('The fix branch contains unexpected changes.')
        _, entries = self._tree(head, recursive=recursive)
        if any(self._regular_blob(entries, file) != sha for file, sha in fixed_blobs.items()):
            raise GitHubError('The fix branch does not match the verified release.')

    def _review(self, head):
        request = self.github.request
        pull = request(f'/pulls/{self.number}')
        if pull['state'] == 'closed':
            return self.result('closed', 'The review pull request is closed.')
        if pull['head']['sha'] != head:
            raise GitHubError('The review pull request head changed.')
        path = f'/issues/{self.number}/labels'
        try:
            request(path, method='POST', body={'labels': REVIEW_LABELS})
        except GitHubError as error:
            if error.status not in (404, 422):
                raise
            for name in REVIEW_LABELS:
                try:
                    request('/labels', method='POST', body={'name': name, 'color': 'bfdadc'})
                except GitHubError as creation_error:
                    if creation_error.status != 422:
                        raise
            request(path, method='POST', body={'labels': REVIEW_LABELS})
        return self.result('open', 'LLM patch ready for human review.')

    def _merge(self, head, allow_auto_merge):
        path = f'/pulls/{self.number}'
        for attempt in range(4):
            pull = self.github.request(path)
            if pull.get('merged') is True:
                return self.result('merged', 'The source fix was squash-merged.')
            if pull['state'] == 'closed':
                return self.result('closed', 'The pull request was closed.')
            if pull['head']['sha'] != head:
                raise GitHubError('The pull request head changed before merge.')
            if pull.get('auto_merge'):
                return self.result('queued', 'GitHub is waiting to squash-merge the pull request.')
            if pull.get('mergeable') is True and pull.get('mergeable_state') not in (
                    'blocked', 'behind', 'draft', 'dirty', 'unknown'):
                try:
                    merged = self.github.request(path + '/merge', method='PUT',
                                                 body={'sha': head, 'merge_method': 'squash'})
                    if merged.get('merged') is True:
                        return self.result('merged', 'The source fix was squash-merged.')
                except GitHubError as error:
                    if error.status not in (405, 409):
                        raise
            if attempt < 3:
                self.wait(2)
        if allow_auto_merge and pull.get('mergeable') is not False:
            self.github.enable_squash_auto_merge(pull['node_id'])
            return self.result('queued', 'GitHub will squash-merge once required checks pass.')
        return self.result('open', 'GitHub has not allowed squash merge.')


def check_review(staged, receipt):
    """Check the repository-scoped PR and save approval for a matching merged head."""
    result = {}
    try:
        github = GitHub(os.environ.get('GP_REPO'))
        if github.repository != receipt['repository']:
            raise ValueError('Review repository changed.')
        number = receipt['number']
        if type(number) is not int or number < 1:
            raise ValueError('Invalid review pull request number.')
        head = git_sha(receipt['head'])
        result = {'number': number, 'url': f'https://github.com/{github.repository}/pull/{number}'}
        if not (staged / REVIEW_ONLY).is_file() or receipt['fingerprint'] != review_fingerprint(staged):
            return {**result, 'status': 'failed', 'message': 'The staged candidate changed after LLM review publication.'}
        pull = github.request(f'/pulls/{number}')
        if (type(pull['number']) is not int or pull['number'] != number
                or pull['state'] not in ('open', 'closed') or type(pull['merged']) is not bool):
            raise ValueError('Invalid review pull request state.')
        if pull['state'] == 'closed' and not pull['merged']:
            return {**result, 'status': 'closed', 'message': 'GitHub closed the LLM pull request without merging.'}
        if git_sha(pull['head']['sha']) != head:
            message = ('GitHub merged the LLM pull request with a different head SHA.' if pull['merged']
                       else 'The LLM pull request has a different head SHA.')
            return {**result, 'status': 'head_changed', 'message': message}
        if pull['state'] == 'closed' and pull['merged']:
            write_report(staged / REVIEW_APPROVED, {key: receipt[key] for key in
                         ('candidate', 'repository', 'number', 'head', 'fingerprint')})
            return {**result, 'status': 'merged', 'message': 'GitHub merged the verified LLM pull request head.'}
        return {**result, 'status': 'open', 'message': 'Waiting for GitHub to merge the verified LLM pull request.'}
    except GitHubError as error:
        return {**result, 'status': 'failed',
                'message': f'Could not confirm LLM pull request approval. {error}'}
    except (ValueError, KeyError, TypeError, OSError, AttributeError):
        return {**result, 'status': 'failed',
                'message': 'Could not confirm LLM approval from the recorded review and GitHub response.'}


def main():
    try:
        github = GitHub(os.environ.get('GP_REPO'))
        publisher = SourceFix(github, auto_merge=effective_settings(state_directory())['auto_merge'])
        result = publisher.publish(Path(os.environ['GUARDPOLICY_RELEASE_STORE']),
                                   os.environ['GUARDPOLICY_BASELINE'], os.environ['GUARDPOLICY_CANDIDATE'],
                                   json.load(sys.stdin))
    except GitHubError as error:
        result = {'status': 'failed', 'message': str(error)}
    except (ValueError, KeyError, OSError, RecursionError):
        result = {'status': 'failed', 'message': 'Source fix configuration or evidence was invalid.'}
    print(json.dumps(result))


if __name__ == '__main__':
    main()
