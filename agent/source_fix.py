"""Publish the committed npm dependency files and verified release evidence."""
from base64 import b64decode
from hashlib import sha1
import json
import os
from pathlib import Path
import re
import sys
from time import sleep
from urllib.parse import quote

from .github import GitHub, GitHubError

FILES = ('package.json', 'package-lock.json')
DEPENDENCY_GROUPS = ('dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies')
RELEASE = re.compile(r'(?:baseline|candidate-[0-9a-f]{12})')
SHA = re.compile(r'[0-9a-f]{40}')
NPM_NAME = re.compile(r'@?[A-Za-z0-9_][A-Za-z0-9_.-]*(?:/[A-Za-z0-9_][A-Za-z0-9_.-]*)?')
NPM_VERSION = re.compile(r'[0-9]+(?:\.[0-9]+){0,3}')


def git_sha(value):
    if not isinstance(value, str) or not SHA.fullmatch(value):
        raise GitHubError('GitHub returned an invalid Git object ID.')
    return value


def blob_sha(content):
    data = content.encode('utf-8')
    return sha1(f'blob {len(data)}\0'.encode() + data, usedforsecurity=False).hexdigest()


def release_files(store, name):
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
    return result


def read_evidence(evidence):
    if any(evidence[key] is not True for key in
           ('tests_passed', 'preflight_passed', 'activation_healthy', 'scans_complete')):
        raise ValueError('Unverified release.')
    if evidence['remaining_findings'] != 0:
        raise ValueError('The release has remaining advisories.')
    changes = sorted((row['package'], row['from'], row['to']) for row in evidence['changes']
                     if row['ecosystem'] == 'npm')
    if not changes or any(not NPM_NAME.fullmatch(name) or not NPM_VERSION.fullmatch(old)
                          or not NPM_VERSION.fullmatch(new) for name, old, new in changes):
        raise ValueError('Missing or invalid npm version evidence.')
    return changes


def pull_body(changes, evidence, release):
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
    lines.extend(['', '## Verification', '- npm test: passed', '- Candidate health: passed',
                  '- Post-switch proxy health: passed', '- Rescan: complete, 0 remaining advisories'])
    return '\n'.join(lines)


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
            changes = read_evidence(evidence)
            if not RELEASE.fullmatch(release or '') or release == baseline:
                raise ValueError('Invalid promoted release.')
            if (store / 'active').resolve(strict=True) != store / 'versions' / release:
                raise ValueError('Release is not active.')
            prior = release_files(store, baseline)
            fixed = release_files(store, release)
            fixed_pins = npm_pins(json.loads(fixed['package.json']))
            direct = [(name, new) for name, _, new in changes if fixed_pins.get(name) == new]
            if not direct:
                raise ValueError('No updated npm pin.')
            name, version = direct[0]
            branch = 'guardpolicy/fix-' + name.lstrip('@').replace('/', '-') + '-' + version
            title = f'Fix {name} to {version}' if len(changes) == 1 else f'Fix npm dependencies including {name} {version}'
            return self._publish(branch, title, pull_body(changes, evidence, release), prior, fixed, direct)
        except GitHubError as error:
            return self.result('failed', str(error))
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
            return self.result('failed', 'Source fix evidence or GitHub response was invalid.')

    def _publish(self, branch, title, body, prior, fixed, direct):
        request = self.github.request
        repo = request()
        default = repo['default_branch']
        base = self._ref(default)
        tree_sha, entries = self._tree(base)
        fixed_blobs = {file: blob_sha(fixed[file]) for file in FILES}
        prior_blobs = {file: blob_sha(prior[file]) for file in FILES}
        source_blobs = {file: self._manifest_blob(entries, file) for file in FILES}
        existing = self._existing_pull(branch, default)
        changed = [file for file in FILES if source_blobs[file] not in (prior_blobs[file], fixed_blobs[file])]
        current = {file: self._read_blob(source_blobs[file]) for file in changed}
        if changed:
            for file in FILES:
                if file not in current:
                    current[file] = json.loads(fixed[file] if source_blobs[file] == fixed_blobs[file] else prior[file])
        if source_blobs == fixed_blobs or (changed and self._already_fixed(current, direct)):
            if existing and existing['state'] == 'closed':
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
        if head is None:
            tree = request('/git/trees', method='POST', body={
                'base_tree': tree_sha,
                'tree': [{'path': file, 'mode': entries[file]['mode'], 'type': 'blob', 'content': fixed[file]}
                         for file in FILES if source_blobs[file] != fixed_blobs[file]],
            })
            commit = request('/git/commits', method='POST', body={
                'message': title, 'tree': git_sha(tree['sha']), 'parents': [base],
            })
            head = git_sha(commit['sha'])
            try:
                request('/git/refs', method='POST', body={'ref': 'refs/heads/' + branch, 'sha': head})
            except GitHubError as error:
                if error.status != 422 or (head := self._ref(branch, absent=True)) is None:
                    raise
        self._verify_branch(base, head, fixed_blobs)

        if existing is None:
            try:
                existing = request('/pulls', method='POST', body={
                    'head': branch, 'base': default, 'title': title, 'body': body,
                })
            except GitHubError as error:
                if error.status != 422 or (existing := self._existing_pull(branch, default)) is None:
                    raise
        self._use_number(existing)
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

    def _tree(self, commit):
        obj = self.github.request('/git/commits/' + commit)
        tree_sha = git_sha(obj['tree']['sha'])
        tree = self.github.request('/git/trees/' + tree_sha)
        if tree.get('truncated'):
            raise GitHubError('GitHub returned a truncated repository tree.')
        return tree_sha, {entry['path']: entry for entry in tree['tree']}

    @staticmethod
    def _manifest_blob(entries, file):
        entry = entries.get(file, {})
        if entry.get('type') != 'blob' or entry.get('mode') not in ('100644', '100755'):
            raise GitHubError('The repository is missing a regular npm manifest.')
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

    def _verify_branch(self, base, head, fixed_blobs):
        diff = self.github.request(f'/compare/{base}...{head}')
        if (diff['ahead_by'] != 1 or not diff['files']
                or any(file['filename'] not in FILES or file['status'] != 'modified' for file in diff['files'])):
            raise GitHubError('The fix branch contains unexpected changes.')
        _, entries = self._tree(head)
        if any(self._manifest_blob(entries, file) != fixed_blobs[file] for file in FILES):
            raise GitHubError('The fix branch does not match the verified release.')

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


def main():
    try:
        github = GitHub(os.environ.get('GP_REPO'))
        publisher = SourceFix(github, auto_merge=os.environ.get('GP_AUTO_MERGE', '1') == '1')
        result = publisher.publish(Path(os.environ['GUARDPOLICY_RELEASE_STORE']),
                                   os.environ['GUARDPOLICY_BASELINE'], os.environ['GUARDPOLICY_CANDIDATE'],
                                   json.load(sys.stdin))
    except GitHubError as error:
        result = {'status': 'failed', 'message': str(error)}
    except (ValueError, KeyError, RecursionError):
        result = {'status': 'failed', 'message': 'Source fix configuration or evidence was invalid.'}
    print(json.dumps(result))


if __name__ == '__main__':
    main()
