"""Promote a verified release in a local release store, with automatic rollback."""
from pathlib import Path
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
from hashlib import file_digest, sha256
import json
import os
import stat
import subprocess
import sys
import uuid

from .controller import check_candidate, scan, write_report

REVIEW_ONLY = '.llm-review-only'
REVIEW_APPROVED = '.llm-review-approved'


def review_path(store, baseline):
    """Locate the published review for an active baseline."""
    return store / 'llm-repair' / 'reviews' / (baseline + '.json')


def review_fingerprint(candidate):
    """Bind approval to the staged application, installed dependencies and scan inventory."""
    digest = sha256()
    for name in ('npm', 'scan'):
        root = candidate / name
        if root.is_symlink() or not root.is_dir():
            raise ValueError('Invalid staged review directory')
        for path in sorted(root.rglob('*')):
            mode = path.lstat().st_mode
            data = ''
            if stat.S_ISLNK(mode):
                data = os.readlink(path)
            elif stat.S_ISREG(mode):
                with path.open('rb') as stream:
                    data = file_digest(stream, 'sha256').hexdigest()
            elif not stat.S_ISDIR(mode):
                raise ValueError('Invalid file in staged review')
            digest.update(json.dumps([path.relative_to(candidate).as_posix(), mode, data]).encode() + b'\n')
    return digest.hexdigest()


def require_deployable(candidate):
    """Require a matching GitHub review receipt for an LLM candidate."""
    if not os.path.lexists(candidate / REVIEW_ONLY):
        return
    approval_path = candidate / REVIEW_APPROVED
    try:
        if not approval_path.is_symlink():
            approval = json.loads(approval_path.read_text())
            if (approval['candidate'] == candidate.name
                    and approval['fingerprint'] == review_fingerprint(candidate)):
                return
    except (OSError, ValueError, KeyError, TypeError):
        pass
    raise ValueError('LLM patch requires human review of the staged files before deployment.')


def activate(store, target):
    """Move the active pointer and remember the release that it leaves, for a later rollback."""
    pointer = store / 'active'
    if pointer.is_symlink() and pointer.resolve() != target.resolve():
        _link(store / 'previous', pointer.resolve())
    _link(pointer, target)


def _link(pointer, target):
    temporary = pointer.with_name('.active-' + uuid.uuid4().hex)
    try:
        temporary.symlink_to(target, target_is_directory=True)
        os.replace(temporary, pointer)
    finally:
        temporary.unlink(missing_ok=True)


def _check(command, path, phase, timeout=120):
    if not isinstance(command, list) or not command or any(type(part) is not str for part in command):
        raise ValueError('Check commands must be nonempty argument arrays')
    # These commands are selected by the operator, never read from findings or DSL.
    env = dict(os.environ, GUARDPOLICY_PHASE=phase, GUARDPOLICY_RELEASE=str(path))
    try:
        process = subprocess.run(command, cwd=path, env=env, timeout=timeout, check=False, stdout=sys.stderr)
        return process.returncode == 0
    except (subprocess.TimeoutExpired, OSError):
        return False


@contextmanager
def locked_release(store: Path, name: str, expected_active: Path | None = None):
    """Validate release paths and hold the pointer lock throughout a transaction."""
    store = store.resolve(strict=True)
    versions = (store / 'versions').resolve(strict=True)
    active = store / 'active'
    candidate = versions / name
    if candidate.parent != versions or name in ('', '.', '..') or candidate.is_symlink():
        raise ValueError('Candidate must be a direct release directory')
    candidate = candidate.resolve(strict=True)
    with (store / '.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if not active.is_symlink():
            raise ValueError('Release store must have a baseline active symlink')
        prior = active.resolve(strict=True)
        if prior.parent != versions or prior == candidate:
            raise ValueError('Expected distinct active and candidate releases within the store')
        if expected_active is not None and prior != expected_active:
            raise ValueError('Active release changed while preparing the update')
        yield active, prior, candidate


def promote(store: Path, name: str, checks: Path, *, inventory_subdir=None, update_evidence=None,
            expected_active: Path | None = None, test_timeout=120):
    """Scan and check a staged release, then atomically update the active pointer."""
    config = json.loads(checks.read_text())
    with locked_release(store, name, expected_active) as (active, prior, candidate):
        require_deployable(candidate)

        def inventory_path(release):
            if inventory_subdir is None:
                return release
            directory = (release / inventory_subdir).resolve(strict=True)
            if not directory.is_relative_to(release) or directory == release:
                raise ValueError('Inventory directory must be inside the release')
            return directory

        baseline = scan(inventory_path(prior))
        tests = _check(config['test'], candidate, 'test', timeout=test_timeout)
        ready = tests and _check(config['health'], candidate, 'preflight')
        updated = scan(inventory_path(candidate))
        result = check_candidate(baseline, updated, tests_passed=tests, health_ok=ready)
        if result['status'] == 'eligible':
            _link(active, candidate)
            healthy = False
            try:
                healthy = _check(config['health'], active, 'active')
            finally:
                if healthy:
                    _link(store / 'previous', prior)
                else:
                    _link(active, prior)
            result['status'] = 'promoted' if healthy else 'rolled_back'
            result['activation_health_ok'] = healthy
        result['active'] = active.resolve().name
        result['candidate'] = candidate.name
        result['timestamp'] = datetime.now(timezone.utc).isoformat()
        if update_evidence is not None:
            result['update_evidence'] = {
                **update_evidence,
                'before_advisories': len(baseline['findings']),
                'after_advisories': len(updated['findings']),
            }
        write_report(store / 'history' / (uuid.uuid4().hex + '.json'), result)
        write_report(store / 'release-result.json', result)
        return result
