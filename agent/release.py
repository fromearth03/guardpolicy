"""Promote a verified release in a local release store, with automatic rollback."""
from pathlib import Path
from datetime import datetime, timezone
import fcntl
import json
import os
import subprocess
import sys
import uuid

from .controller import check_candidate, scan, write_report


def _link(pointer, target):
    temporary = pointer.with_name('.active-' + uuid.uuid4().hex)
    try:
        temporary.symlink_to(target, target_is_directory=True)
        os.replace(temporary, pointer)
    finally:
        temporary.unlink(missing_ok=True)


def _check(command, path, phase):
    if not isinstance(command, list) or not command or any(type(part) is not str for part in command):
        raise ValueError('Check commands must be nonempty argument arrays')
    # These commands are selected by the operator, never read from findings or DSL.
    env = dict(os.environ, GUARDPOLICY_PHASE=phase, GUARDPOLICY_RELEASE=str(path))
    try:
        process = subprocess.run(command, cwd=path, env=env, timeout=120, check=False, stdout=sys.stderr)
        return process.returncode == 0
    except (subprocess.TimeoutExpired, OSError):
        return False


def promote(store: Path, name: str, checks: Path):
    """Scan and check a staged release, then atomically update the active pointer."""
    store = store.resolve(strict=True)
    versions = (store / 'versions').resolve(strict=True)
    active = store / 'active'
    candidate = versions / name
    if candidate.parent != versions or name in ('', '.', '..') or candidate.is_symlink():
        raise ValueError('Candidate must be a direct release directory')
    candidate = candidate.resolve(strict=True)
    config = json.loads(checks.read_text())
    with (store / '.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if not active.is_symlink():
            raise ValueError('Release store must have a baseline active symlink')
        prior = active.resolve(strict=True)
        if prior.parent != versions or prior == candidate:
            raise ValueError('Expected distinct active and candidate releases within the store')
        baseline = scan(prior)
        tests = _check(config['test'], candidate, 'test')
        ready = tests and _check(config['health'], candidate, 'preflight')
        updated = scan(candidate)
        result = check_candidate(baseline, updated, tests_passed=tests, health_ok=ready)
        if result['status'] == 'eligible':
            _link(active, candidate)
            healthy = False
            try:
                healthy = _check(config['health'], active, 'active')
            finally:
                if not healthy:
                    _link(active, prior)
            result['status'] = 'promoted' if healthy else 'rolled_back'
        result['active'] = active.resolve().name
        result['candidate'] = candidate.name
        result['timestamp'] = datetime.now(timezone.utc).isoformat()
        write_report(store / 'history' / (uuid.uuid4().hex + '.json'), result)
        write_report(store / 'release-result.json', result)
        return result
