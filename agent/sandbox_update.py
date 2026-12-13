"""Build and verify real dependency updates for GuardPolicy's owned sandbox."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import fcntl
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
from tempfile import mkdtemp
from urllib.parse import quote
from uuid import uuid4

from .controller import scan, write_report
from .feeds import FeedError, fetch_json
from .inventory import collect
from .release import REVIEW_APPROVED, REVIEW_ONLY, promote
from .sandbox_packages import (LAYOUT, available_versions, direct_dependencies, ignore_build_outputs,
                               package_inventory, package_name, update_pin)

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / 'fixtures' / 'auto-update'
OSV_QUERY = 'https://api.osv.dev/v1/query'
NAME = re.compile(r'@?[A-Za-z0-9_][A-Za-z0-9_.-]*(?:/[A-Za-z0-9_][A-Za-z0-9_.-]*)*')
MAVEN_NAME = re.compile(r'[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*:[A-Za-z0-9_][A-Za-z0-9_.-]*')
CANDIDATE = re.compile(r'candidate-[0-9a-f]{12}')
KEEP_CANDIDATES = 5
# Failures of one package. Other packages can still be updated.
UPDATE_ERRORS = (ValueError, KeyError, TypeError, OSError, FeedError, subprocess.SubprocessError)
VERSION = re.compile(r'v?[0-9]+(?:\.[0-9]+){0,3}')


def generate_inventory(release, *, demo_baseline=False, changes=()):
    components = []
    for item in package_inventory(release, demo_baseline=demo_baseline, changes=changes):
        purl_type = LAYOUT[item.ecosystem][2]
        name = item.name.replace(':', '/', 1) if item.ecosystem == 'Maven' else item.name
        purl = f"pkg:{purl_type}/{quote(name, safe='/')}@{quote(item.version, safe='')}"
        components.append({'type': 'library', 'name': item.name, 'version': item.version, 'purl': purl})
    if not components:
        raise ValueError('No supported sandbox dependencies resolved')
    inventory_folder = release / 'scan'
    write_report(inventory_folder / 'bom.json', {
        'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'version': 1, 'components': components,
    })
    return inventory_folder


def version_key(value):
    if not isinstance(value, str) or not VERSION.fullmatch(value):
        return None
    parts = tuple(map(int, value.removeprefix('v').split('.')))
    return parts + (0,) * (4 - len(parts))


def advisory_ids(ecosystem, package, version):
    """Return the identifiers of the active advisories that match one exact version."""
    result = fetch_json(OSV_QUERY, {
        'package': {'name': package, 'ecosystem': ecosystem}, 'version': version,
    })
    if (not isinstance(result, dict) or result.get('error') or result.get('next_page_token')
            or not isinstance(result.get('vulns', []), list)):
        raise ValueError('OSV could not verify the new version')
    return {item['id'] for item in result.get('vulns', []) if not item.get('withdrawn')}


def plan_updates(report, direct_packages, available, lookup=advisory_ids, *, allow_major_upgrade=False):
    """Return the possible updates, and the reason for each package that cannot be updated."""
    if report['status'] == 'incomplete':
        raise ValueError('The baseline inventory must scan completely before updating')
    installed = {(row['ecosystem'], row['name'], row['version'])
                 for row in report['inventory']['dependencies']}
    groups = {}
    for finding in report['findings']:
        key = finding['ecosystem'], finding['package'], finding['version']
        if key not in installed:
            raise ValueError('A finding does not match the baseline inventory')
        groups.setdefault(key, []).append(finding)

    def plan(entry):
        (ecosystem, name, version), findings = entry
        try:
            pattern = MAVEN_NAME if ecosystem == 'Maven' else NAME
            if (ecosystem, package_name(ecosystem, name)) not in direct_packages or not pattern.fullmatch(name):
                raise ValueError('it is not a direct dependency that this agent can edit')
            return _choose_update(ecosystem, name, version, findings, available=available, lookup=lookup,
                                  allow_major_upgrade=allow_major_upgrade)
        except UPDATE_ERRORS as error:
            return error

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = dict(zip(sorted(groups), pool.map(plan, sorted(groups.items()))))
    return ([result for result in results.values() if isinstance(result, dict)],
            {key: reason(result) for key, result in results.items() if isinstance(result, Exception)})


def reason(error):
    return str(error) if isinstance(error, (ValueError, FeedError)) else 'the package manager reported an error'


def _choose_update(ecosystem, name, original, findings, *, available, lookup, allow_major_upgrade):
    """Choose a version without advisories, or else the one that removes the most and adds none."""
    current = version_key(original)
    if not any(finding['fixed_versions'] for finding in findings):
        raise ValueError('its maintainers have not published a fix')
    if current is None or not any('stage_patch' in item['policy']['actions'] for item in findings):
        raise ValueError('the policy did not approve an update')
    known = {item['id'] for item in findings}
    fixes = {key for finding in findings for version in finding['fixed_versions']
             if (key := version_key(version)) and key > current}
    listed = {key for key in fixes if key[0] == current[0]}
    published = {value.removeprefix('v') for value in available(ecosystem, name) if version_key(value)}
    exact_fixes = {value for value in published if version_key(value) in listed}
    better = {}

    def release_order(value):
        return version_key(value), value

    def first_clean(versions):
        for version in versions:
            left = lookup(ecosystem, name, version)
            if not left:
                return version
            if left < known:
                better[version] = left
        return None

    versions = sorted(exact_fixes, key=release_order)
    # A listed fix may still match another advisory. Check newer same-major releases too.
    if listed:
        first_fix = min(listed)
        later = {value for value in published - exact_fixes
                 if version_key(value)[0] == current[0] and version_key(value) >= first_fix}
        versions.extend(sorted(later, key=release_order, reverse=True)[:8])
    change = {'ecosystem': ecosystem, 'package': name, 'from': original, 'advisories': sorted(known)}
    if (candidate := first_clean(versions)) is not None:
        return {**change, 'to': candidate}
    if allow_major_upgrade:
        major_fixes = fixes - listed
        exact = {value for value in published if version_key(value) in major_fixes}
        first_fix = min(major_fixes) if major_fixes else current
        later = {value for value in published - exact
                 if version_key(value)[0] > current[0] and version_key(value) >= first_fix}
        versions = sorted(exact, key=release_order) + sorted(later, key=release_order, reverse=True)[:8]
        if (candidate := first_clean(versions)) is not None:
            return {**change, 'to': candidate, 'major_upgrade': True}
    if better:
        # Prefer fewer advisories, then the same major version, then the smallest step.
        candidate = min(better, key=lambda value: (len(better[value]), version_key(value)[0], release_order(value)))
        change |= {'to': candidate, 'remaining': sorted(better[candidate])}
        return change | ({'major_upgrade': True} if version_key(candidate)[0] != current[0] else {})
    scope = 'version' if allow_major_upgrade else 'version with the same major number'
    raise ValueError(f'no published {scope} has fewer known advisories')


def prepare_sandbox(output: Path):
    """Install a fresh, isolated copy of the demo application."""
    output.mkdir(parents=True, exist_ok=True)
    store = Path(mkdtemp(prefix='sandbox-', dir=output.resolve()))
    baseline = store / 'versions/baseline'
    shutil.copytree(FIXTURE, baseline)
    generate_inventory(baseline, demo_baseline=True)
    (store / 'active').symlink_to(baseline, target_is_directory=True)
    write_report(store / 'checks.json', {
        'test': [sys.executable, 'test_release.py'], 'health': [sys.executable, 'health.py'],
    })
    return store


def active_sandbox(store: Path):
    """Resolve the current release of an operator-selected sandbox."""
    pointer = store / 'active'
    baseline = pointer.resolve(strict=True)
    if not pointer.is_symlink() or baseline.parent != store.resolve() / 'versions':
        raise ValueError('Sandbox needs an active release within its versions directory')
    return baseline


def scan_sandbox(store):
    baseline = active_sandbox(store)
    report = scan(baseline / 'scan')
    report['project'] = store.name
    return baseline, report


def repair_sandbox(store, baseline, baseline_scan, name=None):
    """Build, test and promote an update for an already scanned sandbox release."""
    with (store / '.update.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if active_sandbox(store) != baseline:
            raise ValueError('Active release changed before preparing the update')
        candidate_name = name or 'candidate-' + uuid4().hex[:12]
        return _repair(store, baseline, baseline_scan, candidate_name)


def _repair(store, baseline, baseline_scan, name):
    changes, skipped = _stage(baseline, baseline_scan, name)
    if not changes:
        raise ValueError('No update is possible. ' + '; '.join(skipped or ['The sandbox has no advisories']))
    return promote(store, name, store / 'checks.json', inventory_subdir='scan', expected_active=baseline,
                   test_timeout=300, update_evidence={'scope': 'Automatic sandbox updates', 'changes': changes,
                                                      'skipped': skipped})


def stage_sandbox(store, expected_release, baseline_scan, *, allow_major_upgrade=False):
    """Prepare a candidate for an external controller. The candidate is null when nothing can be updated."""
    with (store / '.update.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        baseline = active_sandbox(store)
        if baseline.name != expected_release:
            raise ValueError('Active release changed before preparing the update')
        name = 'candidate-' + uuid4().hex[:12]
        changes, skipped = _stage(baseline, baseline_scan, name, allow_major_upgrade=allow_major_upgrade)
        if changes and allow_major_upgrade:
            write_report(baseline.parent / name / 'update-plan.json', changes)
        return {'candidate': name if changes else None, 'changes': changes, 'skipped': skipped}


def remove_old_candidates(store, keep=KEEP_CANDIDATES):
    """Delete old staged releases, except the active one, the previous one and those under review."""
    versions = store / 'versions'
    needed = {(store / name).resolve().name for name in ('active', 'previous')}
    try:
        for receipt in (store / 'llm-repair/reviews').glob('*.json'):
            needed |= {receipt.stem, json.loads(receipt.read_text())['candidate']}
    except (OSError, ValueError, KeyError, TypeError):
        return  # An unreadable review may protect any release, so keep them all.
    candidates = [path for path in versions.iterdir()
                  if CANDIDATE.fullmatch(path.name) and path.is_dir() and not path.is_symlink()]
    candidates.sort(key=lambda path: path.stat().st_mtime, reverse=True)
    for path in candidates[keep:]:
        if path.name not in needed:
            shutil.rmtree(path, ignore_errors=True)


def _stage(baseline, baseline_scan, name, *, allow_major_upgrade=False):
    """Build a candidate with every update that works and report the reasons for the others."""
    changes, skipped = plan_updates(baseline_scan, direct_dependencies(baseline),
                                    lambda ecosystem, package: available_versions(baseline, ecosystem, package),
                                    allow_major_upgrade=allow_major_upgrade)
    candidate = baseline.parent / name
    remove_old_candidates(baseline.parent.parent)
    if not changes:
        return [], describe(skipped)
    try:
        return changes, describe(skipped, _build(baseline, candidate, changes))
    except UPDATE_ERRORS as error:
        failure = error
    # One update can break the installation of all others, so add them one at a time.
    accepted, installed = [], None
    for change in changes:
        if len(changes) > 1:
            try:
                installed = _build(baseline, candidate, [*accepted, change])
                accepted.append(change)
                continue
            except UPDATE_ERRORS as error:
                failure, installed = error, None
        skipped[change['ecosystem'], change['package'], change['from']] = reason(failure)
    if not accepted:
        shutil.rmtree(candidate, ignore_errors=True)
        return [], describe(skipped)
    if installed is None:
        installed = _build(baseline, candidate, accepted)
    return accepted, describe(skipped, installed)


def describe(skipped, installed=None):
    """Explain each skipped package, unless another update already removed that version."""
    return [f'{ecosystem} {name} {version} was not updated: {detail}'
            for (ecosystem, name, version), detail in sorted(skipped.items())
            if installed is None or (ecosystem, package_name(ecosystem, name), version_key(version)) in installed]


def _build(baseline, candidate, changes):
    """Install the changes in a fresh copy and return the resolved package versions."""
    if candidate.exists():
        shutil.rmtree(candidate)
    shutil.copytree(baseline, candidate, ignore=ignore_build_outputs)
    for marker in (REVIEW_ONLY, REVIEW_APPROVED):
        (candidate / marker).unlink(missing_ok=True)
    (candidate / 'update-plan.json').unlink(missing_ok=True)
    for item in changes:
        print(f"Updating {item['ecosystem']} {item['package']}: {item['from']} → {item['to']}", file=sys.stderr)
        update_pin(candidate, item['ecosystem'], item['package'], item['to'])
    generate_inventory(candidate, changes=changes)
    inventory = collect(candidate / 'scan')
    if inventory.warnings:
        raise ValueError('Could not verify the candidate inventory: ' + '; '.join(inventory.warnings))
    versions = {(dep.ecosystem, package_name(dep.ecosystem, dep.name), version_key(dep.version))
                for dep in inventory.dependencies}
    for item in changes:
        ecosystem = item['ecosystem']
        package = ecosystem, package_name(ecosystem, item['package'])
        if (*package, version_key(item['to'])) not in versions or (*package, version_key(item['from'])) in versions:
            raise ValueError(f'the installed packages still contain the old version of {package[1]}')
    return versions


def repair_demo(output: Path):
    """Create a sandbox and update it from advisory data."""
    store = prepare_sandbox(output)
    baseline, report = scan_sandbox(store)
    write_report(store / 'before.json', report)
    result = repair_sandbox(store, baseline, report, 'candidate')
    write_report(output / 'latest-release.json', result)
    return store, result
