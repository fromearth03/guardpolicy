"""Run scans, evaluate policies, and verify dependency update candidates."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import json
import os
import tempfile

from .feeds import Feeds, FeedError
from .inventory import collect
from .policy import evaluate, event


def scan_data(root: Path, *, feeds=None):
    """Collect resolved dependency and advisory evidence for a policy evaluator."""
    inventory = collect(root)
    report = {
        'timestamp': datetime.now(timezone.utc).isoformat(),
        'project': root.resolve().name,
        'inventory': inventory.json(),
        'findings': [],
        'enrichment_errors': [],
        'lookup_complete': False,
        'checked_packages': 0,
    }
    try:
        if not inventory.dependencies:
            raise FeedError('No resolved package versions to scan')
        report.update((feeds or Feeds()).scan(inventory))
    except FeedError as error:
        report['scan_error'] = str(error)
    complete = report['lookup_complete'] and not inventory.warnings
    report['status'] = (
        'incomplete' if not complete else 'findings' if report['findings'] else 'clean'
    )
    return report


def scan(root: Path, *, feeds=None, exposed=False):
    report = scan_data(root, feeds=feeds)
    complete = report['status'] != 'incomplete'
    entries = [event(finding, scan_ok=complete, exposed=exposed) for finding in report['findings']]
    entries.append(event(scan_ok=complete))
    decisions = evaluate(entries)
    for finding, decision in zip(report['findings'], decisions):
        finding['policy'] = decision
    report['scan_policy'] = decisions[-1]
    return report


def check_candidate(baseline, candidate, *, tests_passed: bool, health_ok: bool):
    """Assess a candidate using independent scan and deployment health evidence."""
    def identity(item):
        return item['ecosystem'], item['package'], item['id']

    before = {identity(item) for item in baseline['findings']}
    after = {identity(item) for item in candidate['findings']}
    old_manifests = set(baseline['inventory']['manifests'])
    new_manifests = set(candidate['inventory']['manifests'])
    old_packages = {(item['ecosystem'], item['name']) for item in baseline['inventory']['dependencies']}
    new_packages = {(item['ecosystem'], item['name']) for item in candidate['inventory']['dependencies']}
    coverage = old_manifests <= new_manifests and old_packages <= new_packages
    scan_ok = baseline['status'] != 'incomplete' and candidate['status'] != 'incomplete' and coverage
    removed, added = sorted(before - after), sorted(after - before)
    # A partial fix is safe when it removes at least one advisory and adds none.
    verified = bool(removed) and not added
    # The assignment's release rule evaluates an independently checked candidate,
    # separate from the original vulnerable deployment's block decision.
    candidate_event = event(
        {'package': 'candidate', 'fixed_versions': ['verified']},
        scan_ok=scan_ok, tests_passed=tests_passed, health_ok=health_ok, patch_verified=verified,
        remaining_findings=float(len(after)),
    )
    decision = evaluate([candidate_event])[0]
    return {
        'status': 'eligible' if 'deploy_patch' in decision['actions'] else 'blocked',
        'coverage_preserved': coverage, 'scans_complete': bool(scan_ok),
        'tests_passed': tests_passed, 'health_ok': health_ok,
        'removed_findings': removed, 'new_findings': added, 'remaining_findings': sorted(after),
        'policy': decision,
    }


def write_report(path: Path, data):
    """Publish complete JSON atomically, so dashboard readers never see partial data."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent, delete=False) as stream:
            temporary = Path(stream.name)
            json.dump(data, stream, indent=2, allow_nan=False)
            stream.write('\n')
        os.replace(temporary, path)
    finally:
        if temporary:
            temporary.unlink(missing_ok=True)
