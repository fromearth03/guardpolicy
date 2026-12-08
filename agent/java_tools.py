"""Machine-readable scanner and release operations for the Java controller."""
import json
from pathlib import Path
import sys

from .controller import scan, scan_data, write_report
from .inventory import _purl_dependency, _text
from .llm_repair import GeminiRepairClient, app_sources, apply_patch, npm_release_notes
from .release import REVIEW_ONLY, _check, _link, locked_release, require_deployable, review_path
from .sandbox_update import active_sandbox
from .source_fix import RELEASE, check_review


def raw_scan(project, sandbox, *, publish_live_report=False):
    baseline = active_sandbox(project) if sandbox else None
    root = baseline / 'scan' if sandbox else project.resolve(strict=True)
    report = scan(root) if publish_live_report else scan_data(root)
    if publish_live_report:
        write_report(root.parent / 'scan-report.json', report)
    report['active_release'] = baseline.name if baseline is not None else None
    report['graph'] = dependency_graph(root, report['inventory'])
    return report


def dependency_graph(root, inventory):
    """Return only explicit CycloneDX edges scoped to the manifest that declared them."""
    graph = {'nodes': {}, 'edges': {}, 'roots': []}
    installed = {(entry['ecosystem'], entry['name'], entry['version'])
                 for entry in inventory['dependencies']}
    for index, manifest in enumerate(inventory['manifests']):
        path = root / manifest
        if path.name not in ('bom.json', 'sbom.json'):
            continue
        try:
            data = json.loads(_text(path))
            if data.get('bomFormat') != 'CycloneDX':
                continue
            meta = (data.get('metadata') or {}).get('component') or {}
            edges = {}
            for edge in data.get('dependencies', []):
                ref = edge.get('ref')
                children = edge.get('dependsOn', [])
                if not isinstance(ref, str) or not ref or not isinstance(children, list) or any(
                        not isinstance(child, str) or not child for child in children):
                    raise ValueError('Invalid dependency reference')
                node_id = f'{index}:{ref}'
                if node_id in edges:
                    raise ValueError('Duplicate dependency adjacency list')
                edges[node_id] = [f'{index}:{child}' for child in children]
            nodes = {}
            pending = list(data.get('components', []))
            while pending:
                component = pending.pop()
                ref = component.get('bom-ref')
                package = _purl_dependency(component.get('purl', ''))
                if isinstance(ref, str) and package in installed:
                    node_id = f'{index}:{ref}'
                    if node_id in nodes:
                        raise ValueError('Duplicate dependency component reference')
                    nodes[node_id] = dict(zip(('ecosystem', 'name', 'version'), package))
                pending.extend(component.get('components', []))
            root_id = f'{index}:{meta.get("bom-ref")}'
            if isinstance(meta.get('bom-ref'), str) and root_id in edges:
                graph['roots'].append(root_id)
                graph['nodes'].update(nodes)
                graph['edges'].update(edges)
        except (AttributeError, KeyError, TypeError, ValueError, OSError, RecursionError):
            # Inventory coverage is decided independently. Missing graph data yields no path.
            continue
    return graph


def review_session(store: Path, baseline: str):
    """Resume the published candidate for this active baseline, if one exists."""
    if not RELEASE.fullmatch(baseline):
        raise ValueError('Invalid review baseline name')
    path = review_path(store, baseline)
    try:
        receipt = json.loads(path.read_text())
    except FileNotFoundError:
        print('{}', flush=True)
        return
    candidate = receipt['candidate']
    if not RELEASE.fullmatch(candidate) or candidate == baseline:
        raise ValueError('Invalid review candidate name')
    release_session(store, candidate, baseline, external_checks=True, review=receipt)


def release_session(store: Path, candidate: str, baseline: str, *, external_checks=False, review=None):
    """Hold the legacy release lock for one Java-controlled check and activation transaction."""
    config = None if external_checks else json.loads((store / 'checks.json').read_text())
    expected = active_sandbox(store)
    if expected.name != baseline:
        raise ValueError('Active release changed after the baseline scan')

    def reply(**values):
        print(json.dumps(values, allow_nan=False), flush=True)

    with locked_release(store, candidate, expected) as (pointer, prior, staged):
        staged_scan = (staged / 'scan').resolve(strict=True)
        if staged_scan.parent != staged or not staged_scan.is_dir():
            raise ValueError('Candidate scan directory must be a direct child of the release')
        plan_file = staged / 'update-plan.json'
        changes = json.loads(plan_file.read_text()) if external_checks and plan_file.is_file() else []
        npm_changes = [change for change in changes if change['ecosystem'] == 'npm']
        npm_changes.sort(key=lambda change: not change.get('major_upgrade', False))
        client = GeminiRepairClient(store / 'llm-repair') if npm_changes and review is None else None
        unavailable_reason, skipped_attempts = client.cooldown_status() if client is not None else (None, [])
        llm_available = client is not None and client.configured and unavailable_reason is None
        tests = preflight = activated = healthy = False
        try:
            ready = {'project': str(staged_scan), 'candidate': candidate,
                     'major_upgrade': any(item.get('major_upgrade') for item in changes),
                     'llm_available': llm_available}
            if client is not None:
                ready.update(llm_request_budget_seconds=client.request_budget_seconds,
                             llm_unavailable_reason=unavailable_reason, llm_attempts=skipped_attempts)
            if review is not None:
                if json.loads(review_path(store, baseline).read_text()) != review:
                    raise ValueError('Published review changed while resuming the release')
                ready.update(llm_review=check_review(staged, review), llm_attempts=review.get('attempts', []))
            reply(**ready)
            for line in sys.stdin:
                operation = line.strip()
                if operation.startswith('{') and llm_available and not activated:
                    request = json.loads(operation)
                    if request.get('operation') != 'llm_repair' or not isinstance(request.get('test_output'), str):
                        raise ValueError('Invalid structured release operation')
                    llm_available = False
                    patch = _repair_npm(staged, npm_changes[0], client, request['test_output'])
                    reply(patch=patch, llm_attempts=client.attempts, llm_unavailable_reason=client.unavailable_reason)
                elif operation == 'test' and not activated and not external_checks:
                    require_deployable(staged)
                    tests = _check(config['test'], staged, 'test', timeout=300)
                    preflight = False
                    reply(ok=tests)
                elif operation == 'preflight' and tests and not activated:
                    preflight = _check(config['health'], staged, 'preflight')
                    reply(ok=preflight)
                elif operation == 'activate' and (preflight or external_checks) and not activated:
                    require_deployable(staged)
                    activated = True
                    if not external_checks:
                        _link(pointer, staged)
                    reply(ok=True)
                elif operation == 'health' and activated and not external_checks:
                    healthy = _check(config['health'], pointer, 'active')
                    reply(ok=healthy)
                elif operation == 'commit' and activated and (healthy or external_checks):
                    require_deployable(staged)
                    if external_checks:
                        _link(pointer, staged)
                    activated = False
                    reply(ok=True)
                    return
                elif operation == 'rollback' and activated:
                    if not external_checks:
                        _link(pointer, prior)
                    activated = False
                    reply(ok=True)
                    return
                else:
                    raise ValueError('Invalid release session operation')
        finally:
            if activated and not external_checks:
                _link(pointer, prior)


def _repair_npm(staged, change, client, test_output):
    root = staged / 'npm'
    try:
        require_deployable(staged)
        sources = app_sources(root)
        if not sources:
            return None
        proposal = client.propose_patch(package=change['package'], from_version=change['from'],
                                        to_version=change['to'], test_output=test_output,
                                        release_notes=lambda: npm_release_notes(change), source_files=sources)
        if proposal is None:
            return None
        write_report(staged / REVIEW_ONLY, {'llm_patch': True})
        apply_patch(root, proposal['files'], sources)
        return {'package': change['package'], 'from': change['from'], 'to': change['to'],
                'model': proposal['model'], 'files': {file['path']: file['contents'] for file in proposal['files']}}
    except (OSError, ValueError):
        return None
