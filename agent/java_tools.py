"""Machine-readable scanner and release operations for the Java controller."""
import json
from pathlib import Path
import sys

from .controller import scan, scan_data, write_report
from .inventory import _purl_dependency, _text
from .release import _check, _link, locked_release
from .sandbox_update import active_sandbox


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


def release_session(store: Path, candidate: str, baseline: str, *, external_checks=False):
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
        tests = preflight = activated = healthy = False
        try:
            reply(project=str(staged_scan))
            for line in sys.stdin:
                operation = line.strip()
                if operation == 'test' and not activated and not external_checks:
                    tests = _check(config['test'], staged, 'test', timeout=300)
                    preflight = False
                    reply(ok=tests)
                elif operation == 'preflight' and tests and not activated:
                    preflight = _check(config['health'], staged, 'preflight')
                    reply(ok=preflight)
                elif operation == 'activate' and (preflight or external_checks) and not activated:
                    activated = True
                    if not external_checks:
                        _link(pointer, staged)
                    reply(ok=True)
                elif operation == 'health' and activated and not external_checks:
                    healthy = _check(config['health'], pointer, 'active')
                    reply(ok=healthy)
                elif operation == 'commit' and activated and (healthy or external_checks):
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
                    raise ValueError(f'Invalid release session operation: {operation}')
        finally:
            if activated and not external_checks:
                _link(pointer, prior)
