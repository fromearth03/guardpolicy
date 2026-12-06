"""Build and verify real dependency updates for GuardPolicy's owned sandbox fixture."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from tempfile import mkdtemp

from .controller import scan, write_report
from .feeds import fetch_json
from .inventory import collect
from .release import promote

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / 'fixtures' / 'auto-update'
OSV_QUERY = 'https://api.osv.dev/v1/query'
NAME = re.compile(r'@?[a-zA-Z0-9_.-]+(?:/[a-zA-Z0-9_.-]+)*')
VERSION = re.compile(r'v?([0-9]+)\.([0-9]+)\.([0-9]+)')
NPM = ['npm', 'install', '--ignore-scripts', '--no-audit', '--no-fund']


def run(release, command, *, capture=False):
    env = dict(os.environ, GOTOOLCHAIN='local')
    env.pop('GOFLAGS', None)
    result = subprocess.run(
        command, cwd=release, env=env, text=True, check=True, timeout=120,
        stdout=subprocess.PIPE if capture else sys.stderr,
    )
    return result.stdout


def read_modules(text):
    decoder = json.JSONDecoder()
    index = 0
    while index < len(text):
        if text[index].isspace():
            index += 1
            continue
        module, index = decoder.raw_decode(text, index)
        if module.get('Main'):
            continue
        if module.get('Replace') or not module.get('Version'):
            raise ValueError('The sandbox module list has an unresolved package')
        yield module['Path'], module['Version'].removeprefix('v')


def generate_inventory(release):
    packages = list(collect(release / 'npm').dependencies)
    if not packages:
        raise ValueError('npm did not produce a resolved dependency inventory')
    components = [
        {'type': 'library', 'name': item.name, 'version': item.version,
         'purl': f'pkg:npm/{item.name}@{item.version}'}
        for item in packages
    ]
    module_output = run(release / 'go', ['go', 'list', '-m', '-json', 'all'], capture=True)
    for name, version in read_modules(module_output):
        components.append({'type': 'library', 'name': name, 'version': version,
                           'purl': f'pkg:golang/{name}@{version}'})
    inventory_folder = release / 'scan'
    write_report(inventory_folder / 'bom.json', {
        'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'version': 1, 'components': components,
    })
    return inventory_folder


def version_key(value):
    match = VERSION.fullmatch(value)
    return tuple(map(int, match.groups())) if match else None


def has_advisories(ecosystem, package, version):
    result = fetch_json(OSV_QUERY, {
        'package': {'name': package, 'ecosystem': ecosystem}, 'version': version,
    })
    if not isinstance(result, dict) or result.get('error') or not isinstance(result.get('vulns', []), list):
        raise ValueError('Cannot verify the proposed dependency against OSV')
    # An unfinished result cannot authorize a version.
    return bool(result.get('vulns') or result.get('next_page_token'))


def available_versions(release, ecosystem, package):
    if ecosystem == 'npm':
        result = json.loads(run(release / 'npm', ['npm', 'view', '--json', package, 'versions'], capture=True))
        return result if isinstance(result, list) else [result]
    result = json.loads(run(release / 'go', ['go', 'list', '-m', '-versions', '-json', package], capture=True))
    return result.get('Versions', [])


def plan_updates(report, direct_packages, available, lookup=has_advisories):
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
    changes = []
    for (ecosystem, name, original), findings in sorted(groups.items()):
        if (ecosystem, name) not in direct_packages or not NAME.fullmatch(name):
            raise ValueError(f'No direct update adapter is configured for {ecosystem} {name}')
        current = version_key(original)
        if current is None or not any('stage_patch' in item['policy']['actions'] for item in findings):
            raise ValueError(f'No policy-approved update for {name}')
        listed = {
            suggestion.removeprefix('v')
            for entry in findings for suggestion in entry['fixed_versions']
            if version_key(suggestion) and version_key(suggestion) > current
            and version_key(suggestion)[0] == current[0]
        }
        published = {value.removeprefix('v') for value in available(ecosystem, name) if version_key(value)}
        # Recheck each listed fix against all advisories. If those fixes overlap
        # with a later advisory, try newer published versions of the same major.
        versions = sorted(listed & published, key=version_key)
        if listed:
            first_fix = min(map(version_key, listed))
            later = {value for value in published - listed
                     if version_key(value)[0] == current[0] and version_key(value) >= first_fix}
            versions.extend(sorted(later, key=version_key, reverse=True)[:8])
        candidate = next((version for version in versions if not lookup(ecosystem, name, version)), None)
        if candidate is None:
            raise ValueError(f'OSV did not verify an available same-major upgrade for {name}')
        changes.append({
            'ecosystem': ecosystem, 'package': name, 'from': original, 'to': candidate,
            'advisories': sorted({item['id'] for item in findings}),
        })
    return changes


def direct_dependencies(release):
    npm_file = json.loads((release / 'npm/package.json').read_text())
    go_file = json.loads(run(release / 'go', ['go', 'mod', 'edit', '-json'], capture=True))
    return {('npm', name) for name in npm_file.get('dependencies', {})} | {
        ('Go', item['Path']) for item in go_file.get('Require', []) if not item.get('Indirect', False)
    }


def apply_updates(candidate, changes):
    for update in changes:
        package, version, ecosystem = update['package'], update['to'], update['ecosystem']
        print(f'Updating {ecosystem} {package}: {update["from"]} → {version}', file=sys.stderr)
        if ecosystem == 'npm':
            run(candidate / 'npm', NPM + ['--save-exact', '--', f'{package}@{version}'])
        elif ecosystem == 'Go':
            run(candidate / 'go', ['go', 'get', f'{package}@v{version}'])
        else:
            raise ValueError(f'Unsupported update adapter: {ecosystem}')


def repair_demo(output: Path):
    """Create a new sandbox, update from advisory data and verify the actual resolved versions."""
    output.mkdir(parents=True, exist_ok=True)
    store = Path(mkdtemp(prefix='sandbox-', dir=output.resolve()))
    baseline, candidate = store / 'versions/baseline', store / 'versions/candidate'
    shutil.copytree(FIXTURE, baseline)
    run(baseline / 'npm', NPM)
    run(baseline / 'go', ['go', 'mod', 'download'])
    baseline_scan = scan(generate_inventory(baseline))
    write_report(store / 'before.json', baseline_scan)
    (store / 'active').symlink_to(baseline, target_is_directory=True)
    changes = plan_updates(baseline_scan, direct_dependencies(baseline),
                           lambda ecosystem, name: available_versions(baseline, ecosystem, name))
    if not changes:
        raise ValueError('The sandbox fixture had no matching advisories to repair')
    shutil.copytree(baseline, candidate, ignore=shutil.ignore_patterns('node_modules', 'scan'))
    apply_updates(candidate, changes)
    generate_inventory(candidate)
    resolved = collect(candidate / 'scan').dependencies
    versions = {(dep.ecosystem, dep.name, dep.version) for dep in resolved}
    for item in changes:
        package = item['ecosystem'], item['package']
        if (*package, item['to']) not in versions or (*package, item['from']) in versions:
            raise ValueError(f'The resolved inventory did not confirm the update for {package[1]}')
    checks = store / 'checks.json'
    write_report(checks, {
        'test': [sys.executable, 'test_release.py'], 'health': [sys.executable, 'health.py'],
    })
    result = promote(store, 'candidate', checks, inventory_subdir='scan', update_evidence={
        'scope': 'Automatic sandbox updates',
        'changes': changes,
    })
    write_report(output / 'latest-release.json', result)
    return store, result
