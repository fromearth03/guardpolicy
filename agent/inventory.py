"""Read resolved dependency inventories without running code from the target project.

Adapters are independent of the scanner, policy engine, and deployment controller.
Manifest-only inventories disclose their limitations instead of claiming complete coverage.
"""
from __future__ import annotations
from dataclasses import asdict, dataclass
from pathlib import Path
import json
import re
import tomllib
import xml.etree.ElementTree as ET

MAX_FILE = 20 * 1024 * 1024
IGNORED = {'.git', '.venv', 'venv', 'node_modules', 'vendor', 'target', 'build', '.guardpolicy'}


@dataclass(frozen=True, order=True)
class Dependency:
    ecosystem: str
    name: str
    version: str
    manifest: str
    direct: bool | None = None


@dataclass(frozen=True)
class Inventory:
    dependencies: tuple[Dependency, ...]
    manifests: tuple[str, ...]
    warnings: tuple[str, ...]

    def json(self):
        return asdict(self)


def _text(path: Path):
    if path.is_symlink() or path.stat().st_size > MAX_FILE:
        raise ValueError(f'Unsafe or oversized inventory: {path.name}')
    return path.read_text(encoding='utf-8-sig')


def _exact(value):
    return isinstance(value, str) and bool(re.fullmatch(r'[0-9][A-Za-z0-9.+_!:-]*', value))


def _npm(path, emit, warn):
    data = json.loads(_text(path))
    if isinstance(data.get('packages'), dict):
        roots = data['packages'].get('', {})
        direct = set(roots.get('dependencies', {})) | set(roots.get('devDependencies', {}))
        for key, value in data['packages'].items():
            if not key or not isinstance(value, dict):
                continue
            name = value.get('name') or key.rsplit('node_modules/', 1)[-1]
            if value.get('version') and not value.get('link'):
                emit('npm', name, value['version'], name in direct and key == f'node_modules/{name}')
    elif 'dependencies' in data:
        def walk(nodes, depth=0):
            if depth > 128:
                raise ValueError('npm dependency tree exceeds recursion limit')
            for name, value in nodes.items():
                if value.get('version'):
                    emit('npm', name, value['version'], depth == 0)
                walk(value.get('dependencies', {}), depth+1)
        walk(data['dependencies'])
    else:
        raise ValueError('Unrecognized npm lockfile')


def _python(path, emit, warn):
    text = _text(path)
    if path.name == 'Pipfile.lock':
        for group in ('default', 'develop'):
            for name, value in json.loads(text).get(group, {}).items():
                version = value.get('version', '')
                if version.startswith('=='):
                    emit('PyPI', name, version[2:], None)
                else:
                    warn(f'{name}: non-version Python dependency was not resolved')
    elif path.suffix == '.lock':
        for item in tomllib.loads(text).get('package', []):
            if item.get('name') and item.get('version'):
                emit('PyPI', item['name'], item['version'], None)
        warn('Lockfile includes optional/platform packages; applicability requires environment context')
    else:
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            match = re.match(r'^([A-Za-z0-9_.-]+)(?:\[[^]]+\])?==([^;\s]+)', line)
            if match and _exact(match[2]):
                emit('PyPI', match[1], match[2], None)
                if ';' in line:
                    warn(f'{match[1]}: environment marker requires target-specific evaluation')
            elif not line.startswith(('--hash', '\\')):
                warn(f'Unresolved requirements entry: {line[:100]}')
        warn('Requirements inventory covers listed pinned packages only; use pip freeze or an SBOM for the installed closure')


def _go(path, emit, warn):
    in_block = False
    for line in _text(path).splitlines():
        line = line.strip()
        if line.startswith('replace '):
            warn('Go replace directive present; use a resolved SBOM for replaced modules')
        if line == 'require (':
            in_block = True
            continue
        if line == ')':
            in_block = False
        match = re.match(r'^(?:require\s+)?(\S+)\s+v(\S+)', line) if in_block or line.startswith('require ') else None
        if match:
            emit('Go', match[1], match[2], '// indirect' not in line)
    warn('go.mod lists declared module versions; vendor/replacement accuracy needs a resolved build-list SBOM')


def _cargo(path, emit, warn):
    for item in tomllib.loads(_text(path)).get('package', []):
        if item.get('source', '').startswith('registry+'):
            emit('crates.io', item['name'], item['version'], None)
        elif item.get('source'):
            warn(f'{item["name"]}: Git/path package requires commit-based assessment')


def _maven(path, emit, warn):
    text = _text(path)
    if '<!DOCTYPE' in text or '<!ENTITY' in text:
        raise ValueError('XML document type/entity declarations are not allowed')
    root = ET.fromstring(text)
    def child(node, key):
        return next((c for c in node if c.tag.rsplit('}', 1)[-1] == key), None)
    def value(node, key):
        c = child(node, key)
        return c.text.strip() if c is not None and c.text else ''
    props = child(root, 'properties')
    variables = {p.tag.rsplit('}', 1)[-1]: p.text.strip() for p in props if p.text} if props is not None else {}
    dependencies = child(root, 'dependencies')
    for dep in dependencies if dependencies is not None else []:
        group, artifact, version = value(dep, 'groupId'), value(dep, 'artifactId'), value(dep, 'version')
        if version.startswith('${'):
            version = variables.get(version[2:-1], '')
        if group and artifact and _exact(version):
            emit('Maven', f'{group}:{artifact}', version, True)
        else:
            warn(f'{group}:{artifact}: managed/ranged Maven version was not resolved')
    warn('pom.xml inventory covers explicit direct dependencies only; import CycloneDX for resolved transitive dependencies')


def _nuget(path, emit, warn):
    for group in json.loads(_text(path)).get('dependencies', {}).values():
        for name, value in group.items():
            if value.get('resolved'):
                emit('NuGet', name, value['resolved'], value.get('type') == 'Direct')


def _composer(path, emit, warn):
    data = json.loads(_text(path))
    for item in data.get('packages', []) + data.get('packages-dev', []):
        if item.get('version', '').startswith('dev-'):
            warn(f'{item["name"]}: development version not resolved')
        else:
            emit('Packagist', item['name'], item['version'].removeprefix('v'), None)


def _ruby(path, emit, warn):
    section = ''
    for line in _text(path).splitlines():
        if line and not line.startswith(' '):
            section = line
        match = re.match(r'^    ([A-Za-z0-9_.-]+) \(([^ )]+)\)', line)
        if section == 'GEM' and match:
            version = match[2]
            # Platform suffixes are not part of the Gem version.
            version = re.split(r'-(?:x86|x64|arm|aarch|java|universal)', version)[0]
            emit('RubyGems', match[1], version, None)
    if 'GIT\n' in _text(path) or 'PATH\n' in _text(path):
        warn('Git/path gems require separate commit-based assessment')


PURL_ECOSYSTEMS = {'npm': 'npm', 'pypi': 'PyPI', 'golang': 'Go', 'cargo': 'crates.io',
    'maven': 'Maven', 'nuget': 'NuGet', 'composer': 'Packagist', 'gem': 'RubyGems'}


def _purl_dependency(purl):
    from urllib.parse import unquote
    match = re.match(r'^pkg:([^/]+)/(.+)@([^?#]+)', purl)
    if match and match[1] in PURL_ECOSYSTEMS:
        name = unquote(match[2])
        if match[1] == 'maven':
            name = name.replace('/', ':', 1)
        elif match[1] == 'pypi':
            name = re.sub(r'[-_.]+', '-', name).lower()
        return PURL_ECOSYSTEMS[match[1]], name, unquote(match[3])
    return None


def _sbom(path, emit, warn):
    data = json.loads(_text(path))
    if data.get('bomFormat') != 'CycloneDX':
        raise ValueError('Expected a CycloneDX JSON SBOM')
    def walk(components, depth=0):
        if depth > 128:
            raise ValueError('SBOM nesting exceeds limit')
        for item in components:
            dependency = _purl_dependency(item.get('purl', ''))
            if dependency:
                emit(*dependency, None)
            elif item.get('type') == 'library':
                warn(f'Unsupported or missing package URL: {item.get("name", "unknown")}')
            walk(item.get('components', []), depth+1)
    walk(data.get('components', []))


ADAPTERS = {'package-lock.json': _npm, 'npm-shrinkwrap.json': _npm,
    'requirements.txt': _python, 'Pipfile.lock': _python, 'poetry.lock': _python,
    'uv.lock': _python, 'go.mod': _go, 'Cargo.lock': _cargo, 'pom.xml': _maven,
    'packages.lock.json': _nuget, 'composer.lock': _composer, 'Gemfile.lock': _ruby,
    'bom.json': _sbom, 'sbom.json': _sbom}


def collect(root: Path) -> Inventory:
    root = root.resolve(strict=True)
    if not root.is_dir():
        raise ValueError('Project path must be a directory')
    dependencies, manifests, warnings = set(), [], []
    import os
    for current, directories, files in os.walk(root, followlinks=False):
        directories[:] = [n for n in sorted(directories) if n not in IGNORED
                           and not (Path(current)/n).is_symlink()]
        if len(Path(current).relative_to(root).parts) > 12:
            directories[:] = []
            continue
        for name in sorted(files):
            if name not in ADAPTERS:
                continue
            path = Path(current)/name
            relative = str(path.relative_to(root))
            manifests.append(relative)
            def emit(ecosystem, package, version, direct):
                if not package or not _exact(version):
                    warnings.append(f'{relative}: unresolved version for {package}')
                    return
                if ecosystem == 'PyPI':
                    package = re.sub(r'[-_.]+', '-', package).lower()
                dependencies.add(Dependency(ecosystem, package, version, relative, direct))
            try:
                ADAPTERS[name](path, emit, lambda message: warnings.append(f'{relative}: {message}'))
            except (ValueError, KeyError, TypeError, OSError, ET.ParseError) as error:
                warnings.append(f'{relative}: inventory error: {error}')
    if not manifests:
        warnings.append('No supported lockfile, pinned manifest or CycloneDX inventory was found')
    return Inventory(tuple(sorted(dependencies, key=lambda d: (d.ecosystem,d.name,d.version,d.manifest))),
                     tuple(manifests), tuple(dict.fromkeys(warnings)))
