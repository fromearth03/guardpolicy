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

from . import maven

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


def _pypi(name):
    return re.sub(r'[-_.]+', '-', name).lower()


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
        # These lockfiles list the packages of every platform and optional group.
        for item in tomllib.loads(text).get('package', []):
            source = item.get('source', {})
            # Poetry names the kind in "type", and uv uses it as the first key.
            kind = source.get('type') or next(iter(source), 'registry')
            if kind in ('virtual', 'editable'):
                continue  # The project's own code. Its dependencies have their own entries.
            if kind not in ('registry', 'legacy', 'pypi'):
                warn(f'{item["name"]}: installed from Git, a URL or a path, so its version cannot be looked up')
                continue
            emit('PyPI', item['name'], item.get('version'), None)
    else:
        _requirements(text, emit, warn)


# These pip options choose a package index or format and add no packages.
PIP_OPTIONS = re.compile(r'(?:-i|-f|-c|--(?:constraint|index-url|extra-index-url|no-index|find-links|trusted-host|only-binary'
                         r'|no-binary|prefer-binary|require-hashes|pre|use-feature))(?:[ =]|$)')


def _requirements(text, emit, warn):
    listed, hashed = [], True
    for line in re.sub(r'(?m)\\\r?$\n', ' ', re.sub(r'(?m)^[ \t]*#.*$', '', text)).splitlines():
        line = line.strip()
        if not line or PIP_OPTIONS.match(line):
            continue
        match = re.match(r'^([A-Za-z0-9_.-]+)\s*(?:\[[^]]+\])?\s*==\s*([^;\s]+)', line)
        if match and _exact(match[2]):
            emit('PyPI', match[1], match[2], None)
            listed.append((_pypi(match[1]), match[2]))
            hashed = hashed and '--hash=' in line
        else:
            warn(f'Unresolved requirements entry: {line[:100]}')
    if not hashed:
        # With hashes on every line pip refuses to install a package that is not listed.
        warn('Packages needed by the listed packages may be missing. Create this file with '
             'pip-compile --generate-hashes, or add a CycloneDX bom.json', covers=('PyPI', listed))


def _go(path, emit, warn):
    block, version, required, replaced = '', (0, 0), [], {}
    for line in _text(path).splitlines():
        line, _, comment = line.partition('//')
        words = [word.strip('"`') for word in line.split()]
        if not words:
            continue
        if words == [')']:
            block = ''
            continue
        if len(words) == 2 and words[1] == '(':
            block = words[0]
            continue
        if not block:
            directive, *words = words
        else:
            directive = block
        if directive == 'go' and (match := re.fullmatch(r'(\d+)\.(\d+)\S*', ' '.join(words))):
            version = int(match[1]), int(match[2])
        elif directive == 'require':
            if len(words) != 2 or not words[1].startswith('v'):
                warn(f'Unreadable go.mod line: {line.strip()[:100]}')
                continue
            required.append((words[0], words[1], 'indirect' not in comment))
        elif directive == 'replace':
            if '=>' not in words:
                warn(f'Unreadable go.mod line: {line.strip()[:100]}')
                continue
            middle = words.index('=>')
            replaced[tuple(words[:middle])] = words[middle + 1:]
    listed = []
    for name, selected, direct in required:
        target = replaced.get((name, selected), replaced.get((name,)))
        if target is None or len(target) == 2 and target[0] == name:
            selected = target[1] if target else selected
            emit('Go', name, selected.removeprefix('v'), direct)
            listed.append((name, selected.removeprefix('v')))
        else:
            warn(f'{name} is replaced by {" ".join(target)}. Add a CycloneDX bom.json to scan the replacement',
                 covers=('Go', []))
    if version < (1, 17):
        # From Go 1.17, go.mod lists every module that the build uses, and go build rejects a stale file.
        warn('This file does not list indirect modules. Set go 1.17 or later and run go mod tidy, '
             'or add a CycloneDX bom.json', covers=('Go', listed))


def _go_workspace(path, emit, warn):
    warn('A Go workspace can select newer versions than each go.mod. Add a CycloneDX bom.json',
         covers=('Go', []))


def _unsupported(path, emit, warn):
    warn('This file format is not supported. Add a CycloneDX bom.json for this project',
         covers=('Maven' if path.name.startswith('build.gradle') else 'npm', []))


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
    listed = []
    dependencies = child(root, 'dependencies')
    for dep in dependencies if dependencies is not None else []:
        group, artifact, version = value(dep, 'groupId'), value(dep, 'artifactId'), value(dep, 'version')
        if version.startswith('${'):
            version = variables.get(version[2:-1], '')
        if group and artifact and _exact(version):
            emit('Maven', f'{group}:{artifact}', version, True)
        else:
            version = None
            warn(f'{group}:{artifact}: this file does not give an exact version', covers=('Maven', []))
        if value(dep, 'scope') != 'test':
            # CycloneDX leaves test libraries out by default because they are not shipped.
            listed.append((f'{group}:{artifact}', version))
    warn('pom.xml lists direct dependencies only. Scan with --resolve-maven or add a CycloneDX bom.json',
         covers=('Maven', listed))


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
            name = _pypi(name)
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
    'uv.lock': _python, 'go.mod': _go, 'go.work': _go_workspace, 'Cargo.lock': _cargo, 'pom.xml': _maven,
    'packages.lock.json': _nuget, 'composer.lock': _composer, 'Gemfile.lock': _ruby,
    'bom.json': _sbom, 'sbom.json': _sbom}
ADAPTERS |= dict.fromkeys(('yarn.lock', 'pnpm-lock.yaml', 'build.gradle', 'build.gradle.kts'), _unsupported)


def _covered(relative, covers, dependencies, warnings):
    """Report whether the nearest SBOM lists the packages that an incomplete manifest names."""
    ecosystem, expected = covers
    for folder in Path(relative).parents:
        for name in ('bom.json', 'sbom.json'):
            sbom = str(folder / name)
            listed = {(dep.name, dep.version) for dep in dependencies
                      if dep.manifest == sbom and dep.ecosystem == ecosystem}
            if listed and not any(text.startswith(sbom + ': ') for text in warnings):
                names = {package for package, _ in listed}
                return all((package, version) in listed if version else package in names
                           for package, version in expected)
    return False


def _resolve_maven(root, poms, dependencies, warnings, gaps):
    """Replace the direct Maven dependencies with the full list that Maven resolves."""
    try:
        resolved = maven.resolve(root, poms)
    except (maven.MavenError, ValueError, KeyError, TypeError, OSError, ET.ParseError) as error:
        detail = error if isinstance(error, maven.MavenError) else 'a pom.xml file or the Maven list is not valid'
        warnings.append(f'{poms[0]}: {detail}')
        return
    direct = {(dep.name, dep.version) for dep in dependencies if dep.manifest in poms}
    dependencies.difference_update([dep for dep in dependencies if dep.manifest in poms])
    for pom, libraries in resolved.items():
        for name, version in libraries:
            if _exact(version):
                dependencies.add(Dependency('Maven', name, version, pom, (name, version) in direct or None))
            else:
                warnings.append(f'{pom}: unresolved version for {name}')
    gaps[:] = [gap for gap in gaps if gap[0] not in poms]


def collect(root: Path) -> Inventory:
    root = root.resolve(strict=True)
    if not root.is_dir():
        raise ValueError('Project path must be a directory')
    dependencies, manifests, warnings, gaps = set(), [], [], []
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
                    package = _pypi(package)
                dependencies.add(Dependency(ecosystem, package, version, relative, direct))
            def warn(message, covers=None):
                # A gap with covers is closed when an SBOM lists those packages.
                if covers is None:
                    warnings.append(f'{relative}: {message}')
                else:
                    gaps.append((relative, f'{relative}: {message}', covers))
            try:
                ADAPTERS[name](path, emit, warn)
            except (ValueError, KeyError, TypeError, OSError, ET.ParseError) as error:
                warnings.append(f'{relative}: inventory error: {error}')
    poms = [name for name in manifests if Path(name).name == 'pom.xml']
    if poms and maven.enabled():
        _resolve_maven(root, poms, dependencies, warnings, gaps)
    warnings += [text for relative, text, covers in gaps if not _covered(relative, covers, dependencies, warnings)]
    if not manifests:
        warnings.append('No supported lockfile, pinned manifest or CycloneDX inventory was found')
    return Inventory(tuple(sorted(dependencies, key=lambda d: (d.ecosystem,d.name,d.version,d.manifest))),
                     tuple(manifests), tuple(dict.fromkeys(warnings)))
