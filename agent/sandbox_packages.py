"""Resolve and update direct dependencies in the trusted sandbox project layout."""
from importlib.metadata import distributions
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import quote
from urllib.request import urlopen
import xml.etree.ElementTree as ET

from .feeds import fetch_json
from .inventory import ADAPTERS, Dependency

LAYOUT = {
    'npm': ('npm', 'package.json', 'npm'),
    'Go': ('go', 'go.mod', 'golang'),
    'PyPI': ('python', 'requirements.txt', 'pypi'),
    'crates.io': ('rust', 'Cargo.toml', 'cargo'),
    'Maven': ('java', 'pom.xml', 'maven'),
    'NuGet': ('dotnet', 'Sandbox.csproj', 'nuget'),
    'Packagist': ('php', 'composer.json', 'composer'),
    'RubyGems': ('ruby', 'Gemfile', 'gem'),
}
NPM = ['npm', 'install', '--ignore-scripts', '--no-audit', '--no-fund']
COMPOSER = ['composer', '--no-plugins', '--no-scripts', '--no-interaction', '--no-progress']
MAVEN_TREE = 'org.apache.maven.plugins:maven-dependency-plugin:3.8.1:tree'
MAVEN_NS = 'http://maven.apache.org/POM/4.0.0'
PYTHON_PIN = re.compile(r'^\s*(?P<package>[A-Za-z0-9_.-]+)\s*==\s*(?P<version>[0-9.]+)\s*(?:#.*)?$', re.M)
RUST_PIN = re.compile(r'^\s*(?P<package>[A-Za-z0-9_-]+)\s*=\s*"=(?P<version>[0-9.]+)"\s*(?:#.*)?$', re.M)
RUBY_PIN = re.compile(r'''^\s*gem\s+['"](?P<package>[A-Za-z0-9_.-]+)['"]\s*,\s*['"]=?\s*(?P<version>[0-9.]+)['"]\s*(?:#.*)?$''', re.M)
TEXT_PINS = {'PyPI': PYTHON_PIN, 'crates.io': RUST_PIN, 'RubyGems': RUBY_PIN}
LOCKFILES = {'npm': 'package-lock.json', 'crates.io': 'Cargo.lock', 'NuGet': 'packages.lock.json',
             'Packagist': 'composer.lock', 'RubyGems': 'Gemfile.lock'}


def run(directory, command, *, capture=False):
    env = dict(os.environ, GOTOOLCHAIN='local', BUNDLE_PATH='.bundle-packages',
               BUNDLE_DISABLE_SHARED_GEMS='1', DOTNET_CLI_TELEMETRY_OPTOUT='1')
    env.pop('GOFLAGS', None)
    result = subprocess.run(command, cwd=directory, env=env, text=True, check=True, timeout=240,
                            stdout=subprocess.PIPE if capture else sys.stderr)
    return result.stdout


def package_name(ecosystem, name):
    if ecosystem == 'PyPI':
        return re.sub(r'[-_.]+', '-', name).lower()
    if ecosystem == 'NuGet':
        return name.casefold()
    return name


def layouts(release):
    for ecosystem, (folder, filename, _) in LAYOUT.items():
        directory = release / folder
        if directory.is_dir():
            manifest = directory / filename
            if not manifest.is_file() or manifest.is_symlink():
                raise ValueError(f'Missing sandbox manifest: {folder}/{filename}')
            yield ecosystem, directory, manifest


def xml_document(path):
    text = path.read_text()
    if '<!DOCTYPE' in text or '<!ENTITY' in text:
        raise ValueError('XML document types are not allowed in sandbox manifests')
    try:
        return ET.fromstring(text, parser=ET.XMLParser(target=ET.TreeBuilder(insert_comments=True)))
    except ET.ParseError as error:
        raise ValueError(f'Invalid XML in {path.name}') from error


def xml_pins(root, ecosystem):
    if ecosystem == 'NuGet':
        return [(node.get('Include'), node) for node in root.findall('ItemGroup/PackageReference')
                if node.get('Include') and node.get('Version')]
    namespace = '{' + MAVEN_NS + '}' if root.tag.startswith('{') else ''
    entries = []
    for node in root.findall(f'{namespace}dependencies/{namespace}dependency'):
        version = node.find(f'{namespace}version')
        group = node.findtext(f'{namespace}groupId')
        artifact = node.findtext(f'{namespace}artifactId')
        if group and artifact and version is not None and re.fullmatch(r'[0-9.]+', version.text or ''):
            entries.append((f'{group}:{artifact}', version))
    return entries


def text_pins(manifest, ecosystem):
    text = manifest.read_text()
    if ecosystem == 'crates.io':
        # Only explicit top-level dependency pins are eligible for editing.
        section = re.search(r'^\[dependencies\][^\S\n]*\n(?P<entries>.*?)(?=^\[|\Z)', text, re.M | re.S)
        if section is None:
            return text, []
        matches = RUST_PIN.finditer(text, section.start('entries'), section.end('entries'))
    else:
        matches = TEXT_PINS[ecosystem].finditer(text)
    return text, list(matches)


def direct_dependencies(release):
    direct = set()
    for ecosystem, directory, manifest in layouts(release):
        if ecosystem in ('npm', 'Packagist'):
            field = 'dependencies' if ecosystem == 'npm' else 'require'
            names = json.loads(manifest.read_text()).get(field, {})
        elif ecosystem == 'Go':
            modules = json.loads(run(directory, ['go', 'mod', 'edit', '-json'], capture=True))
            names = [item['Path'] for item in modules.get('Require', []) if not item.get('Indirect')]
        elif ecosystem in TEXT_PINS:
            names = [match['package'] for match in text_pins(manifest, ecosystem)[1]]
        else:
            names = [name for name, _ in xml_pins(xml_document(manifest), ecosystem)]
        direct.update((ecosystem, package_name(ecosystem, name)) for name in names)
    return direct


def update_pin(release, ecosystem, package, version):
    folder, filename, _ = LAYOUT[ecosystem]
    directory = release / folder
    manifest = directory / filename
    key = package_name(ecosystem, package)
    if ecosystem in ('npm', 'Packagist'):
        field = 'dependencies' if ecosystem == 'npm' else 'require'
        data = json.loads(manifest.read_text())
        data[field][package] = version
        manifest.write_text(json.dumps(data, indent=2) + '\n')
    elif ecosystem == 'Go':
        run(directory, ['go', 'get', f'{package}@v{version}'])
    elif ecosystem in TEXT_PINS:
        text, matches = text_pins(manifest, ecosystem)
        match, = [entry for entry in matches if package_name(ecosystem, entry['package']) == key]
        start, end = match.span('version')
        manifest.write_text(text[:start] + version + text[end:])
    else:
        root = xml_document(manifest)
        selected, = [node for name, node in xml_pins(root, ecosystem) if package_name(ecosystem, name) == key]
        if ecosystem == 'NuGet':
            selected.set('Version', f'[{version}]')
        else:
            selected.text = version
        if root.tag.startswith('{' + MAVEN_NS + '}'):
            ET.register_namespace('', MAVEN_NS)
        ET.ElementTree(root).write(manifest, encoding='utf-8', xml_declaration=True)


def available_versions(release, ecosystem, package):
    segment = quote(package, safe='')
    if ecosystem == 'npm':
        value = json.loads(run(release / 'npm', ['npm', 'view', '--json', '--', package, 'versions'], capture=True))
        return value if isinstance(value, list) else [value]
    if ecosystem == 'Go':
        value = json.loads(run(release / 'go', ['go', 'list', '-m', '-versions', '-json', package], capture=True))
        return value.get('Versions', [])
    if ecosystem == 'PyPI':
        value = fetch_json(f'https://pypi.org/pypi/{segment}/json')
        return [version for version, files in value['releases'].items() if any(not file.get('yanked') for file in files)]
    if ecosystem == 'crates.io':
        value = fetch_json(f'https://crates.io/api/v1/crates/{segment}')
        return [entry['num'] for entry in value['versions'] if not entry['yanked']]
    if ecosystem == 'Maven':
        group, artifact = package.split(':', 1)
        location = '/'.join(quote(part, safe='') for part in (*group.split('.'), artifact))
        with urlopen(f'https://repo.maven.apache.org/maven2/{location}/maven-metadata.xml', timeout=20) as response:
            data = response.read(2 * 1024 * 1024 + 1)
        if len(data) > 2 * 1024 * 1024 or b'<!DOCTYPE' in data or b'<!ENTITY' in data:
            raise ValueError('Unexpected Maven version metadata')
        try:
            return [node.text for node in ET.fromstring(data).findall('versioning/versions/version')]
        except ET.ParseError as error:
            raise ValueError('Invalid Maven version metadata') from error
    if ecosystem == 'NuGet':
        return fetch_json(f'https://api.nuget.org/v3-flatcontainer/{segment.lower()}/index.json')['versions']
    if ecosystem == 'Packagist':
        location = '/'.join(quote(part, safe='') for part in package.split('/'))
        return [entry['version'] for entry in fetch_json(f'https://repo.packagist.org/p2/{location}.json')['packages'][package]]
    if ecosystem == 'RubyGems':
        return [entry['number'] for entry in fetch_json(f'https://rubygems.org/api/v1/versions/{segment}.json') if not entry['prerelease']]
    raise ValueError(f'Unsupported update ecosystem: {ecosystem}')


def prepare(directory, ecosystem, *, demo_baseline=False, changed=()):
    if ecosystem == 'npm':
        run(directory, NPM)
    elif ecosystem == 'Go':
        run(directory, ['go', 'mod', 'download'])
    elif ecosystem == 'PyPI':
        run(directory, [sys.executable, '-m', 'venv', '--without-pip', '.sandbox-python'])
        run(directory, [sys.executable, '-m', 'pip', '--python', '.sandbox-python', 'install',
                        '--only-binary=:all:', '--disable-pip-version-check', '-r', 'requirements.txt'])
    elif ecosystem == 'crates.io':
        run(directory, ['cargo', 'fetch'])
    elif ecosystem == 'Maven':
        run(directory, ['mvn', '-B', '-ntp', MAVEN_TREE, '-DoutputType=json', '-DoutputFile=target/dependency-tree.json'])
    elif ecosystem == 'NuGet':
        run(directory, ['dotnet', 'restore', '--use-lock-file', '--force-evaluate'])
    elif ecosystem == 'Packagist':
        locked = (directory / 'composer.lock').is_file()
        command = COMPOSER + (['update', '--no-audit', *changed] if changed or not locked else ['install'])
        if demo_baseline and not locked:
            command.append('--no-security-blocking')
        run(directory, command)
    elif ecosystem == 'RubyGems':
        run(directory, ['bundle', 'install'])


def go_modules(directory):
    text = run(directory, ['go', 'list', '-m', '-json', 'all'], capture=True)
    decoder = json.JSONDecoder()
    index = 0
    while index < len(text):
        if text[index].isspace():
            index += 1
            continue
        item, index = decoder.raw_decode(text, index)
        if not item.get('Main'):
            if item.get('Replace') or not item.get('Version'):
                raise ValueError('The sandbox module list has an unresolved package')
            yield item['Path'], item['Version'].removeprefix('v')


def maven_dependencies(directory):
    tree = json.loads((directory / 'target/dependency-tree.json').read_text())
    pending = list(tree.get('children', []))
    while pending:
        node = pending.pop()
        yield node['groupId'] + ':' + node['artifactId'], node['version']
        pending.extend(node.get('children', []))


def resolved(directory, ecosystem):
    """Return dependencies from resolved package-manager output, including transitives."""
    if ecosystem == 'Go':
        return list(go_modules(directory))
    if ecosystem == 'PyPI':
        version = f'python{sys.version_info.major}.{sys.version_info.minor}'
        packages = directory / '.sandbox-python' / 'lib' / version / 'site-packages'
        return [(entry.metadata['Name'], entry.version)
                for entry in distributions(path=[str(packages)])]
    if ecosystem == 'Maven':
        return list(maven_dependencies(directory))
    lockfile = LOCKFILES[ecosystem]
    found, warnings = set(), []
    ADAPTERS[lockfile](directory / lockfile, lambda _, package, version, __: found.add((package, version)), warnings.append)
    if warnings:
        raise ValueError(f'{ecosystem} inventory incomplete: ' + '; '.join(warnings))
    return sorted(found)


def package_inventory(release, *, demo_baseline=False, changes=()):
    for ecosystem, directory, _ in layouts(release):
        targets = [item['package'] for item in changes if item['ecosystem'] == ecosystem]
        prepare(directory, ecosystem, demo_baseline=demo_baseline, changed=targets)
        packages = resolved(directory, ecosystem)
        if not packages:
            raise ValueError(f'{ecosystem} did not produce a resolved inventory')
        for name, version in packages:
            yield Dependency(ecosystem, name, version, directory.name)


def ignore_build_outputs(directory, names):
    outputs = {'npm': {'node_modules'}, 'python': {'.sandbox-python'}, 'rust': {'target'},
               'java': {'target'}, 'dotnet': {'obj', 'bin'}, 'php': {'vendor'}, 'ruby': {'.bundle-packages'}}
    path = Path(directory)
    excluded = outputs.get(path.name, set()) if path.parent.parent.name == 'versions' else set()
    return set(names) & (excluded | {'scan', 'scan-report.json', '__pycache__'})
