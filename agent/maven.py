"""List every library of a Maven project by running Maven in a locked container.

Maven must download the library descriptions to build the full list, and a pom.xml can load
build extensions that run code. The container therefore gets only the pom.xml files. It has no
other project files, no secrets, no host folders, no root user, and fixed memory, process and
time limits. It can use the network.
"""
from io import BytesIO
import json
import os
import re
import subprocess
import tarfile
from time import monotonic
from uuid import uuid4
import xml.etree.ElementTree as ET

IMAGE = 'maven:3.9.11-eclipse-temurin-21-alpine'
TREE = 'org.apache.maven.plugins:maven-dependency-plugin:3.8.1:tree'
TIMEOUT = 240
MAX_POMS = 500
MAX_POM = 1024 * 1024
MAX_OUTPUT = 32 * 1024 * 1024
# Maven only warns about this, but the libraries below that package are then unknown.
UNKNOWN = re.compile(r'The POM for (\S+) is (?:missing|invalid)')
SCRIPT = f'''mkdir /tmp/src && tar -x -C /tmp/src && cd /tmp/src || exit 1
mvn -B -ntp -Dstyle.color=never -Duser.home=/tmp -Dmaven.repo.local=/tmp/repo -f "$1" {TREE} \\
  -DoutputType=json -DappendOutput=true -DoutputFile=/tmp/tree.json >&2 && cat /tmp/tree.json'''


class MavenError(RuntimeError):
    """Maven could not list the libraries. The text is safe to show in a report."""


def enabled():
    return os.environ.get('GP_RESOLVE_MAVEN') == '1'


def resolve(root, poms):
    """Return the resolved (name, version) pairs of each pom.xml path, relative to root."""
    if len(poms) > MAX_POMS:
        raise MavenError(f'the project has more than {MAX_POMS} pom.xml files')
    archive = _archive(root, poms)
    identities = {pom: _identity(root / pom) for pom in poms}
    resolved, seen = {}, set()
    deadline = monotonic() + TIMEOUT
    for pom in sorted(poms, key=lambda path: (path.count('/'), path)):
        if identities[pom] in seen:
            continue  # An earlier pom.xml listed this one as a module.
        trees = _run(pom, archive, max(1, deadline - monotonic()))
        modules = {(tree['groupId'], tree['artifactId']) for tree in trees}
        seen |= modules
        libraries = set()
        pending = [child for tree in trees for child in tree.get('children', [])]
        while pending:
            node = pending.pop()
            pending.extend(node.get('children', []))
            if (node['groupId'], node['artifactId']) not in modules:
                libraries.add((f'{node["groupId"]}:{node["artifactId"]}', node['version']))
        resolved[pom] = libraries
    return resolved


def _identity(path):
    root = ET.fromstring(path.read_text(encoding='utf-8-sig'))

    def value(node, key):
        return next((child.text.strip() for child in node
                     if child.tag.rsplit('}', 1)[-1] == key and child.text), None)

    parent = next((child for child in root if child.tag.rsplit('}', 1)[-1] == 'parent'), ())
    return value(root, 'groupId') or value(parent, 'groupId'), value(root, 'artifactId')


def _archive(root, poms):
    stream = BytesIO()
    with tarfile.open(fileobj=stream, mode='w') as archive:
        for name in [*poms, '.mvn/maven.config']:
            path = root / name
            if path.is_symlink() or not path.is_file():
                continue
            data = path.read_bytes()
            if len(data) > MAX_POM:
                raise MavenError(f'{name} is too large')
            entry = tarfile.TarInfo(name)
            entry.size, entry.mode = len(data), 0o644
            archive.addfile(entry, BytesIO(data))
    return stream.getvalue()


def _run(pom, archive, timeout):
    name = 'gp-maven-' + uuid4().hex[:12]
    command = ['docker', 'run', '--rm', '-i', '--name', name, '--user', '65534:65534', '--read-only',
               '--tmpfs', '/tmp:size=600m,mode=1777', '--memory', '1200m', '--memory-swap', '1200m',
               '--pids-limit', '256', '--cpus', '2', '--cap-drop', 'ALL',
               '--security-opt', 'no-new-privileges', '--env', 'MAVEN_CONFIG=/tmp/.m2',
               '--env', 'MAVEN_OPTS=-Xmx384m', '--entrypoint', 'sh', IMAGE, '-c', SCRIPT, 'resolve', pom]
    try:
        result = subprocess.run(command, input=archive, capture_output=True, timeout=timeout, check=False)
    except FileNotFoundError:
        raise MavenError('Docker is not installed') from None
    except subprocess.TimeoutExpired:
        subprocess.run(['docker', 'rm', '-f', name], capture_output=True, timeout=30, check=False)
        raise MavenError(f'Maven did not finish in {TIMEOUT} seconds') from None
    log = result.stderr.decode('utf-8', 'replace')
    if result.returncode:
        raise MavenError(_explain(log))
    if unknown := UNKNOWN.search(log):
        raise MavenError(f'Maven could not read {unknown[1][:200]}')
    if len(result.stdout) > MAX_OUTPUT:
        raise MavenError('Maven returned too much data')
    return _trees(result.stdout.decode('utf-8'))


def _explain(output):
    """Return the first useful line of the Docker or Maven error."""
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    useful = [line for line in lines if line.startswith('[ERROR]') or 'docker' in line.lower()]
    text = (useful or lines or ['no error message'])[0].removeprefix('[ERROR]').strip()
    return 'Maven failed: ' + ''.join(char for char in text if char.isprintable())[:300]


def _trees(text):
    """Read the JSON documents that Maven appends, one for each module."""
    decoder, trees, index = json.JSONDecoder(), [], 0
    try:
        while text[index:].strip():
            index += len(text[index:]) - len(text[index:].lstrip())
            tree, index = decoder.raw_decode(text, index)
            trees.append(tree)
        if not trees or any(not isinstance(tree, dict) or not tree.get('artifactId') for tree in trees):
            raise ValueError
    except ValueError:
        raise MavenError('Maven returned an unreadable list') from None
    return trees
