"""Operate the fixed GuardPolicy demo containers and the nginx route."""

from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from tempfile import NamedTemporaryFile
from time import monotonic, sleep
from urllib.error import HTTPError, URLError
from urllib.request import urlopen

from agent.release import _link, activate, require_deployable
from agent.sandbox_update import active_sandbox, generate_inventory, remove_old_candidates

ROOT = Path(__file__).resolve().parents[1]
STATE = Path('/state')
STORE = STATE / 'releases'
ROUTE = STATE / 'proxy/route.conf'
NETWORK = 'gp-demo-net'
NODE = 'node:24-alpine'
LABEL = 'com.guardpolicy.demo'
OWNER = 'live-deploy'
COLOURS = ('blue', 'green')


def docker(*args, capture=False, check=True, timeout=None):
    return subprocess.run(['docker', *args], text=True, check=check, timeout=timeout,
                          stdout=subprocess.PIPE if capture else None,
                          stderr=subprocess.PIPE if capture else None)


@contextmanager
def lock(path):
    with path.open('a') as file:
        fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def release_dir(release):
    if not re.fullmatch(r'(baseline|candidate-[0-9a-f]{12})', release or ''):
        raise ValueError('Expected a GuardPolicy release name')
    path = STORE / 'versions' / release
    npm = path / 'npm'
    if path.is_symlink() or npm.is_symlink() or not npm.is_dir():
        raise ValueError(f'Release has no direct npm source directory: {release}')
    return npm


def route():
    if not ROUTE.exists():
        return {}
    with ROUTE.open() as file:
        return json.loads(file.readline().removeprefix('# '))


def install_route(config):
    content = [f'# {json.dumps(config, sort_keys=True)}']
    backend = container(config['colour'])
    if config.get('fail_health'):
        content.append('location = /health { return 503; }')
    content.extend([
        'location / {',
        f'    set $backend http://{backend}:3000;',
        '    proxy_pass $backend;',
        '}',
    ])
    old = ROUTE.read_bytes() if ROUTE.exists() else None

    def replace(data):
        with NamedTemporaryFile(dir=ROUTE.parent, prefix='.route-', delete=False) as temp:
            temp.write(data)
            os.fchmod(temp.fileno(), 0o644)
        try:
            os.replace(temp.name, ROUTE)
        finally:
            Path(temp.name).unlink(missing_ok=True)

    replace(('\n'.join(content) + '\n').encode())
    try:
        docker('exec', 'gp-proxy', 'nginx', '-t')
        docker('exec', 'gp-proxy', 'nginx', '-s', 'reload')
    except subprocess.CalledProcessError:
        if old is None:
            ROUTE.unlink(missing_ok=True)
        else:
            replace(old)
        docker('exec', 'gp-proxy', 'nginx', '-s', 'reload', check=False)
        raise


def container(colour):
    if colour not in COLOURS:
        raise ValueError('Expected blue or green')
    return 'gp-app-' + colour


def inspect(colour):
    result = docker('container', 'inspect', container(colour), capture=True, check=False)
    if result.returncode:
        if 'No such container' in result.stderr or 'No such object' in result.stderr:
            return None
        raise RuntimeError(result.stderr.strip())
    info = json.loads(result.stdout)[0]
    labels = info['Config']['Labels'] or {}
    if labels.get(LABEL) != OWNER or NETWORK not in info['NetworkSettings']['Networks']:
        raise ValueError(f'{container(colour)} is owned by another deployment')
    return {'release': labels['com.guardpolicy.release'], 'running': info['State']['Running'],
            'memory_bytes': info['HostConfig']['Memory']}


def inactive():
    return 'green' if route().get('colour') == 'blue' else 'blue'


def build(release):
    source = release_dir(release)
    require_deployable(source.parent)
    docker('build', '--file', str(ROOT / 'app.Dockerfile'), '--tag', f'gp-demo-app:{release}',
           '--label', f'{LABEL}={OWNER}', str(source))
    print(f'Built gp-demo-app:{release}', flush=True)
    remove_old_images()


def remove_old_images():
    """Remove the demo images whose release folder the agent has already deleted."""
    tags = docker('image', 'ls', '--filter', f'label={LABEL}={OWNER}', '--format', '{{.Tag}}',
                  'gp-demo-app', capture=True, check=False).stdout or ''
    for tag in tags.split():
        if re.fullmatch('candidate-[0-9a-f]{12}', tag) and not (STORE / 'versions' / tag).exists():
            # Docker refuses to remove an image that a container still uses.
            docker('image', 'rm', f'gp-demo-app:{tag}', capture=True, check=False)


def start(colour, release):
    require_deployable(release_dir(release).parent)
    existing = inspect(colour)
    if existing and existing['release'] == release:
        if not existing['running']:
            docker('start', container(colour))
    else:
        if existing:
            if route().get('colour') == colour:
                raise ValueError('Cannot replace the routed colour')
            docker('rm', '-f', container(colour))
        docker('run', '-d', '--name', container(colour), '--network', NETWORK, '--restart', 'unless-stopped',
               '--memory', '48m', '--memory-swap', '48m', '--pids-limit', '32', '--read-only',
               '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--label', f'{LABEL}={OWNER}',
               '--label', f'com.guardpolicy.release={release}', '-e', f'GP_RELEASE={release}',
               f'gp-demo-app:{release}')
    print(f'Started {container(colour)} for {release}', flush=True)


def health(host, release, *, retry_http=False):
    port = 8080 if host == 'gp-proxy' else 3000
    url = f'http://{host}:{port}/health'
    deadline = monotonic() + 15
    while True:
        try:
            with urlopen(url, timeout=2) as response:
                payload = json.load(response)
            if payload['status'] == 'ok' and payload['release'] == release:
                print(f'{url} HTTP 200 {json.dumps(payload, sort_keys=True)}', flush=True)
                return
            error = f'expected {release}, got {payload}'
        except HTTPError as failure:
            error = f'HTTP {failure.code}'
            if not retry_http:
                raise RuntimeError(f'{url} {error}') from None
        except (URLError, TimeoutError, ValueError, KeyError) as failure:
            error = str(failure)
        if monotonic() >= deadline:
            raise RuntimeError(f'{url} failed readiness: {error}')
        sleep(0.3)


def switch(release):
    require_deployable(release_dir(release).parent)
    current = route()
    colour = inactive()
    if active_sandbox(STORE).name != current.get('release'):
        raise ValueError('Proxy and active release pointer must agree before switching')
    instance = inspect(colour)
    if not instance or not instance['running'] or instance['release'] != release:
        raise ValueError(f'{container(colour)} is not running {release}')
    marker = STATE / 'fail-next-health'
    fault = marker.is_file()
    marker.unlink(missing_ok=True)
    install_route({'colour': colour, 'release': release,
                   'previous': {'colour': current['colour'], 'release': current['release']},
                   'prior_previous': current.get('previous'), 'fail_health': fault})
    print(f'Switched {current["colour"]}/{current["release"]} to {colour}/{release}', flush=True)


def rollback(baseline=None, candidate=None):
    current = route()
    committed = active_sandbox(STORE)
    if candidate and committed.name != baseline:
        raise ValueError(f'Expected committed baseline {baseline}, found {committed.name}')
    if baseline and current.get('release') == baseline:
        # A switch may time out after replacing the file and before signaling nginx.
        docker('exec', 'gp-proxy', 'nginx', '-s', 'reload')
        health('gp-proxy', baseline, retry_http=True)
        print(f'Baseline {baseline} is still routed', flush=True)
        return
    previous = current.get('previous')
    if not previous or (baseline and (previous['release'] != baseline or current['release'] != candidate)):
        raise ValueError('No matching previous release to restore')
    if not baseline and current['release'] != committed.name:
        raise ValueError('Proxy and active release pointer must agree before manual rollback')
    start(previous['colour'], previous['release'])
    health(container(previous['colour']), previous['release'], retry_http=True)
    previous_target = current.get('prior_previous') if baseline else {
        'colour': current['colour'], 'release': current['release'],
    }
    install_route({**previous, 'previous': previous_target})
    try:
        health('gp-proxy', previous['release'], retry_http=True)
        if baseline is None:
            activate(STORE, committed.with_name(previous['release']))
    except (RuntimeError, OSError):
        if baseline is None:
            install_route(current)
        raise
    print(f'Rolled back to {previous["colour"]}/{previous["release"]}', flush=True)


def initialize():
    (STORE / 'versions').mkdir(parents=True, exist_ok=True)
    with lock(STORE / '.lock'):
        if not (STORE / 'active').is_symlink():
            baseline = STORE / 'versions/baseline'
            baseline.mkdir(exist_ok=True)
            shutil.copytree(ROOT / 'demo-app', baseline / 'npm', dirs_exist_ok=True,
                            ignore=shutil.ignore_patterns('node_modules', '.git'))
            generate_inventory(baseline)
            build('baseline')
            start('blue', 'baseline')
            health('gp-app-blue', 'baseline', retry_http=True)
            install_route({'colour': 'blue', 'release': 'baseline', 'previous': None})
            _link(STORE / 'active', baseline)
        committed = active_sandbox(STORE).name
        current = route()
        if current.get('previous') and not (STORE / 'previous').is_symlink():
            _link(STORE / 'previous', STORE / 'versions' / current['previous']['release'])
        if current.get('release') != committed:
            rollback(committed, current.get('release'))
        else:
            start(current['colour'], committed)
        health('gp-proxy', committed, retry_http=True)
    remove_old_candidates(STORE)
    remove_old_images()


def run_test(release):
    release_dir(release)
    if route().get('release') != active_sandbox(STORE).name:
        raise ValueError('Proxy and active release pointer must agree before testing')
    idle = inactive()
    if inspect(idle):
        docker('rm', '-f', container(idle))
    source = Path(os.environ['GP_HOST_STATE']) / 'releases/versions' / release / 'npm'
    try:
        docker('run', '--rm', '--name', 'gp-test', '--network', 'none', '--cpus', '1', '--memory', '104m',
               '--memory-swap', '104m', '--pids-limit', '32', '--read-only', '--log-driver', 'none',
               '--tmpfs', '/tmp:size=4m,mode=1777', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
               '--user', 'node', '--label', f'{LABEL}={OWNER}',
               '--mount', f'type=bind,src={source},dst=/shop,readonly', '--workdir', '/shop',
               '--env', 'npm_config_cache=/tmp/npm', NODE, 'timeout', '60', 'npm', '--ignore-scripts', 'test',
               timeout=75)
    except subprocess.TimeoutExpired:
        docker('rm', '-f', 'gp-test', check=False, timeout=10)
        raise RuntimeError('The isolated test container exceeded its time limit') from None


def main():
    operation = sys.argv[1]
    if os.environ.get('GUARDPOLICY_RELEASE_STORE', str(STORE)) != str(STORE):
        raise ValueError('Hook release store differs from the demo store')
    baseline = os.environ.get('GUARDPOLICY_BASELINE')
    release = os.environ.get('GUARDPOLICY_CANDIDATE')
    args = sys.argv[2:]
    if operation == 'health':
        if args:
            phase = args[0]
            if len(args) > 1:
                _, release = args
        else:
            phase = 'proxy'
        if phase not in ('candidate', 'proxy'):
            raise ValueError('Use health.sh candidate|proxy RELEASE')
        release_dir(release)
        with lock(STATE / '.deploy.lock'):
            health(container(inactive()) if phase == 'candidate' else 'gp-proxy', release,
                   retry_http=phase == 'candidate')
        return
    if args:
        release, = args
    if operation == 'status':
        print(json.dumps({'route': route(), 'active': active_sandbox(STORE).name,
                          'containers': {colour: inspect(colour) for colour in COLOURS}}, sort_keys=True))
        return
    with lock(STATE / '.deploy.lock'):
        if operation == 'initialize':
            initialize()
        elif operation == 'test':
            run_test(release)
        elif operation == 'build':
            build(release)
        elif operation == 'start':
            start(inactive(), release)
        elif operation == 'switch':
            switch(release)
        elif operation == 'rollback':
            if baseline is None:
                with lock(STORE / '.lock'):
                    rollback()
            else:
                rollback(baseline, release)
        else:
            raise ValueError('Unknown deployment operation')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        print(f'GuardPolicy deploy: {error}', file=sys.stderr, flush=True)
        raise SystemExit(1) from None
