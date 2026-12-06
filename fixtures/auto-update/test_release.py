"""Run sequential smoke tests against the sandbox's installed dependencies."""
from pathlib import Path
import os
import subprocess


def main():
    root = Path.cwd()
    env = dict(os.environ, GOTOOLCHAIN='local', BUNDLE_PATH='.bundle-packages',
               BUNDLE_DISABLE_SHARED_GEMS='1', DOTNET_CLI_TELEMETRY_OPTOUT='1')
    suites = {
        'npm': ['npm', 'test'],
        'go': ['go', 'test', './...'],
        'python': ['.sandbox-python/bin/python', '-I', 'check.py'],
        'rust': ['cargo', 'test', '--locked'],
        'java': ['mvn', '-B', '-ntp', 'test'],
        'dotnet': ['dotnet', 'run', '--no-restore'],
        'php': ['php', 'check.php'],
        'ruby': ['bundle', 'exec', 'ruby', 'check.rb'],
    }
    for directory, command in suites.items():
        project = root / directory
        if not project.is_dir():
            continue
        result = subprocess.run(command, cwd=project, env=env, timeout=240)
        if result.returncode:
            return result.returncode
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
