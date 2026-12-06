"""Run both real package test suites for a prepared sandbox release."""
from pathlib import Path
import os
import subprocess


def main():
    root = Path.cwd()
    env = dict(os.environ, GOTOOLCHAIN='local')
    for directory, command in [('npm', ['npm', 'test']), ('go', ['go', 'test', './...'])]:
        result = subprocess.run(command, cwd=root / directory, env=env, timeout=110)
        if result.returncode:
            return result.returncode
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
