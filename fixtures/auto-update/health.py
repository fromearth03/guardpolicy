"""Run the sandbox health endpoint at the candidate or active path."""
import contextlib
import json
from pathlib import Path
import select
import subprocess
import sys
from urllib.request import urlopen


def main():
    release = Path.cwd()
    with subprocess.Popen(['node', 'app.cjs'], cwd=release / 'npm',
                          stdout=subprocess.PIPE, text=True) as server:
        try:
            if not select.select([server.stdout], [], [], 10)[0]:
                raise TimeoutError('The service did not start within ten seconds')
            port = int(server.stdout.readline())
            with contextlib.closing(urlopen(f'http://127.0.0.1:{port}/health', timeout=5)) as response:
                state = json.load(response)
            if state != {'status': 'ready', 'sample': 9}:
                raise ValueError(f'Unexpected health response: {state}')
            print('Sandbox health endpoint returned ready')
            return 0
        except (OSError, ValueError) as error:
            print(f'Health check failed: {error}', file=sys.stderr)
            return 1
        finally:
            server.terminate()


if __name__ == '__main__':
    sys.exit(main())
