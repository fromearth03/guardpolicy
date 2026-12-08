#!/usr/bin/env python3
"""Capture the docs figures from an already running dashboard using Chrome DevTools."""

import argparse
import base64
import json
import os
from pathlib import Path
import select
import shutil
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic
from urllib.request import urlopen


WIDTH, HEIGHT = 1440, 900
MAX_BYTES = 250_000
OUTPUT = Path(__file__).resolve().parents[1] / 'web' / 'assets' / 'docs'
SHOTS = {
    'overview': ('overview', ['severity-kpi', 'active-release', 'last-scan', 'llm-status', 'ecosystem-chart']),
    'findings': ('findings', ['finding-search', 'finding-ecosystem', 'finding-severity', 'finding-count']),
    'maintenance': ('remediation', ['llm-status', 'repair-cap', 'repair-cooldown', 'repair-pr', 'changes']),
    'agent': ('agent', ['filter-source', 'filter-project', 'timeline-item', 'workers']),
    'source-review': ('source-review', ['source-model', 'source-count', 'source-files', 'source-lines']),
}


class DevTools:
    def __init__(self, commands, responses):
        self.commands = commands
        self.responses = responses
        self.buffer = bytearray()
        self.sequence = 0
        target = self.call('Target.createTarget', url='about:blank')
        self.session = self.call('Target.attachToTarget', targetId=target['targetId'], flatten=True)['sessionId']

    def call(self, method, **params):
        self.sequence += 1
        command = {'id': self.sequence, 'method': method, 'params': params}
        if hasattr(self, 'session'):
            command['sessionId'] = self.session
        self.commands.write(json.dumps(command).encode() + b'\0')
        self.commands.flush()
        deadline = monotonic() + 18
        while True:
            while b'\0' not in self.buffer:
                if not select.select([self.responses], [], [], max(0, deadline - monotonic()))[0]:
                    raise TimeoutError(f'Chrome timed out on {method}')
                chunk = os.read(self.responses.fileno(), 65536)
                if not chunk:
                    raise RuntimeError('Chrome closed the DevTools pipe')
                self.buffer.extend(chunk)
            raw, _, self.buffer = self.buffer.partition(b'\0')
            response = json.loads(raw)
            if response.get('id') == self.sequence:
                if 'error' in response:
                    raise RuntimeError(response['error'])
                return response['result']

    def evaluate(self, expression):
        result = self.call('Runtime.evaluate', expression=expression, awaitPromise=True, returnByValue=True)
        if 'exceptionDetails' in result:
            raise RuntimeError(result['result'].get('description', 'Dashboard JavaScript failed'))
        return result['result'].get('value')

    def navigate(self, url):
        # Reload each document so the selected page renders from a fresh API read.
        self.call('Page.navigate', url='about:blank')
        result = self.call('Page.navigate', url=url)
        if result.get('errorText'):
            raise RuntimeError(result['errorText'])
        self.evaluate('''new Promise((resolve, reject) => {
          const start = performance.now();
          const ready = async () => {
            if (document.querySelector('#last-updated time')) {
              await document.fonts.ready;
              await Promise.all([...document.images].map(img => img.decode()));
              requestAnimationFrame(() => requestAnimationFrame(resolve));
            } else if (performance.now() - start > 10000) {
              reject(new Error('Dashboard did not finish loading'));
            } else {
              setTimeout(ready, 50);
            }
          };
          ready().catch(reject);
        })''')

    def labels(self, page, ids):
        return self.evaluate(f'''{json.dumps(ids)}.flatMap(id => {{
          const page = document.querySelector({json.dumps('[data-page="' + page + '"]')});
          const element = [...page.querySelectorAll(`[data-explain="${{id}}"]`)]
            .find(node => node.getBoundingClientRect().width && node.getBoundingClientRect().height);
          if (!element) return [];
          const bounds = element.getBoundingClientRect();
          const left = Math.max(0, bounds.left);
          const top = Math.max(0, bounds.top);
          const right = Math.min(innerWidth, bounds.right);
          const bottom = Math.min(innerHeight, bounds.bottom);
          if (right <= left || bottom <= top) return [];
          const percent = (value, size) => +(100 * value / size).toFixed(2);
          return [{{id, x: percent(left, innerWidth), y: percent(top, innerHeight),
            width: percent(right - left, innerWidth), height: percent(bottom - top, innerHeight)}}];
        }})''')

    def freeze_background(self):
        self.evaluate('''(async () => {
          const video = document.getElementById('space-video');
          function waitFor(event) {
            return new Promise((resolve, reject) => {
              const controller = new AbortController();
              const timeout = setTimeout(() => {
                controller.abort();
                reject(new Error(`Background video did not fire ${event}`));
              }, 8000);
              video.addEventListener(event, () => {
                clearTimeout(timeout);
                resolve();
              }, {once: true, signal: controller.signal});
            });
          }
          if (!video.classList.contains('is-ready')) await waitFor('playing');
          video.pause();
          const seeked = waitFor('seeked');
          video.currentTime = 4;
          await seeked;
          await Promise.all(video.getAnimations().map(animation => animation.finished));
        })()''')

    def screenshot(self):
        for quality in (82, 70, 55, 40):
            response = self.call('Page.captureScreenshot', format='jpeg', quality=quality, fromSurface=True)
            image = base64.b64decode(response['data'])
            if len(image) <= MAX_BYTES:
                return image
        raise ValueError('Screenshot exceeds the 250 KB limit')


def capture(chrome, base):
    with TemporaryDirectory(prefix='sgra-chrome-') as profile:
        from_python, to_chrome = os.pipe()
        from_chrome, to_python = os.pipe()
        # Chrome's DevTools pipe reads fd 3 and writes fd 4.
        args = ['/bin/bash', '-c', 'exec 3<&"$1" 4>&"$2"; shift 2; exec "$@"',
                'chrome-devtools', str(from_python), str(to_python), chrome,
                '--headless=new', '--remote-debugging-pipe', '--disable-background-networking',
                '--disable-extensions', '--disable-gpu', '--no-first-run', '--no-default-browser-check',
                f'--user-data-dir={profile}', 'about:blank']
        with (subprocess.Popen(args, pass_fds=(from_python, to_python), stderr=subprocess.DEVNULL) as browser,
              os.fdopen(to_chrome, 'wb') as commands, os.fdopen(from_chrome, 'rb') as responses):
            os.close(from_python)
            os.close(to_python)
            try:
                devtools = DevTools(commands, responses)
                devtools.call('Emulation.setDeviceMetricsOverride', width=WIDTH, height=HEIGHT,
                              deviceScaleFactor=1, mobile=False)
                devtools.call('Emulation.setEmulatedMedia',
                              features=[{'name': 'prefers-reduced-motion', 'value': 'no-preference'}])
                OUTPUT.mkdir(parents=True, exist_ok=True)
                for name, (page, ids) in SHOTS.items():
                    devtools.navigate(f'{base}/#{page}')
                    devtools.freeze_background()
                    labels = devtools.labels(page, ids)
                    if not labels:
                        raise ValueError(f'No visible labels for {name}')
                    image = devtools.screenshot()
                    (OUTPUT / f'{name}.jpg').write_bytes(image)
                    (OUTPUT / f'{name}.json').write_text(json.dumps(labels, indent=2) + '\n', encoding='utf-8')
                    print(f'{name}.jpg: {len(image):,} bytes, {len(labels)} callouts', flush=True)
            finally:
                browser.terminate()
                try:
                    browser.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    browser.kill()
                    browser.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--url', default='http://127.0.0.1:8765', help='URL of the already running dashboard')
    parser.add_argument('--chrome', default=shutil.which('google-chrome') or shutil.which('chromium'))
    args = parser.parse_args()
    if not args.chrome:
        parser.error('Google Chrome or Chromium is required')
    base = args.url.rstrip('/')
    with urlopen(base + '/', timeout=5) as response:
        if response.status != 200 or response.headers.get_content_type() != 'text/html':
            parser.error('The dashboard did not return HTML')
    capture(args.chrome, base)


if __name__ == '__main__':
    main()
