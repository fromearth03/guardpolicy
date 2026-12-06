"""Receive GitHub Dependabot pushes and scan a pinned project or sandbox immediately."""
from contextlib import closing
from datetime import datetime, timezone
import fcntl
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
from threading import Condition, Thread

from .controller import scan, write_report

ECOSYSTEMS = {'npm': 'npm', 'pip': 'PyPI', 'go': 'Go', 'gomod': 'Go', 'rust': 'crates.io',
              'cargo': 'crates.io', 'maven': 'Maven', 'nuget': 'NuGet', 'composer': 'Packagist',
              'rubygems': 'RubyGems', 'bundler': 'RubyGems'}
ADVISORY = re.compile(r'(?:CVE-[0-9]{4}-[0-9]{4,}|GHSA-[a-z0-9]{4}(?:-[a-z0-9]{4}){2})')
MAX_BODY = 1024 * 1024


def now():
    return datetime.now(timezone.utc).isoformat()


def read_alert(body, repository):
    """Extract a repository-scoped newly opened alert from a verified payload."""
    payload = json.loads(body)
    if not isinstance(payload, dict):
        raise ValueError('Expected an object')
    repo = payload.get('repository')
    if not isinstance(repo, dict) or str(repo.get('full_name', '')).casefold() != repository.casefold():
        raise PermissionError('Alert sent for a different repository')
    if payload.get('action') not in ('created', 'reopened', 'auto_reopened'):
        return None
    alert = payload.get('alert')
    if not isinstance(alert, dict) or not isinstance(alert.get('number'), int):
        raise ValueError('Missing Dependabot alert')
    dep = alert.get('dependency')
    advisory = alert.get('security_advisory')
    if not isinstance(dep, dict) or not isinstance(dep.get('package'), dict) or not isinstance(advisory, dict):
        raise ValueError('Missing advisory or dependency metadata')
    package = dep['package']
    ecosystem, name = package.get('ecosystem'), package.get('name')
    if (not isinstance(ecosystem, str) or not 1 <= len(ecosystem) <= 32
            or not isinstance(name, str) or not 1 <= len(name) <= 200 or not name.isprintable()):
        raise ValueError('Invalid dependency package')
    identifiers = [entry for key in ('ghsa_id', 'cve_id')
                   if isinstance(entry := advisory.get(key), str) and ADVISORY.fullmatch(entry)]
    if not identifiers:
        raise ValueError('Missing GHSA or CVE identifier')
    return {'repository': repository, 'number': alert['number'], 'advisories': identifiers,
            'ecosystem': ECOSYSTEMS.get(ecosystem.lower()), 'package': name, 'received_at': now()}


def package_key(ecosystem, name):
    if ecosystem == 'PyPI':
        return re.sub(r'[-_.]+', '-', name).lower()
    return name.casefold() if ecosystem == 'NuGet' else name


def process_alert(alert, target: Path, *, sandbox: bool, output: Path, receipt_path: Path):
    """Check the repository alert against live advisories for the configured inventory."""
    receipt = {**alert, 'status': 'scanning'}
    write_report(receipt_path, receipt)
    try:
        if sandbox:
            from .sandbox_update import repair_sandbox, scan_sandbox
            baseline, report = scan_sandbox(target)
        else:
            report = scan(target)
        identifiers = set(alert['advisories'])
        ecosystem = alert['ecosystem']
        name = package_key(ecosystem, alert['package'])
        matches = [item for item in report['findings'] if item['ecosystem'] == ecosystem
                   and package_key(ecosystem, item['package']) == name
                   and identifiers.intersection([item['id'], item.get('cve'), *item.get('aliases', [])])]
        receipt['matches'] = sorted({(item['id'], item['version']) for item in matches})
        report['trigger'] = {'type': 'dependabot_alert', 'repository': alert['repository'],
                             'delivery': alert['delivery'], 'advisories': alert['advisories']}
        write_report(output, report)
        if report['status'] == 'incomplete':
            receipt['status'] = 'scan_incomplete'
        elif not matches:
            receipt['status'] = 'no_verified_match'
        elif sandbox:
            receipt['status'] = 'repairing'
            write_report(receipt_path, receipt)
            result = repair_sandbox(target, baseline, report)
            receipt['status'] = result['status']
            receipt['active_release'] = result['active']
        else:
            receipt['status'] = 'match_verified'
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        print(f'Alert {alert["number"]}: {error}', file=sys.stderr, flush=True)
        receipt['status'] = 'failed'
    receipt['finished_at'] = now()
    write_report(receipt_path, receipt)


def receive(repository, secret, port, queue_path, target, sandbox, process):
    """Wake one worker on each verified webhook; persist deliveries across restarts."""
    queue_path.parent.mkdir(parents=True, exist_ok=True)
    condition = Condition()
    stopping = False

    def work():
        with closing(sqlite3.connect(queue_path)) as db:
            while True:
                with condition:
                    row = db.execute('SELECT id, alert FROM deliveries WHERE done = 0 ORDER BY rowid LIMIT 1').fetchone()
                    while not stopping and row is None:
                        condition.wait()
                        row = db.execute('SELECT id, alert FROM deliveries WHERE done = 0 ORDER BY rowid LIMIT 1').fetchone()
                    if stopping:
                        return
                try:
                    process(json.loads(row[1]))
                except (OSError, ValueError) as error:
                    print(f'Alert receipt could not be saved: {error}', file=sys.stderr, flush=True)
                with db:
                    db.execute('UPDATE deliveries SET done = 1 WHERE id = ?', (row[0],))

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(3)

        def do_POST(self):
            if self.path != '/webhook/github':
                self.send_error(404)
                return
            try:
                length = int(self.headers.get('Content-Length', '0'))
            except ValueError:
                length = 0
            if not 0 < length <= MAX_BODY:
                self.send_error(413)
                return
            try:
                body = self.rfile.read(length)
            except OSError:
                self.send_error(408)
                return
            digest = hmac.new(secret, body, hashlib.sha256).hexdigest()
            signature = self.headers.get('X-Hub-Signature-256', '').encode('utf-8')
            if len(body) != length or not hmac.compare_digest(signature, ('sha256=' + digest).encode()):
                self.send_error(403)
                return
            if self.headers.get('X-GitHub-Event') != 'dependabot_alert':
                self.reply(204)
                return
            delivery = self.headers.get('X-GitHub-Delivery', '')
            try:
                if not re.fullmatch(r'[0-9a-fA-F-]{36}', delivery):
                    raise ValueError('Missing delivery ID')
                alert = read_alert(body, repository)
            except PermissionError:
                self.send_error(403)
                return
            except (ValueError, RecursionError):
                self.send_error(400)
                return
            if alert is None:
                self.reply(204)
                return
            try:
                with condition, closing(sqlite3.connect(queue_path, timeout=1)) as db:
                    with db:
                        cursor = db.execute('INSERT OR IGNORE INTO deliveries (id, digest, alert) VALUES (?, ?, ?)',
                                            (delivery.lower(), digest, json.dumps({**alert, 'delivery': delivery})))
                    condition.notify()
                self.reply(202 if cursor.rowcount else 204)
            except sqlite3.Error:
                self.send_error(503)

        def reply(self, status):
            self.send_response(status)
            self.send_header('Content-Length', '0')
            self.end_headers()

    with queue_path.with_suffix(queue_path.suffix + '.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with closing(sqlite3.connect(queue_path)) as db, db:
            scope = json.dumps([repository.casefold(), str(target), sandbox])
            db.execute('CREATE TABLE IF NOT EXISTS configuration (id INTEGER PRIMARY KEY, scope TEXT NOT NULL)')
            db.execute('INSERT OR IGNORE INTO configuration VALUES (1, ?)', (scope,))
            if db.execute('SELECT scope FROM configuration WHERE id = 1').fetchone()[0] != scope:
                raise ValueError('Use a separate --queue for each repository and scan target')
            db.execute('''CREATE TABLE IF NOT EXISTS deliveries (
                id TEXT PRIMARY KEY, digest TEXT UNIQUE NOT NULL, alert TEXT NOT NULL, done INTEGER DEFAULT 0)''')
        with ThreadingHTTPServer(('127.0.0.1', port), Handler) as server:
            worker = Thread(target=work)
            worker.start()
            print(f'Listening for {repository} alerts at http://127.0.0.1:{server.server_port}/webhook/github', flush=True)
            try:
                server.serve_forever()
            finally:
                with condition:
                    stopping = True
                    condition.notify()
                worker.join()
