"""Files backing authenticated config, policy and audit operations."""
from collections import deque
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
from threading import RLock
from uuid import uuid4

from .config import DEFAULTS, SECRET_FILES, atomic_write, effective_settings, read_settings, secret_record
from .policy import POLICY, validate_policy

SECRET_FORMATS = {
    'gemini_api_key': re.compile(r'AIza[0-9A-Za-z_\-]{35}'),
    'github_token': re.compile(r'(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{50,255})'),
}


def valid_secret(name, value):
    if not isinstance(value, str):
        return False
    if name == 'webhook_secret':
        return 20 <= len(value) <= 200 and value.isprintable()
    return bool(SECRET_FORMATS[name].fullmatch(value))


def iso(seconds=None):
    return (datetime.now(timezone.utc) if seconds is None
            else datetime.fromtimestamp(seconds, timezone.utc)).isoformat()


def read_json(path):
    try:
        return json.loads(path.read_text(encoding='utf-8'))
    except FileNotFoundError:
        return {}


class AdminStorage:
    def __init__(self, state, secrets):
        self.state = Path(state)
        self.secrets = Path(secrets)
        self.settings_path = self.state / 'config' / 'settings.json'
        self.policy_path = self.state / 'config' / 'deployment.guard'
        self.audit_path = self.state / 'config' / 'audit.jsonl'
        self.lock = RLock()

    def config(self):
        settings = effective_settings(self.state)
        llm = self.state / 'releases' / 'llm-repair'
        today = datetime.now(timezone.utc).date().isoformat()
        counter = read_json(llm / 'attempts.json')
        until = read_json(llm / 'cooldown.json').get('until')
        usage = {'date': today, 'attempts': counter['attempts'] if counter.get('date') == today else 0,
                 'cap': settings['llm_daily_cap'], 'cooldown_until': iso(until) if until is not None else None}
        secrets = {}
        for name in SECRET_FILES:
            value, modified = self.secret(name)
            hint = '…' + value[-4:] if name != 'webhook_secret' and len(value) > 4 else None
            secrets[name] = {'set': bool(value), 'hint': hint,
                             'updated_at': iso(modified) if modified is not None else None}
        applies = dict.fromkeys(DEFAULTS, 'next_run')
        applies['scan_interval_seconds'] = 'restart'
        return {'settings': settings, 'defaults': DEFAULTS, 'applies': applies, 'llm_usage': usage,
                'secrets': secrets}

    def secret(self, name):
        return secret_record(name, directory=self.secrets)

    def update_settings(self, changes, actor, ip, action='settings_changed'):
        with self.lock:
            settings = read_settings(self.state)
            old = {key: settings.get(key) for key in changes}
            for key, value in changes.items():
                if value is None:
                    settings.pop(key, None)
                else:
                    settings[key] = value
            self._record_change(self.settings_path, json.dumps(settings).encode(),
                                actor, ip, action, 'settings', old, changes)

    def update_secret(self, name, value, actor, ip):
        path = self.secrets / SECRET_FILES[name][0]
        with self.lock:
            self._record_change(path, value.encode(), actor, ip, 'secret_changed', name, None, None)

    def policy(self):
        with self.lock:
            text, modified, source = self._read_policy()
        validation = validate_policy(text)
        return self.policy_view(text, modified, source, validation)

    def _read_policy(self):
        for path, source in ((self.policy_path, 'custom'), (POLICY, 'default')):
            try:
                with path.open(encoding='utf-8', newline='') as policy:
                    return policy.read(), iso(os.fstat(policy.fileno()).st_mtime), source
            except FileNotFoundError:
                if source == 'default':
                    raise

    @staticmethod
    def policy_view(text, modified, source, validation):
        return {'text': text, 'rules': validation['rules'], 'updated_at': modified, 'source': source}

    def update_policy(self, text, validation, actor, ip, action='policy_changed'):
        with self.lock:
            before, _, source = self._read_policy()
            previous = validate_policy(before)
            default = text is None
            if default:
                after = POLICY.read_text(encoding='utf-8')
                validation = validate_policy(after)
            else:
                after = text
            old = {'text': before, 'source': source, 'rule_count': len(previous['rules'])}
            new = {'text': after, 'source': 'default' if default else 'custom',
                   'rule_count': len(validation['rules'])}
            self._record_change(self.policy_path, None if default else after.encode(),
                                actor, ip, action, 'policy', old, new)
            _, modified, source = self._read_policy()
            return self.policy_view(after, modified, source, validation)

    def audit(self, actor, ip, action, target, old=None, new=None):
        entry = {'id': uuid4().hex, 'at': iso(), 'actor': actor, 'ip': ip, 'action': action,
                 'target': target, 'old': old, 'new': new}
        self.audit_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with self.lock:
            fd = os.open(self.audit_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, 'wb', buffering=0) as audit:
                os.fchmod(audit.fileno(), 0o600)
                size = os.fstat(audit.fileno()).st_size
                try:
                    data = memoryview(json.dumps(entry, separators=(',', ':')).encode() + b'\n')
                    while data:
                        written = audit.write(data)
                        if not written:
                            raise OSError('Could not append the audit entry')
                        data = data[written:]
                    os.fsync(audit.fileno())
                except OSError:
                    os.ftruncate(audit.fileno(), size)
                    raise

    def _record_change(self, path, content, actor, ip, action, target, old, new):
        try:
            original = path.read_bytes()
        except FileNotFoundError:
            original = None
        self._write_or_remove(path, content)
        try:
            self.audit(actor, ip, action, target, old, new)
        except OSError:
            self._write_or_remove(path, original)
            raise

    @staticmethod
    def _write_or_remove(path, content):
        if content is None:
            path.unlink(missing_ok=True)
        else:
            atomic_write(path, content)

    def _entries(self):
        try:
            with self.audit_path.open(encoding='utf-8') as audit:
                yield from (json.loads(line) for line in audit)
        except FileNotFoundError:
            return

    def entries(self, limit):
        with self.lock:
            recent = deque(self._entries(), maxlen=limit)
        for entry in recent:
            if entry['target'] == 'policy':
                for side in ('old', 'new'):
                    entry[side] = {'rule_count': entry[side]['rule_count']}
        return list(reversed(recent))

    def rollback(self, entry_id, actor, ip):
        with self.lock:
            entry = next((item for item in self._entries() if item['id'] == entry_id), None)
            if entry is None:
                return 404
            if entry['target'] == 'settings':
                self.update_settings(entry['old'], actor, ip, 'rollback')
            elif entry['target'] == 'policy':
                previous = entry['old']
                text = previous['text'] if previous['source'] == 'custom' else None
                validation = validate_policy(text) if text is not None else None
                if validation is not None and not validation['valid']:
                    return 409
                self.update_policy(text, validation, actor, ip, 'rollback')
            else:
                return 409
        return 200
