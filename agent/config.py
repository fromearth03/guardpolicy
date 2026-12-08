"""Settings and secret readers shared by the admin API and agent consumers."""
import json
import os
from pathlib import Path
import re
from tempfile import NamedTemporaryFile

DEFAULT_MODELS = 'gemini-2.5-flash,gemini-3-flash-preview,gemini-3.8-flash'
DEFAULTS = {
    'llm_models': DEFAULT_MODELS.split(','),
    'llm_daily_cap': 20,
    'llm_timeout_seconds': 120,
    'llm_cooldown_minutes': 30,
    'auto_merge': True,
    'scan_interval_seconds': 300,
}
MODEL_NAME = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,99}')
ADMIN_MODEL_NAME = re.compile(r'[a-z0-9.\-]{3,60}')
BOUNDS = {
    'llm_daily_cap': (1, 500),
    'llm_timeout_seconds': (10, 300),
    'llm_cooldown_minutes': (0, 1440),
    'scan_interval_seconds': (60, 86400),
}
SECRET_FILES = {
    'gemini_api_key': ('gemini-api-key', 'GP_GEMINI_KEY_FILE'),
    'github_token': ('github-token', None),
    'webhook_secret': ('webhook-secret', 'GP_WEBHOOK_SECRET_FILE'),
}
GEMINI_BASE = 'https://generativelanguage.googleapis.com'


def state_directory():
    return Path(os.environ.get('GP_STATE_DIR', 'data'))


def secret_directory():
    return Path(os.environ.get('GP_SECRETS_DIR', '/run/gp-secrets'))


def read_settings(state):
    try:
        return json.loads((state / 'config' / 'settings.json').read_text(encoding='utf-8'))
    except FileNotFoundError:
        return {}


def validate_settings(settings):
    fields = {}
    for key, value in settings.items():
        if key == 'llm_models':
            if (not isinstance(value, list) or not 1 <= len(value) <= 5
                    or any(not isinstance(name, str) or not ADMIN_MODEL_NAME.fullmatch(name) for name in value)):
                fields[key] = 'Use 1 to 5 model names with 3 to 60 lowercase letters, digits, dots or hyphens each'
        elif key == 'auto_merge':
            if type(value) is not bool:
                fields[key] = 'Use true or false'
        elif key in BOUNDS:
            low, high = BOUNDS[key]
            if type(value) is not int or not low <= value <= high:
                fields[key] = f'Use an integer from {low} to {high}'
        else:
            fields[key] = 'Unknown setting'
    return fields


def env_int(name, default, minimum):
    try:
        value = int(os.environ.get(name, default))
    except ValueError:
        return default
    return value if minimum <= value <= 2**31 - 1 else default


def effective_settings(state):
    values = {
        'llm_models': [name for value in os.environ.get('GP_LLM_MODELS', DEFAULT_MODELS).split(',')
                       if MODEL_NAME.fullmatch(name := value.strip())],
        'llm_daily_cap': env_int('GP_LLM_DAILY_CAP', DEFAULTS['llm_daily_cap'], 0),
        'llm_timeout_seconds': env_int('GP_LLM_TIMEOUT', DEFAULTS['llm_timeout_seconds'], 1),
        'llm_cooldown_minutes': env_int('GP_LLM_COOLDOWN_MINUTES', DEFAULTS['llm_cooldown_minutes'], 0),
        'auto_merge': os.environ.get('GP_AUTO_MERGE', '1') == '1',
        'scan_interval_seconds': env_int('GP_SCAN_INTERVAL', DEFAULTS['scan_interval_seconds'], 1),
    }
    values.update(read_settings(state))
    return values


def secret_record(name, *, directory=None, fallback=None):
    """Read the override verbatim or normalize a legacy file ending."""
    filename, env = SECRET_FILES[name]
    directory = secret_directory() if directory is None else directory
    if fallback is None:
        default = '/run/secrets/' + filename
        fallback = Path(os.environ.get(env, default) if env else default)
    for path, is_override in ((directory / filename, True), (fallback, False)):
        try:
            with path.open(encoding='utf-8') as source:
                value = source.read(4096)
                modified = os.fstat(source.fileno()).st_mtime
            if not is_override:
                value = value.rstrip() if name == 'webhook_secret' else value.strip()
            return value, modified if value else None
        except FileNotFoundError:
            continue
    return '', None


def atomic_write(path, content):
    """Replace a file with a complete mode-600 version on the same filesystem."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = NamedTemporaryFile(mode='wb', dir=path.parent, delete=False)
    staged = Path(temporary.name)
    try:
        with temporary:
            temporary.write(content)
            temporary.flush()
            os.fsync(temporary.fileno())
        staged.replace(path)
    finally:
        staged.unlink(missing_ok=True)
