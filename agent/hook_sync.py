"""Keep the repository's GitHub webhook subscribed and pointed at the current quick tunnel."""
import os
from pathlib import Path
import re
import sys
from time import sleep

from .config import secret_record
from .github import GitHub, GitHubError, json_request

METRICS = 'http://gp-tunnel:2000/quicktunnel'
HOSTNAME = re.compile(r'(?:https://)?([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.trycloudflare\.com)')
SECRET_FILE = Path('/run/secrets/webhook-secret')
EVENTS = {'dependabot_alert', 'workflow_run'}


class HookSync:
    def __init__(self, github, metrics=METRICS, *, hook_id=None, secret_file=SECRET_FILE, log=print):
        self.github = github
        self.metrics = metrics
        self.hook_id = hook_id
        self.secret_file = secret_file
        self.log = log
        self.applied = None

    def poll(self):
        metrics = json_request(self.metrics)
        hostname = metrics.get('hostname') if isinstance(metrics, dict) else None
        match = HOSTNAME.fullmatch(hostname) if isinstance(hostname, str) else None
        if match is None:
            raise GitHubError('Quick tunnel hostname is unavailable.')
        hostname = match[1]
        if hostname == self.applied:
            return

        hooks = [hook for hook in self.github.pages('/hooks')
                 if hook.get('active') is True and 'dependabot_alert' in hook.get('events', [])
                 and (self.hook_id is None or hook.get('id') == self.hook_id)]
        if len(hooks) != 1:
            raise GitHubError('Expected one active Dependabot webhook. Set GP_WEBHOOK_ID to select one.')
        hook = hooks[0]
        hook_id = hook.get('id')
        if type(hook_id) is not int or hook_id < 1:
            raise GitHubError('GitHub returned an invalid webhook ID.')
        target = {'url': f'https://{hostname}/webhook/github', 'content_type': 'json', 'insecure_ssl': '0'}
        current = hook.get('config', {})
        missing = sorted(EVENTS.difference(hook['events']))
        if missing:
            # Updating the full hook requires resending the shared secret to preserve signing.
            try:
                secret = secret_record('webhook_secret', fallback=self.secret_file)[0]
            except (OSError, UnicodeError):
                raise GitHubError('Webhook secret file is unreadable.') from None
            if len(secret.encode()) < 20:
                raise GitHubError('Webhook secret must be at least 20 bytes.')
            self.github.request(f'/hooks/{hook_id}', method='PATCH',
                                body={'add_events': missing, 'config': {**target, 'secret': secret}})
            self.log(f'Updated GitHub webhook {hook_id} subscriptions and target URL.')
        elif any(str(current.get(key)) != value for key, value in target.items()):
            self.github.request(f'/hooks/{hook_id}/config', method='PATCH', body=target)
            self.log(f'Updated GitHub webhook {hook_id} to {target["url"]}')
        self.applied = hostname


def main():
    def log(message):
        print(f'GuardPolicy hook sync: {message}', file=sys.stderr, flush=True)

    try:
        github = GitHub(os.environ.get('GP_REPO'))
        hook_id = int(os.environ['GP_WEBHOOK_ID']) if os.environ.get('GP_WEBHOOK_ID') else None
        if hook_id is not None and hook_id < 1:
            raise ValueError('Expected a positive ID')
    except (GitHubError, ValueError):
        log('Set GP_REPO and use a positive GP_WEBHOOK_ID when selecting a hook.')
        return
    sync = HookSync(github, hook_id=hook_id, log=log)
    backoff = 5
    while True:
        try:
            sync.poll()
        except (GitHubError, AttributeError, TypeError) as error:
            message = str(error) if isinstance(error, GitHubError) else 'Invalid webhook response.'
            log(f'{message} Retrying in {backoff}s.')
            sleep(backoff)
            backoff = min(backoff * 2, 60)
        else:
            backoff = 5
            sleep(15)


if __name__ == '__main__':
    main()
