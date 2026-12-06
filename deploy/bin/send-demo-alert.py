#!/usr/bin/env python3
"""Send a signed synthetic lodash alert to this demo's webhook or local Smee relay."""
import argparse
import hmac
import hashlib
import json
import os
from pathlib import Path
from uuid import uuid4
from urllib.request import Request, urlopen

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--url', default='http://127.0.0.1:8766/webhook/github')
parser.add_argument('--secret', type=Path, default=Path('/run/secrets/webhook-secret'))
parser.add_argument('--repo', default=os.getenv('GP_REPO'), help='GitHub owner/repository')
args = parser.parse_args()
if not args.repo:
    parser.error('Set GP_REPO or pass --repo')
body = json.dumps({
    'action': 'created', 'repository': {'full_name': args.repo},
    'alert': {'number': 1, 'dependency': {'package': {'ecosystem': 'npm', 'name': 'lodash'}},
              'security_advisory': {'ghsa_id': 'GHSA-35jh-r3h4-6jhm', 'cve_id': 'CVE-2021-23337'}},
}, separators=(',', ':')).encode()
secret = args.secret.read_text().rstrip().encode()
if len(secret) < 32:
    parser.error('The webhook secret must have at least 32 bytes')
digest = hmac.new(secret, body, hashlib.sha256).hexdigest()
delivery = str(uuid4())
with urlopen(Request(args.url, data=body, headers={
        'Content-Type': 'application/json', 'X-Hub-Signature-256': 'sha256=' + digest,
        'X-GitHub-Event': 'dependabot_alert', 'X-GitHub-Delivery': delivery}), timeout=10) as response:
    print(f'Signed dependabot_alert {delivery}: HTTP {response.status}')
    if response.status != 202:
        raise SystemExit(1)
