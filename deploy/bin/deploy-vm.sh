#!/usr/bin/env bash
set -euo pipefail
cd "$HOME/guardpolicy-demo"
export GP_ROOT="$PWD"
test -f .env
test -s secrets/webhook-secret
test -s secrets/github-token
install -d -m 700 secrets/admin
for secret in secrets/gemini-api-key secrets/github-oauth-client-secret; do
    if [[ -d "$secret" ]]; then
        rmdir "$secret"
    fi
    if [[ ! -e "$secret" ]]; then
        install -m 600 /dev/null "$secret"
    fi
done
tar -xzf guardpolicy-demo.tgz
mkdir -p state/proxy
GP_PROXY_CONFIG_HASH=$(sha256sum deploy/proxy.conf | cut -d' ' -f1)
export GP_PROXY_CONFIG_HASH

compose=(docker compose --project-name gp-demo --env-file .env -f deploy/compose.yml)
"${compose[@]}" build agent
"${compose[@]}" build dashboard
"${compose[@]}" --profile smee stop smee
if grep -q '^GP_PUBLIC_URL=https://' .env; then
    # Public HTTPS name via the host Caddy: no tunnel, fixed webhook URL.
    "${compose[@]}" --profile tunnel stop tunnel
    "${compose[@]}" up -d --no-build proxy agent dashboard
else
    "${compose[@]}" --profile tunnel up -d --no-build proxy agent tunnel dashboard
fi

for ((attempt = 0; attempt < 90; attempt++)); do
    if curl -fsS --max-time 3 http://127.0.0.1:18080/health >/dev/null &&
       curl -fsS --max-time 3 http://127.0.0.1:8765/api/health >/dev/null &&
       "${compose[@]}" exec -T agent python3 -c '
from urllib.error import HTTPError
from urllib.request import urlopen

try:
    urlopen("http://127.0.0.1:8766/admin/api/session", timeout=2).close()
except OSError:
    raise SystemExit(1)

try:
    urlopen("http://127.0.0.1:8766/webhook/github", timeout=2).close()
except HTTPError as error:
    raise SystemExit(0 if error.code == 405 else 1)
except OSError:
    raise SystemExit(1)
raise SystemExit(1)
'; then
        echo 'Shop health, dashboard and agent webhook verified.'
        exit 0
    fi
    sleep 2
done

"${compose[@]}" --profile tunnel ps
echo 'Shop health, dashboard or agent webhook did not become ready.' >&2
exit 1
