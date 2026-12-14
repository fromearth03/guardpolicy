#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."

compose=(docker compose -f deploy/compose.yml)
if [[ -f .env ]]; then compose+=(--env-file .env); fi
"${compose[@]}" stop agent
for name in gp-app-blue gp-app-green gp-test; do
    if owner=$(docker container inspect --format '{{ index .Config.Labels "com.guardpolicy.demo" }}' "$name" 2>/dev/null); then
        if [[ $owner == live-deploy ]]; then
            docker rm -f "$name"
        fi
    fi
done
"${compose[@]}" --profile tunnel --profile smee down

if [[ ${1:-} == --images ]]; then
    for ref in $(docker image ls --filter label=com.guardpolicy.demo=live-deploy --format '{{.Repository}}:{{.Tag}}'); do
        case "$ref" in
            gp-agent:local|gp-dashboard:local|gp-smee:local|gp-demo-app:*) docker image rm "$ref" ;;
        esac
    done
fi
