#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."

mkdir -p deploy/.local/docker deploy/evidence
export DOCKER_CONFIG=${DOCKER_CONFIG:-"$PWD/deploy/.local/docker"}
export GP_REPO=guardpolicy/demo-shop SMEE_URL=http://127.0.0.1:3001 GP_SCAN_INTERVAL=3600 GP_DELAY_FIRST_SCAN=1
export GP_HOOK_SYNC=0
export GP_ROOT
GP_ROOT=$(mktemp -d "$PWD/deploy/.local/proof-XXXXXX")
mkdir -p "$GP_ROOT/state/proxy" "$GP_ROOT/secrets"
(umask 077; od -An -N32 -tx1 /dev/urandom | tr -d ' \n' > "$GP_ROOT/secrets/webhook-secret")
compose=(docker compose -f deploy/compose.yml -f deploy/local/compose.yml --profile smee)

if [[ -n $(docker ps -a --filter 'name=^/gp-' -q) ]]; then
    echo 'A gp- deployment is already present. Run the proof on a free demo namespace.' >&2
    exit 1
fi
for image in agent dashboard smee; do
    "${compose[@]}" build "$image"
done

run_case() (
    set -euo pipefail
    local scenario=$1 expected=$2 output="deploy/evidence/$1"
    export GP_ROOT="$GP_ROOT/$scenario"
    mkdir -p "$GP_ROOT/state/proxy" "$GP_ROOT/secrets"
    install -m 600 "$(dirname "$GP_ROOT")/secrets/webhook-secret" "$GP_ROOT/secrets/webhook-secret"
    install -m 600 /dev/null "$GP_ROOT/secrets/github-token"
    install -m 600 /dev/null "$GP_ROOT/secrets/gemini-api-key"
    install -m 600 /dev/null "$GP_ROOT/secrets/github-oauth-client-secret"
    install -d -m 700 "$GP_ROOT/secrets/admin"
    cleanup() {
        local result=$?
        if [[ $result != 0 ]]; then
            "${compose[@]}" logs --no-color --tail 100 >&2 || true
        fi
        bash deploy/bin/teardown.sh >/dev/null
        return "$result"
    }
    trap cleanup EXIT
    # Keep this proof focused on the ordinary lodash promotion and rollback.
    "${compose[@]}" up -d --no-build proxy
    "${compose[@]}" run --rm --no-deps --entrypoint /bin/sh agent -ec '
        sed -i "s/\"marked\": \"2.1.3\"/\"marked\": \"4.0.10\"/" deploy/demo-app/package.json
        sed -i "s/const marked =/const { marked } =/" deploy/demo-app/server.cjs
        exec deploy/bin/initialize.sh
    '
    "${compose[@]}" up -d --no-build proxy agent dashboard smee
    echo "Scenario $scenario at $(date -u +%FT%TZ)"

    local ready=0
    for ((attempt=0; attempt<100; attempt++)); do
        if "${compose[@]}" logs --no-color agent | rg -q 'Webhook listening' &&
           "${compose[@]}" logs --no-color smee | rg -q 'Connected to' &&
           curl -fsS http://127.0.0.1:18080/health > "$GP_ROOT/before.json" 2>/dev/null; then
            ready=1
            break
        fi
        sleep 2
    done
    [[ $ready == 1 ]]
    echo 'Before, through gp-proxy'
    cat "$GP_ROOT/before.json"
    echo
    python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["release"]=="baseline" and d["dependencies"]["lodash"]=="4.17.20", d' < "$GP_ROOT/before.json"
    if [[ $scenario == rollback ]]; then
        touch "$GP_ROOT/state/fail-next-health"
    fi
    "${compose[@]}" exec -T agent python3 deploy/bin/send-demo-alert.py --url http://gp-smee:3001/

    local decided=0
    for ((attempt=0; attempt<120; attempt++)); do
        if "${compose[@]}" exec -T agent python3 -c 'import glob,json,sys; d=json.load(open(glob.glob("/state/reports/agent-events-*.json")[0])); relevant=[x for x in d if x["source"]=="WEBHOOK"]; print(json.dumps(relevant[-1],indent=2)) if relevant else sys.exit(1)' > "$GP_ROOT/decision.json"; then
            decided=1
            break
        fi
        sleep 2
    done
    [[ $decided == 1 ]]
    cp "$GP_ROOT/decision.json" "$output-decision.json"
    echo 'Smee forwarded to Java'
    "${compose[@]}" logs --no-color smee | rg 'POST .* - 202'
    "${compose[@]}" logs --no-color agent | rg 'Updating npm lodash:'
    python3 - "$expected" "$output-decision.json" <<'PY'
import json
import sys
expected, path = sys.argv[1:]
with open(path) as stream:
    decision = json.load(stream)
print(f'Java decision: {decision["source"]} {decision["status"]} active={decision.get("activeRelease")}')
print('Actions:', ', '.join(decision['actions']))
print('Matched rules:', ', '.join(decision['matchedRules']))
for hook in decision['deployHooks']:
    print(f'{hook["step"]}: {hook["status"]}')
    if hook['step'] in ('test', 'preflight', 'activate', 'health', 'rollback'):
        print(hook['output'])
assert decision['status'] == expected, decision
assert decision['activeRelease'] == 'baseline' if expected == 'rolled_back' else decision['activeRelease'].startswith('candidate-')
PY
    echo 'After, through gp-proxy'
    curl -fsS http://127.0.0.1:18080/health > "$GP_ROOT/after.json"
    cat "$GP_ROOT/after.json"
    echo
    python3 - "$expected" "$GP_ROOT/after.json" <<'PY'
import json
import sys
expected, path = sys.argv[1:]
with open(path) as stream:
    health = json.load(stream)
if expected == 'rolled_back':
    assert health['release'] == 'baseline' and health['dependencies']['lodash'] == '4.17.20', health
else:
    assert health['release'].startswith('candidate-') and health['dependencies']['lodash'] != '4.17.20', health
PY
    "${compose[@]}" exec -T agent deploy/bin/status.sh
    echo 'Existing dashboard API'
    curl -fsS http://127.0.0.1:8765/api/health
    echo
    curl -fsS http://127.0.0.1:8765/api/release > "$output-dashboard-release.json"
    curl -fsS http://127.0.0.1:8765/api/report > "$GP_ROOT/report.json"
    python3 - "$expected" "$output-dashboard-release.json" "$GP_ROOT/report.json" <<'PY'
import json
import sys
expected, release_path, scan_path = sys.argv[1:]
with open(release_path) as stream:
    release = json.load(stream)
with open(scan_path) as stream:
    scan = json.load(stream)
assert release['status'] == expected and release['scans_complete'], release
assert scan['status'] == ('findings' if expected == 'rolled_back' else 'clean'), scan['status']
print(f'Dashboard release: {release["status"]}; dashboard active scan: {scan["status"]}')
PY
    echo 'Container memory limits and port bindings'
    docker inspect --format '{{.Name}} {{.HostConfig.Memory}} {{json .HostConfig.PortBindings}} oom={{.State.OOMKilled}}' \
        gp-proxy gp-agent gp-dashboard gp-smee gp-app-blue gp-app-green | tee "$GP_ROOT/resources.txt"
    python3 - "$GP_ROOT/resources.txt" <<'PY'
import json
import sys
limits = {}
published = {'/gp-proxy': {'127.0.0.1:18080', '127.0.0.1:8765'}, '/gp-agent': {'127.0.0.1:18766'}}
with open(sys.argv[1]) as stream:
    for line in stream:
        name, limit, bindings, oom = line.split()
        assert int(limit) > 0 and oom == 'oom=false', line
        limits[name] = int(limit)
        urls = {binding['HostIp'] + ':' + binding['HostPort']
                for group in (json.loads(bindings) or {}).values() for binding in group}
        assert urls == published.get(name, set()), line
steady = sum(limits.values())
testing = steady - min(limits['/gp-app-blue'], limits['/gp-app-green']) + 104 * 1024 * 1024
assert max(steady, testing) <= 450_000_000, (steady, testing)
print(f'Maximum capped container memory with gp-test: {testing} bytes')
PY
)

for scenario in success rollback; do
    expected=promoted
    if [[ $scenario == rollback ]]; then expected=rolled_back; fi
    run_case "$scenario" "$expected" | tee "deploy/evidence/$scenario.txt"
done
