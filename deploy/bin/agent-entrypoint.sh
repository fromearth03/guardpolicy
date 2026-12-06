#!/bin/sh
set -eu
: "${GP_REPO:?Set GP_REPO to the GitHub repository owner/name}"
: "${GP_HOST_STATE:?Set GP_HOST_STATE to the host path of state}"
mkdir -p /state/reports
/opt/guardpolicy/deploy/bin/initialize.sh
if [ "${GP_HOOK_SYNC:-1}" = 1 ]; then
    python3 -m agent.hook_sync &
fi
log=$(mktemp /state/reports/agent-events-XXXXXXXX.json)
# DecisionLog requires a fresh path. mktemp reserved the unique name.
rm "$log"
set -- run --project /state/releases --webhook "$GP_REPO" /state/releases \
    --webhook-bind 0.0.0.0 --webhook-secret-file /run/secrets/webhook-secret \
    --interval-seconds "${GP_SCAN_INTERVAL:-300}" --sandbox --deploy-hook /opt/guardpolicy/deploy/hook.json --log "$log"
if [ "${GP_DELAY_FIRST_SCAN:-1}" = 1 ]; then
    set -- "$@" --delay-first-scan
fi
exec java -ea -Xms8m -Xmx128m -Xss384k -XX:+UseSerialGC -XX:ActiveProcessorCount=2 \
    -XX:ReservedCodeCacheSize=24m -XX:MaxMetaspaceSize=48m \
    -cp 'core/build/classes:core/lib/*' security.AgentMain "$@"
