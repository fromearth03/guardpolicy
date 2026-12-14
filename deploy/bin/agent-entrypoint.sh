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
interval=$(python3 -m agent scan-interval)
python3 -m agent webhook --bind 0.0.0.0 --port 8766 --webhook-upstream-port 8768 &
set -- run --project /state/releases --webhook "$GP_REPO" /state/releases \
    --webhook-bind 0.0.0.0 --webhook-port 8768 --webhook-secret-file /run/secrets/webhook-secret \
    --interval-seconds "$interval" --sandbox --deploy-hook /opt/guardpolicy/deploy/hook.json --log "$log"
if [ "${GP_DELAY_FIRST_SCAN:-1}" = 1 ]; then
    set -- "$@" --delay-first-scan
fi
# The demo shop is reachable from the internet, so rule 03 applies unless GP_EXPOSED=0.
if [ "${GP_EXPOSED:-1}" = 1 ]; then
    set -- "$@" --exposed
fi
exec java -ea -Xms8m -Xmx128m -Xss384k -XX:+UseSerialGC -XX:ActiveProcessorCount=2 \
    -XX:ReservedCodeCacheSize=24m -XX:MaxMetaspaceSize=48m \
    -cp 'core/build/classes:core/lib/*' security.AgentMain "$@"
