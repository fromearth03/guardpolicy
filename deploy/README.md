# GuardPolicy live deployment demo

The shop starts on lodash 4.17.20. [OSV lists 4.17.21 as the fix for GHSA-35jh-r3h4-6jhm](https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm).
The updater selects a published same-major version with no matching OSV advisories.
The agent verifies the entire installed candidate inventory before promoting it.
The standalone [demo app](demo-app/) includes the pinned manifest, lockfile, test, and Dependabot configuration.

## Set up GitHub and Smee

1. Create a GitHub repository for the shop. Publish everything inside `deploy/demo-app/` at its root, including `.github/dependabot.yml` and `package-lock.json`. For example, clone an empty private repository on your laptop, copy `deploy/demo-app/.` into it, then add, commit, and push those files from that separate repository.
2. In the app repository settings, enable the dependency graph and Dependabot alerts. [GitHub's Dependabot settings guide](https://docs.github.com/en/code-security/concepts/supply-chain-security/dependabot-alerts) covers availability and permissions.
3. Open [Smee](https://smee.io/), choose **Start a new channel**, and keep the URL private. GitHub sends events to this endpoint over HTTPS, and `gp-smee` makes the outbound connection from the VM.
4. Generate the secret using the VM commands below. In **Settings > Webhooks > Add webhook**, enter the Smee URL as the payload URL, select `application/json`, and paste the secret. Leave SSL verification enabled. Choose **Let me select individual events**, select **Dependabot alerts**, and make the webhook active. [GitHub webhook event reference](https://docs.github.com/en/webhooks/webhook-events-and-payloads#dependabot_alert)

## Install on the VM

Use the existing Docker Engine and Compose v2. The commands assume your login can already run Docker and the `gp-` names and the two loopback ports are available. Java, Node, and Python run in containers. From this GuardPolicy worktree on the laptop, transfer the kit after replacing `USER@VM_IP`.

```bash
tar --exclude=deploy/.local --exclude=node_modules --exclude=__pycache__ --exclude=core/build \
  -czf /tmp/guardpolicy-demo.tgz core agent scripts/build-core.sh web deploy
ssh USER@VM_IP 'mkdir -p "$HOME/guardpolicy-demo"'
scp /tmp/guardpolicy-demo.tgz USER@VM_IP:guardpolicy-demo/
```

On the VM, replace `OWNER/REPO` and the Smee URL with your values. Preserve an existing secret when updating the kit.

```bash
cd ~/guardpolicy-demo
tar -xzf guardpolicy-demo.tgz
mkdir -p state/proxy secrets
chmod 700 secrets
if [ ! -s secrets/webhook-secret ]; then
  (umask 077; od -An -N32 -tx1 /dev/urandom | tr -d ' \n' > secrets/webhook-secret)
fi
chmod 600 secrets/webhook-secret
cat > .env <<EOF_ENV
GP_ROOT=$PWD
GP_REPO=OWNER/REPO
SMEE_URL=https://smee.io/YOUR_CHANNEL
GP_SCAN_INTERVAL=300
GP_DELAY_FIRST_SCAN=1
EOF_ENV
chmod 600 .env

docker compose version
docker compose --env-file .env -f deploy/compose.yml build agent
docker compose --env-file .env -f deploy/compose.yml build dashboard
docker compose --env-file .env -f deploy/compose.yml build smee
docker compose --env-file .env -f deploy/compose.yml up -d --no-build
docker compose --env-file .env -f deploy/compose.yml logs --tail 50 agent smee
```

Build the images before starting the demo. On a busy 1 GB VM, you can run the same three builds on an x86_64 laptop, transfer `docker save gp-agent:local gp-dashboard:local gp-smee:local` output into `~/guardpolicy-demo`, and use `docker load` there. The app itself is built on the VM from each release. Its Dockerfile copies the verified source, lockfile and npm install tree without running a build command in Docker. Docker's image downloads, daemon and builder use additional host resources. The capped demo containers total 368 MiB with both app colours running and 424 MiB (444,596,224 bytes) while the isolated 104 MiB test container replaces the idle colour. The active colour keeps serving during tests.

Only `127.0.0.1:18080` and `127.0.0.1:8765` are published. The proxy and existing Python dashboard share the proxy's network namespace, so Python can keep its loopback listener. The agent webhook and both app colours stay on `gp-demo-net`. Neither the VM firewall nor the existing Caddy configuration needs a change.

From your laptop, keep the tunnel open and visit the shop at `http://127.0.0.1:18080` and dashboard at `http://127.0.0.1:8765`.

```bash
ssh -N -L 18080:127.0.0.1:18080 -L 8765:127.0.0.1:8765 USER@VM_IP
```

## Trigger promotion or rollback

The first scheduled scan starts after one interval, so capture the baseline first. A new or reopened Dependabot alert can start the scan immediately. If GitHub created the alert before the webhook was configured, reopen it in the GitHub UI. To demonstrate immediately with a signed synthetic alert, run the following on the VM from `~/guardpolicy-demo`. OSV and npm verification still use live feeds.

```bash
curl -fsS http://127.0.0.1:18080/health

docker compose --env-file .env -f deploy/compose.yml exec -T agent python3 deploy/bin/send-demo-alert.py

docker compose --env-file .env -f deploy/compose.yml logs -f agent
```

Check the decision log under `state/reports/`, the dashboard Maintenance page, and the endpoint below for the live release and installed versions. A scheduled scan provides the same verification path if the webhook is missed.

```bash
docker compose --env-file .env -f deploy/compose.yml exec -T agent deploy/bin/status.sh
curl -fsS http://127.0.0.1:18080/health
curl -fsS http://127.0.0.1:8765/api/release
```

For automatic rollback, use a fresh baseline and create the one-use marker before triggering the alert. The candidate passes direct health, then the proxy returns a real HTTP 503 for `/health` after switching. The Java decision records `rolled_back`, and the baseline handles traffic again. The marker is consumed at the switch. If you already promoted, run the manual rollback below and restart `gp-agent` to clear its delivery deduplication before repeating the signed demo.

```bash
touch state/fail-next-health
docker compose --env-file .env -f deploy/compose.yml exec -T agent python3 deploy/bin/send-demo-alert.py
```

To manually restore the previous release, run this while the agent is idle. It takes the release lock and checks health before updating the committed pointer. The scheduler can retry an eligible update after a rollback.

```bash
docker compose --env-file .env -f deploy/compose.yml exec -T agent deploy/bin/rollback.sh
```

## Release files and security boundary

`state/releases/versions/` holds the baseline and candidates. Each release has `npm/` source and lockfiles plus `scan/bom.json`. `state/releases/active` uses the existing release-store layout. The Python session holds the release lock. Java runs the seven operator-defined steps in `deploy/hook.json` using argument arrays, separate time limits, and bounded stdout/stderr captured in the decision. The agent tests npm in a disposable networkless container without the Docker socket. The idle container is removed before the test to free memory, and its release files and image are kept. The agent then builds and starts the idle colour, checks it directly, rescans, swaps the proxy's route atomically, reloads nginx and validates the release identity through the proxy. Only then is the active pointer updated. Startup reconciles an interrupted switch against the committed pointer. Images and release files are retained so a prior colour can be recreated.

**The Docker socket makes `gp-agent` root-equivalent on the VM.** The image configures only the fixed `deploy/bin/` commands and uses the trusted shop source packaged with the kit. Keep control of the kit, its dependencies, and access to Docker. The test container isolates the app's test code, while the npm installer and Docker client still run in the privileged agent. Keep the webhook secret and private Smee URL protected. Smee relays payloads through a third party and reserializes JSON. If the bytes differ and the signature fails, the agent rejects that delivery and the scheduled scan still runs. The webhook secret is mounted read-only from its mode-600 file. Loopback avoids public access, though other users on the VM can connect to those ports. An nginx reload is graceful, so a failed candidate may briefly receive requests before rollback. History and Docker images accumulate on disk until you remove them.

## Local proof and teardown

Run these from the worktree root. The proof uses a local Smee-compatible event relay, the real Smee client, live OSV and npm, and fresh state for each scenario. It checks the dashboard as well as proxy routing. Evidence goes in `deploy/evidence/`.

```bash
mkdir -p deploy/.local/docker
export DOCKER_CONFIG="$PWD/deploy/.local/docker"
export GP_ROOT="$PWD/deploy/.local/build" GP_REPO=guardpolicy/demo-shop SMEE_URL=http://127.0.0.1:3001
docker compose --env-file .env -f deploy/compose.yml build
bash deploy/local/proof.sh
```

On the VM, remove the app containers carrying the demo ownership label, then the named Compose services, the network and the demo images. Export anything you want to keep before deleting the deployment directory. Remove the webhook in GitHub to stop delivery to Smee. Docker's shared base images and build cache, and all existing services, stay available.

```bash
cd ~/guardpolicy-demo
bash deploy/bin/teardown.sh --images
cd ~
rm -rf -- "$HOME/guardpolicy-demo"
```

## Expose the shop later

Once a patched release is healthy, point a DNS A record for the shop at the VM. With the Caddy owner's approval, add a site block to the existing Caddy setup and use its normal validation and reload procedure. Caddy on the host can reach `127.0.0.1:18080` directly. Keep the dashboard on the SSH tunnel and the webhook on Smee. Use a patched baseline before exposing the shop, since a rollback can restore the vulnerable baseline.

```caddyfile
shop.example.com {
    reverse_proxy 127.0.0.1:18080
}
```
