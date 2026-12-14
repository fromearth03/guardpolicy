# SgrA* (GuardPolicy) live deployment demo

The shop starts on lodash 4.17.20 and marked 2.1.3. The updater checks published same-major versions against OSV first, and verifies the entire installed candidate before promotion or review. The [standalone demo app](demo-app/) includes its pinned manifest, lockfile, test and Dependabot configuration. [OSV advisory GHSA-35jh-r3h4-6jhm](https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm)

## Configure the app repository and VM

Use `fromearth03/guardpolicy-demo-app` for the existing demo. For a fresh app repository, publish the contents of `deploy/demo-app/` at its root, including `.github/`, `native/` and `package-lock.json`. Enable GitHub Actions, the dependency graph and Dependabot alerts. Under **Settings > General > Pull Requests**, enable squash merging and, if available, **Allow auto-merge** so GitHub can wait for required checks. [Dependabot settings](https://docs.github.com/en/code-security/concepts/supply-chain-security/dependabot-alerts), [GitHub auto-merge](https://docs.github.com/en/pull-requests/how-tos/merge-and-close-pull-requests/automatically-merging-a-pull-request)

Create a fine-grained token for that app repository only. Grant **Contents**, **Pull requests** and **Webhooks** read and write access. Grant **Metadata** and **Actions** read access, including artifact downloads. On the VM, enter the token at the hidden prompt. Preserve the existing webhook secret so GitHub can keep signing with it. [GitHub Actions artifact permissions](https://docs.github.com/en/rest/actions/artifacts#download-an-artifact)

```bash
mkdir -p ~/guardpolicy-demo
cd ~/guardpolicy-demo
mkdir -p state/proxy secrets
chmod 700 secrets
umask 077
if [ ! -s secrets/webhook-secret ]; then
  od -An -N32 -tx1 /dev/urandom | tr -d ' \n' > secrets/webhook-secret
fi
read -rsp 'GitHub token: ' gp_token
printf '\n'
if [ -n "$gp_token" ]; then
  printf '%s\n' "$gp_token" > secrets/github-token
fi
unset gp_token
chmod 600 secrets/webhook-secret secrets/github-token
if [ ! -f .env ]; then
  cat > .env <<EOF_ENV
GP_ROOT=$PWD
GP_REPO=fromearth03/guardpolicy-demo-app
GP_SCAN_INTERVAL=300
GP_DELAY_FIRST_SCAN=1
GP_EXPOSED=1
GP_AUTO_MERGE=1
EOF_ENV
fi
chmod 600 .env
```

For an existing installation, check that `GP_REPO` points to the app repository. Set `GP_AUTO_MERGE=1` in `.env` for the demo or use `0` to open PRs for review. Settings saved in the [admin console](../docs/admin.md) take precedence over this value. Rotate tokens in the console, or maintain the original file when using it as the credential source.

To enable LLM repair, put the Gemini key in `secrets/gemini-api-key` with file mode `600`. The installer creates an empty file when the key is absent. Compose mounts it read-only in `gp-agent`. Set `GP_LLM_MODELS`, `GP_LLM_TIMEOUT`, `GP_LLM_COOLDOWN_MINUTES` and `GP_LLM_DAILY_CAP` in `.env` to override the repair defaults. [Configuration defaults](../docs/llm-repair.md#configuration)

The installer also creates the OAuth secret file and the agent's writable secret directory. If you start Compose directly, create them first with `touch secrets/github-oauth-client-secret`, `chmod 600 secrets/github-oauth-client-secret` and `install -d -m 700 secrets/admin`.

## Build and start the kit

Docker Engine and Compose v2 run on the VM. From the GuardPolicy worktree, replace `USER@VM_IP` and transfer the same archive that CI uses.

```bash
bash deploy/bin/package-kit.sh /tmp/guardpolicy-demo.tgz
ssh USER@VM_IP 'mkdir -p "$HOME/guardpolicy-demo"'
scp /tmp/guardpolicy-demo.tgz USER@VM_IP:guardpolicy-demo/
ssh -T USER@VM_IP 'bash -s' < deploy/bin/deploy-vm.sh
```

The installer builds `gp-agent` and `gp-dashboard`, starts the `tunnel` profile, and checks the shop and the webhook listener. On a busy 1 GB VM you can build the agent and dashboard images on an x86_64 laptop, load them on the VM, then start the Compose services with `--profile tunnel up -d --no-build proxy agent tunnel dashboard`. Docker's daemon, image downloads and builder use additional host resources. With the tunnel, the steady container limits total 372 MiB. During verification, the 104 MiB test container replaces the 48 MiB idle app colour, for a total of 428 MiB (448,790,528 bytes). Run one webhook relay profile at a time.

The shop, dashboard and agent listener are published on host loopback at `127.0.0.1:18080`, `127.0.0.1:8765` and `127.0.0.1:18766`, respectively. Cloudflare metrics and both app colours stay on `gp-demo-net`. Use SSH forwarding to view the shop and dashboard.

```bash
ssh -N -L 18080:127.0.0.1:18080 -L 8765:127.0.0.1:8765 USER@VM_IP
```

## Set up webhook delivery

From `~/guardpolicy-demo` on the VM, find the `https://<host>.trycloudflare.com` URL in the tunnel logs.

```bash
docker compose --env-file .env -f deploy/compose.yml --profile tunnel logs --tail 50 tunnel
```

In the app repository, edit the existing webhook or create one under **Settings > Webhooks**. Set the payload URL to `https://<host>.trycloudflare.com/webhook/github`, the content type to `application/json`, and SSL verification to enabled. Use the same secret as `secrets/webhook-secret`. Select **Dependabot alerts** and **Workflow runs** and keep the hook active. If there are multiple active Dependabot hooks, put the desired hook's numeric ID in `GP_WEBHOOK_ID` in `.env` and recreate the agent. [GitHub webhook events](https://docs.github.com/en/webhooks/webhook-events-and-payloads#workflow_run)

On startup and after a tunnel hostname change, the agent reads `http://gp-tunnel:2000/quicktunnel` and syncs the hook URL, JSON content type, SSL verification and both event subscriptions. It preserves the existing secret and adds any missing subscription alongside the existing ones. Errors use bounded backoff. The agent log reports successful updates. GitHub's **Recent Deliveries** shows webhook responses. [Webhook update API](https://docs.github.com/en/rest/repos/webhooks#update-a-repository-webhook), [Cloudflare Quick Tunnels](https://developers.cloudflare.com/tunnel/get-started/quick-tunnels/)

Smee is available through the optional `smee` profile. To try it, set `GP_HOOK_SYNC=0` and `SMEE_URL` in `.env`, stop the tunnel, build Smee, start with `--profile smee up -d --no-build proxy agent smee dashboard`, and point the GitHub hook at the Smee channel. GitHub signs the original bytes. Smee can reserialize JSON, so the agent's HMAC check returns HTTP 403 when those bytes change. The quick tunnel forwards the original bytes.

## Demonstrate automatic C/C++ review

1. Deploy the updated agent and dashboard and confirm both webhook subscriptions are active.
2. Copy the LineVul workflow, vendored inference, and `native/` files to the app repository. Commit and push them to `main` to run **GuardPolicy LineVul**. A pull request with C/C++ changes also runs the workflow. **Run workflow** in the Actions tab reviews all tracked C/C++ files in the selected ref.
3. Open the workflow's job summary and artifact **guardpolicy-source-review**. Then open **Source review** in the tunneled dashboard. Check that the commit SHA matches the workflow and inspect the reviewed files, function probabilities, ranked lines, and analyzer findings.
4. The [safe C baseline](demo-app/native-demo/README.md) scored below the review threshold. Exercise the threshold path locally with the explicitly synthetic report in `tests/test_source_workflow.py` after building the Java core.

GitHub Actions builds the C helper, runs the checkpoint on CPU, and scans the same C/C++ inputs with cppcheck and flawfinder. The VM downloads only the resulting JSON ZIP. Keep the decision logs under `state/reports/` to retain the dashboard's latest source review and avoid importing the same workflow run after a restart. HTTP 202 in **Recent Deliveries** means the agent queued the import. If an import failed, check the decision log, fix the token or artifact issue, and redeliver before the seven-day artifact expiry.

## Verify promotion and source publishing

A new or reopened Dependabot alert starts a scan immediately. Reopen an existing alert if GitHub created it before the hook was configured. If the old kit already promoted a patched release, use the manual rollback below to restore the vulnerable baseline before demonstrating a fresh promotion. For a synthetic trigger, run this from `~/guardpolicy-demo`. The app still uses live OSV and npm during verification.

```bash
curl -fsS http://127.0.0.1:18080/health
docker compose --env-file .env -f deploy/compose.yml exec -T agent python3 deploy/bin/send-demo-alert.py
docker compose --env-file .env -f deploy/compose.yml logs -f agent
```

After successful promotion, `open_fix_pr` sends the two promoted npm files to a `guardpolicy/fix-<package>-<version>` branch and opens a PR against the app repository's default branch. The PR records alert and advisory IDs, version changes, cleared advisories, npm test, health and rescan results, and the release ID. An existing PR for the same change is reused. A patch already present on the default branch is skipped. If the source manifests have diverged, the agent records the failure and leaves the source files untouched.

With `GP_AUTO_MERGE=1`, the agent tries to squash-merge when GitHub computes mergeability. If required checks are still pending and the app repository supports auto-merge, GitHub can complete the queued squash merge. The decision log under `state/reports/` and the dashboard **Remediation > Source fix** step record the PR link and the state at decision time. A failed source write leaves the verified live release active.

For a fresh baseline with marked 2.1.3, a verified major upgrade can break the product-description test. A successful LLM repair opens a PR titled **LLM patch, needs review** and keeps the baseline active even with `GP_AUTO_MERGE=1`. After a maintainer merges the exact pushed head, the next scan checks GitHub, verifies the staged candidate again and uses the ordinary blue/green promotion and rollback path. [LLM repair demo](../docs/llm-repair.md#demo)

```bash
docker compose --env-file .env -f deploy/compose.yml exec -T agent deploy/bin/status.sh
curl -fsS http://127.0.0.1:18080/health
curl -fsS http://127.0.0.1:8765/api/release
```

## Demonstrate automatic rollback

Start with the vulnerable baseline active. If the last release was already promoted, run the manual rollback command below while the agent is idle. Restart the agent to clear synthetic delivery deduplication, then run:

```bash
cd ~/guardpolicy-demo
compose=(docker compose --env-file .env -f deploy/compose.yml)
"${compose[@]}" restart agent
touch state/fail-next-health
(
  for ((attempt = 0; attempt < 15; attempt++)); do
    if "${compose[@]}" exec -T agent python3 deploy/bin/send-demo-alert.py; then
      exit 0
    fi
    sleep 2
  done
  exit 1
)
```

The marker is consumed at the next switch. In `deploy/bin/control.py`, `fail_health` makes nginx return HTTP 503 from `/health` after the candidate has passed preflight and begun serving. The agent restores the baseline and logs a `rolled_back` decision. Source publishing is skipped. Check the decision and shop health before the scheduled scan retries.

For a manual rollback while the agent is idle, run:

```bash
docker compose --env-file .env -f deploy/compose.yml exec -T agent deploy/bin/rollback.sh
```

## Enable GitHub Actions deployment

In the **GuardPolicy repository**, add these repository secrets under **Settings > Secrets and variables > Actions**:

| Secret | Value |
| --- | --- |
| `VM_HOST` | VM IP address or DNS name on SSH port 22 |
| `VM_USER` | VM login with Docker access and write access to `~/guardpolicy-demo` |
| `VM_SSH_KEY` | Private key whose public key is authorized for that login |
| `VM_KNOWN_HOSTS` | OpenSSH known-hosts entry for `VM_HOST`, verified against the VM host key through a trusted channel |

Set up the VM's `.env` and secret files before the first workflow run. Push the workflow to `develop` to deploy. For **Actions > Deploy GuardPolicy VM > Run workflow**, the workflow file must also exist on the repository's default branch. The workflow pins the SSH host key, uploads the kit, preserves `.env`, `secrets/` and `state/`, and fails if the shop and the Java webhook listener do not become ready. [Manually running a workflow](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/manually-run-a-workflow)

## Release files and security boundary

`state/releases/versions/` holds the baseline and candidates. Each release contains `npm/` and `scan/bom.json`. The Python session holds the release lock while Java runs the deployment checks from `deploy/hook.json`. npm tests run in a disposable networkless container without the Docker socket. The active colour serves traffic during testing. The agent starts the idle colour, checks it directly, rescans, swaps the proxy route and verifies the release through nginx before updating the active pointer. Startup reconciles an interrupted switch against the committed pointer. The separate source publishing command runs after the release transaction closes.

**The Docker socket makes `gp-agent` root-equivalent on the VM.** The image runs trusted shop source shipped in the kit and fixed deployment commands. Only the agent mounts the original read-only credential files and the directory for credentials set in the console. The agent sends its GitHub token in API request headers and keeps it out of decision logs. An nginx reload is graceful, so a failed candidate can briefly receive requests before rollback.

## Local proof and teardown

From the worktree root, run `bash deploy/local/proof.sh` against a free `gp-` Docker namespace. It builds the local images and seeds a compatible marked version so the proof exercises the lodash update, promotion and rollback through a local Smee-compatible relay. It writes evidence to `deploy/evidence/`. The Python tests cover GitHub and Gemini operations with fakes.

To tear down the VM demo, first remove its app repository webhook. Export evidence you want to retain, then remove the named Compose services, their network and the demo images.

```bash
cd ~/guardpolicy-demo
bash deploy/bin/teardown.sh --images
```

## Public site

`https://sgra.stellar-trace.tech` serves the read-only dashboard at `/`, the authenticated console at `/admin`, the demo shop at `/shop` and the GitHub webhook at `/webhook/github`. The site block is `deploy/caddy/guardpolicy.caddy`. It is appended to the VM's shared Caddy configuration, then checked with `caddy validate` and applied with `systemctl reload caddy`. Other sites in that file are not changed. With `GP_PUBLIC_URL=https://...` in `.env`, `deploy-vm.sh` stops the quick tunnel and GitHub delivers to the public webhook. The webhook rejects unsigned requests.
