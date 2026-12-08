# SgrA* administration

Open `/admin` and sign in with your GitHub account. The public dashboard still serves
scan and release reports without a login. Its admin routes relay requests to the agent,
which authenticates administrators and has access to the credential files.

## Configuration

| Setting | When it takes effect |
| --- | --- |
| Gemini models, daily attempt cap, request timeout, and cooldown | Next repair run |
| Automatic merge for eligible dependency updates | Next source publishing run |
| Scan interval | Agent restart |
| Deployment policy | Next Java agent cycle |
| Gemini API key | Next repair run or key test |
| GitHub token | Next GitHub API request |
| Webhook signing secret | Next webhook delivery |

Settings saved in the console take precedence over the agent's environment and defaults.
A Gemini key test checks the first configured model without spending the daily repair
budget. Rotate the signing secret in both the console and the repository's webhook
settings. The two values must match for deliveries to be accepted.

The console validates the deployment policy with the Java GuardPolicy parser. It accepts
policies up to 64 KiB. The audit view lists recent changes and supports restoring the
previous settings and policy. Policy entries show rule counts. Full policy text is
retained on disk for rollback.

## Sign-in and storage

Sign-in uses GitHub OAuth with a short-lived, single-use state and PKCE. The agent uses
the GitHub access token to confirm the account and check repository permissions, then
discards the token. The cookies are HTTP-only, restricted to
`/admin`, and marked Secure on HTTPS. Writes and validation requests need the session's
CSRF token and JSON content type. Failed callbacks and Gemini key tests are rate limited.

GitHub users with write, maintain, or admin access to `GP_ADMIN_REPO` can use the
console. Add or remove people in the repository's collaborator settings. GitHub
checks their access at sign-in, so there is no user list to maintain in SgrA*. Existing
sessions expire after eight hours or on agent restart.

The agent writes settings to `state/config/settings.json`, a custom policy to
`state/config/deployment.guard`, and audit entries to `state/config/audit.jsonl`.
The audit records the GitHub login and client IP. Secret writes record the credential
name without its value. The console shows the last four characters of a configured
Gemini key or GitHub token. It only shows whether the webhook secret is set.

In Compose, `${GP_ROOT}/secrets/admin` is writable in the agent at `/run/gp-secrets`.
The agent prefers these mode-600 files over the original read-only files in
`/run/secrets`. Only the agent mounts the credential files and the OAuth secret.
Sign-in stays disabled until the OAuth client ID, secret, and a valid `GP_ADMIN_REPO`
are set. The public dashboard remains available in read-only mode.

## Running your own copy

Create your own OAuth app in GitHub under **Settings → Developer settings → OAuth Apps
→ New OAuth App**. Use your dashboard's URL as the **Homepage URL**. Use the same URL followed by
`/admin/api/auth/callback` as the **Authorization callback URL**. For example, the
demo homepage is `https://guardpolicy.stellar-trace.tech` and its callback is
`https://guardpolicy.stellar-trace.tech/admin/api/auth/callback`.

In the deployment `.env`, set `GP_PUBLIC_URL` to your dashboard's URL,
`GP_GITHUB_OAUTH_CLIENT_ID` to the app's client ID, and `GP_ADMIN_REPO` to your
repository in `owner/name` form. Put the generated client secret in
`secrets/github-oauth-client-secret` under the deployment directory and set the file
mode to `600`. Recreate the agent to load the new settings.

## Run locally

Run `bash scripts/build-core.sh` from the repository root before using the policy editor.
Register a local OAuth app with homepage `http://127.0.0.1:8765` and callback
`http://127.0.0.1:8765/admin/api/auth/callback`. Set `GP_PUBLIC_URL=http://127.0.0.1:8765`,
`GP_GITHUB_OAUTH_CLIENT_ID`, `GP_GITHUB_OAUTH_SECRET_FILE` (the path to the client secret
file), and `GP_ADMIN_REPO` in the terminal running the agent. In that terminal create
a temporary directory with
`export GP_ADMIN_DEV_DIR="$(mktemp -d)"`.

Run the listener and dashboard in separate terminals from the repository root.

```bash
python3 -m agent webhook --port 8766 --state "$GP_ADMIN_DEV_DIR/state" --secrets "$GP_ADMIN_DEV_DIR/secrets" --repository local/demo --target deploy/demo-app
python3 -m agent dashboard --port 8765 --admin-upstream http://127.0.0.1:8766
```

Open `http://127.0.0.1:8765/admin`. For signed local Dependabot deliveries, set
`GUARDPOLICY_WEBHOOK_SECRET` in the listener's environment or save a signing secret
through the console. Set `--repository` and `--target` to the repository and directory
to scan. Send deliveries to `http://127.0.0.1:8766/webhook/github`.
