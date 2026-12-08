# GuardPolicy

GuardPolicy checks dependency versions against public advisories and applies deployment
policies from the SE-314 Assignment 2 DSL. It uses the dependency inventory, OSV advisories,
and FIRST EPSS risk scores. The dashboard also accepts C/C++ source-review results.

## Run locally

Use Python 3.11+, Java 21, and Bash. Live feeds require internet access and no API keys.

```bash
bash scripts/build-core.sh
bash scripts/test-core.sh
python3 -m unittest discover -s tests -v
java -ea -cp 'core/build/classes:core/lib/*' security.AgentMain run --project fixtures/multi-ecosystem --once
python3 -m agent scan fixtures/multi-ecosystem
python3 -m agent dashboard
```

Run the Java command from the repository root. Omit `--once` to watch continuously
and repeat `--project` to assign one worker per project. The default scan interval
is five minutes. Override it with `--interval-seconds N`. Each run writes a new
`data/agent-events-*.json` file. Use `--log FILE` to select an unused path or
`--policy FILE` to select a policy. Rules with errors are skipped and their
diagnostics appear in the log. Sandbox remediation waits for a valid policy.
A one-shot run exits with status 1 for an incomplete scan, failed or blocked
remediation, a rollback, or policy diagnostics.

Open http://127.0.0.1:8765 to view the Python scan report. For CI, use
`python3 -m agent scan /path/to/project --gate`.
The dashboard has separate Overview, Advisory Findings, Maintenance, and Source Review pages.
Overview refreshes every 30 seconds. With `--release-store /path/to/store` it reads the active
release pointer and the latest decision. With `--health-url http://127.0.0.1:8080/health` it probes
the configured local app and shows its latest HTTP status, response time, and check time.
The release decision and its recorded checks are shown separately from the live probe.
The report lists affected versions, known fixes, EPSS scores, matched rules and coverage
notices. Missing optional risk data stays unknown in the report. The assignment rules
take zero or false for unavailable scores and flags. The scan gate blocks findings
and incomplete scans regardless of their score.

The public dashboard also links to `/admin`. GitHub users with write access to the
configured repository can change agent settings, rotate credentials, validate deployment
policy, and review the audit log.
See [Admin setup and local development](docs/admin.md).

| Ecosystem | Inputs |
|---|---|
| npm | package-lock.json or npm-shrinkwrap.json |
| Python | pinned requirements, Poetry, uv or Pipenv lockfile |
| Go | go.mod |
| Rust | Cargo.lock |
| Java | pom.xml |
| .NET | packages.lock.json |
| PHP | composer.lock |
| Ruby | Gemfile.lock |

Use a build-resolved CycloneDX JSON SBOM with package URLs for transitive dependencies,
environment-specific packages, and dependencies whose versions are managed externally.
Coverage notices fail the CI gate. A candidate rescan verifies the full staged inventory
before promotion.
For root-to-package paths in the Java log, include `metadata.component.bom-ref`,
component `bom-ref` values, and explicit `dependencies` edges in the SBOM.

## Scan as soon as a Dependabot alert arrives

Run the webhook listener with a repository and its local project path. Put the shared
secret in the process environment as `GUARDPOLICY_WEBHOOK_SECRET` (at least 32 bytes).

```bash
java -ea -cp 'core/build/classes:core/lib/*' security.AgentMain run \
  --project /path/to/project --webhook owner/application /path/to/project
```

Configure the repository's Dependabot alerts and send its `dependabot_alert` webhook to
`/webhook/github` through your public HTTPS reverse proxy. Forward that path to the
listener at `127.0.0.1:8766`. Configure GitHub with the same secret. The listener accepts
new or reopened alerts, verifies the GitHub signature, and immediately queues work
for the repository's configured project. Repeat `--webhook OWNER/REPO DIR` to map
more repositories to watched projects. Java deduplicates recent deliveries in memory.
GuardPolicy checks the package version against OSV and matches the alert's GHSA or CVE.
Scheduled scans in the same Java process cover missed alerts and advisories from
other feeds. The Python `listen` command remains available for durable SQLite
delivery tracking and the dashboard's latest-alert report.

For automatic sandbox updates, first use `python3 -m agent repair-demo --prepare-only`.
Pass the resulting `release_store` path as `--project` and add `--sandbox`.
If you use a webhook, map its repository to that same store. The Java worker stages
updates through the Python updater, evaluates test and rescan evidence, and promotes
or rolls back under the release-store lock. The Java decision log records the outcome.

[Dependabot webhook event](https://docs.github.com/en/webhooks/webhook-events-and-payloads#dependabot_alert) ·
[Webhook signature verification](https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries)

## Update and rollback

The full repair demo requires Python with pip and venv, Node.js with npm, Go, Rust
with Cargo, Java 21 with Maven, .NET SDK 9, PHP with Composer 2.9+, and Ruby with Bundler.
Run the automatic repair in a fresh sandbox:

```bash
bash scripts/build-core.sh
python3 -m agent repair-demo
python3 -m agent dashboard --release-report data/auto-update/latest-release.json
```

The updater installs pinned baseline dependencies, generates a CycloneDX inventory from
resolved package-manager metadata, and checks OSV. It selects published same-major upgrades,
updates the real declarations, and verifies the versions installed in a new candidate.
The eight smoke tests, HTTP health check and full dependency rescan gate promotion.
Maintenance shows the exact versions and advisory counts before and after the release.

| Updating | Sandbox declaration |
|---|---|
| npm | Direct `dependencies` in `npm/package.json` |
| Go | Direct requirements in `go/go.mod` |
| Python | Exact pins in `python/requirements.txt`, installed into an isolated virtual environment |
| Rust | Exact pins in the top-level `[dependencies]` table in `rust/Cargo.toml` |
| Java | Inline versions on direct dependencies in `java/pom.xml` |
| .NET | Direct `PackageReference` versions in `dotnet/Sandbox.csproj` |
| PHP | Direct requirements in `php/composer.json` |
| Ruby | Explicit gem pins in `ruby/Gemfile` |

Transitive versions are included in the rescan. A transitive advisory or unsupported
declaration needs a compatible direct upgrade or manual review before promotion.

Run `bash scripts/demo.sh` for the separate controller test that demonstrates a
blocked candidate, an injected health failure followed by rollback, and successful
promotion using SBOM snapshots.

The GitHub workflow scans on a schedule and on pull requests. The Dependabot example
covers eight package ecosystems. Add the relevant entries to the application repository,
set their directories, enable Dependabot security updates, and configure required checks
for the application tests and the advisory scan.

For deployment, create a Linux release store with `versions/` and an `active` symlink to
the current version. Stage a built candidate under `versions/` with its generated SBOM.
Provide an operator-owned JSON file with `test` and `health` argument arrays. Run
`python3 -m agent promote RELEASE_STORE CANDIDATE --checks CHECKS_JSON`.
The controller locks the store, scans both versions, runs the candidate tests and
preflight health check, evaluates the policy, updates the active symlink atomically,
and restores the previous symlink if the post-activation health check fails.
The release store keeps a JSON result for each decision. Show it on the dashboard
with `dashboard --release-report RELEASE_STORE/release-result.json`. Hook commands receive `GUARDPOLICY_RELEASE` and `GUARDPOLICY_PHASE`.
The application deployment service must consume the pointer or provide its restart
and readiness logic as a hook.

[Architecture](docs/architecture.md) · [Verification results](docs/verification.md) · [Bug log](docs/bug-log.md)

For the Docker blue/green demo with webhook-triggered repair, see the [live deployment kit](deploy/README.md).

## LLM repair for breaking npm upgrades

In the live demo, GuardPolicy checks newer major versions when no published
same-major candidate clears OSV. If the staged update breaks the app tests,
the agent can ask Gemini for a source repair and rerun the tests in the isolated
container. A verified repair opens a human-review PR and leaves the baseline
active. Configure the optional key and model settings in the deployment kit.
[Repair flow and safety limits](docs/llm-repair.md)

## Research

Use the [LineVul CPU setup](docs/linevul.md) to score a C/C++ project with the
authors' fine-tuned model. Run `python3 -m agent review-scan PROJECT --out REPORT`
and attach the result with `python3 -m agent scan PROJECT --source-report REPORT`.
Model scores and line hints appear under Source review for human verification.
The [baseline experiment](training/README.md) remains available.

[OSV API](https://google.github.io/osv.dev/api/) ·
[FIRST EPSS research](https://www.first.org/epss/research) ·
[Dependency repair research](https://doi.org/10.1145/3729366)

Third-party license texts are under `core/lib`.
