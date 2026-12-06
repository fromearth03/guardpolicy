# GuardPolicy

GuardPolicy checks dependency versions against public advisories and applies deployment
policies from the SE-314 Assignment 2 DSL. It uses the dependency inventory, OSV advisories,
and FIRST EPSS risk scores. The dashboard also accepts C/C++ source-review results.

## Run locally

Requirements: Python 3.11+, Java 17+, Bash, and internet access for live feeds. No API keys.

```bash
bash scripts/build-core.sh
python3 -m unittest discover -s tests -v
python3 -m agent scan fixtures/multi-ecosystem
python3 -m agent dashboard
```

Open http://127.0.0.1:8765. To scan every five minutes, run
`python3 -m agent watch /path/to/project`. For CI, use `scan /path/to/project --gate`.
The report lists affected versions, known fixes, EPSS scores, matched rules and coverage
notices. Missing optional risk data stays unknown in the report. The assignment rules
take zero or false for unavailable scores and flags. The scan gate blocks findings
and incomplete scans regardless of their score.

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

## Update and rollback

```bash
bash scripts/demo.sh
```

The demo scans two-package SBOM snapshots, blocks a candidate with unresolved advisories,
rolls back an active pointer after an injected health failure, then promotes a healthy
candidate. OSV and EPSS are queried live. The fixture test and health hook validate
demo inventory and marker files.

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

[Architecture](docs/architecture.md) · [Verification results](docs/verification.md)

## Research

The [C/C++ training instructions](training/README.md) describe the lightweight
experiment based on the [LineVul paper and replication package](https://github.com/awsm-research/LineVul).
Attach predictor output with `scan PROJECT --source-report REPORT`. Model scores
and line hints appear under Source review for human verification.

[OSV API](https://google.github.io/osv.dev/api/) ·
[FIRST EPSS research](https://www.first.org/epss/research) ·
[Dependency repair research](https://doi.org/10.1145/3729366)

Third-party license texts are under `core/lib`.
