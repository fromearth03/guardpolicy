# LLM repair for breaking dependency upgrades

GuardPolicy stages published dependency upgrades in the live npm sandbox. The planner
checks same-major releases first. If none of those candidates clears OSV, it checks
published newer majors and marks a verified selection with `major_upgrade: true`.
If no version is fully clean, it takes the one that removes the most advisories and adds none.
The standalone local updater retains same-major planning by default.

## Repair and review

1. Java authorizes the update and asks Python to stage it. The live test hook runs
   the application's existing tests against the staged dependency inventory.
2. On failure, the policy can request `llm_repair`. Python sends Gemini the package
   and versions, bounded test output, and allowlisted application source. The
   client looks up the package's npm registry repository and collects GitHub release
   notes with version tags in the upgrade interval. Notes are optional and appear
   in a delimited, untrusted section capped at 12 KiB.
3. Python validates the JSON proposal and writes the replacements inside the staged
   candidate. Java reruns the same isolated test hook. If the tests still fail, the
   agent restores the original source and asks again with the new test output and the
   rejected answer, up to three times. A passing retest, a complete candidate inventory,
   fewer advisories and no new advisory are required to publish.
4. A verified proposal opens an **LLM patch, needs review** PR with the dependency
   and source diff, model attempts, test output from both runs, and cleared advisories.
   The baseline stays active. A failed or unavailable repair for a breaking
   major update blocks deployment and requests manual review.
5. The publisher records the staged candidate, repository, PR number, and pushed
   head SHA. Each live scan of the same baseline checks that exact PR through the
   GitHub API. A closed, merged PR whose head matches the recorded SHA approves
   the staged candidate. A different head or a PR closed without merge leaves the
   baseline active and records the reason for manual review.
6. Java reruns the isolated tests and rescans the same staged candidate before
   blue/green preflight. Rule 16 permits activation after those checks pass. The
   proxy health check commits the release or restores the previous route.

The production bridge repairs one package of a staged npm update, prioritizing
the first major npm change when the plan contains multiple changes. JavaScript and
TypeScript files already present in the staged application are eligible. The
request includes up to 64 KiB of their UTF-8 contents. The model can replace one to
five files totaling up to 64 KiB. Paths must stay inside the source allowlist and
resolve to existing regular files. Tests, hidden paths, manifests, lockfiles,
Dockerfiles, deployment files, absolute paths, and paths containing `..` are rejected.

## Policy and isolation

| Rule | Condition | Actions |
|---|---|---|
| 07 | Ordinary patch with passing tests, health, verification and scan | `deploy_patch`, `open_fix_pr` |
| 13 | Affected dependency with a staged fix, failed tests, an available client, and no verified repair | `llm_repair` |
| 14 | Verified LLM patch awaiting approval | `open_fix_pr`, `manual_review` |
| 15 | Failed LLM patch | `block_deployment`, `manual_review` |
| 16 | Approved and verified LLM patch with passing tests, health and scan | `deploy_patch` |

The repair telemetry fields, including `llm_patch_approved`, default to false.
Rule 13 also covers a breaking same-major upgrade when Gemini is configured.
The policy engine requires verification and approval of the matching merged
head even for custom deployment rules. Python marks the staged release as
review-only before writing proposed files. The release session, local
promotion command, and Docker build, start and switch operations require a
GitHub approval receipt that matches the staged files, installed dependencies
and inventory. The publisher skips both GitHub merge paths even with
`GP_AUTO_MERGE=1`. Webhooks can trigger scans. Approval comes from GitHub's PR
state. PRs published before the agent recorded pushed heads require manual
handling.

Only the fixed test hook executes the proposed code. It runs npm with lifecycle
hooks disabled for the test command and mounts only the staged application.
The container has no external network, credentials or Docker socket. The root
and candidate mount are read-only. A 4 MiB tmpfs holds temporary files. The
container has one CPU, 104 MiB of memory, and a 32-PID limit. The test command
has a 60-second timeout, with a separate Docker client deadline and cleanup.
Keep any app repository workflows that execute code with secrets or create
preview deployments off the `guardpolicy/llm-*` branches before human merge.

## Configuration

| Setting | Default and behavior |
|---|---|
| `GP_GEMINI_KEY_FILE` | `/run/secrets/gemini-api-key`. An absent or empty file disables repair. The key goes only in the `x-goog-api-key` request header. |
| `GP_LLM_MODELS` | `gemini-2.5-flash,gemini-3-flash-preview,gemini-3.8-flash`. Failed requests or invalid proposals advance to the next model within the budget. |
| `GP_LLM_TIMEOUT` | 120 seconds per request. Thinking models can take over 90 seconds on the repair prompt. Java allows the configured model request budget, release-note lookups and test time. |
| `GP_LLM_COOLDOWN_MINUTES` | 30 minutes after attempts yield no proposal that passes the tests. The release store persists the expiry and reports `llm_available=false` during the cool-down. Set to 0 to disable it. |
| `GP_LLM_DAILY_CAP` | 20 HTTP attempts per UTC day, including failed and fallback attempts. |
| `GP_GEMINI_BASE_URL` | Gemini HTTPS API origin. Local tests override it with a loopback fake. |

The release store keeps the attempt counter, cool-down, proposal cache and
published PR receipts under `llm-repair/`. The cache uses SHA-256 of the package,
versions, test output and source files. Only a proposal whose tests passed is reused.
Cache hits reuse the proposal and its attempt evidence across restarts and after the daily cap is reached, once any
cool-down expires. The client validates cached proposals again before staging.

The decision log, **Remediation** page and review PR show each model's outcome
and elapsed seconds. Outcomes include `ok`, `timeout`, the HTTP status,
`network_error`, `invalid_json`, `rejected_patch` with a validation reason, and
`tests_failed` when the app tests rejected the answer.
The attempt evidence contains bounded diagnostics. The request key and raw model
response stay out of that evidence.

## Demo

The shop starts with `marked@2.1.3` and renders a static Markdown product
description. The test checks the rendered HTML. The advisory fixtures are
GHSA-5v2h-r2cx-5xgj and GHSA-rrrm-qjm4-v8hf. With `marked@4.0.10`, the
baseline's `require('marked')` call returns an object and the test fails. Using
`const { marked } = require('marked')` restores the rendering. The Python and Java
suites cover this workflow with fake endpoints and hooks. See the
[test partitions](test-first/llm-repair.txt) and [deployment kit](../deploy/README.md).

Lukas Fruntke and Jens Krinke's 2025 study explores LLM repairs for breaking
dependency updates in Java. GuardPolicy applies the test-feedback idea to the npm
demo and requires human review. [Automatically Fixing Dependency Breaking Changes](https://doi.org/10.1145/3729366)
