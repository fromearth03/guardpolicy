# LLM repair for breaking dependency upgrades

GuardPolicy stages published dependency upgrades in the live npm sandbox. The planner
checks same-major releases first. If none of those candidates clears OSV, it checks
published newer majors and marks a verified selection with `major_upgrade: true`.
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
   candidate. Java reruns the same isolated test hook. A passing retest and a
   complete, clean candidate inventory are required to publish.
4. A verified proposal opens an **LLM patch, needs review** PR with the dependency
   and source diff, model, test output from both runs, and cleared advisories.
   The baseline stays active. A failed or unavailable repair for a breaking
   major update blocks deployment and requests manual review.

The production bridge proposes one repair for a staged npm update, prioritizing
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
| 13 | Affected dependency with a staged fix, failed tests, an available client, and no repair attempt | `llm_repair` |
| 14 | Verified LLM patch | `open_fix_pr`, `manual_review` |
| 15 | Failed LLM patch | `block_deployment`, `manual_review` |

The four LLM telemetry fields default to false. Rule 13 also covers a breaking
same-major upgrade when Gemini is configured. The policy engine denies deployment
of an LLM patch even if a custom rule requests it. Before writing any proposed
files, Python marks the staged release as review-only. The release session, legacy
promotion command, and Docker deployment commands enforce that marker. The
source publisher bypasses both GitHub merge paths, including when `GP_AUTO_MERGE=1`.
A human reviews and merges the PR. Deployment uses the app repository's regular
post-merge process.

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
| `GP_LLM_MODELS` | `gemini-3.8-flash,gemini-3-flash-preview,gemini-2.5-flash`. HTTP 429, 503, 404, and timeouts advance to the next model. |
| `GP_LLM_DAILY_CAP` | 20 HTTP attempts per UTC day, including failed and fallback attempts. |
| `GP_GEMINI_BASE_URL` | Gemini HTTPS API origin. Local tests override it with a loopback fake. |

The release store keeps the attempt counter and successful proposals under
`llm-repair/`. The cache uses SHA-256 of the package, versions, test output and
source files. Cache hits reuse the proposal across restarts and even after the
daily cap is reached. The client validates cached proposals again before staging.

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
demo and requires human review. [Automatically Fixing Dependency Breaking Changes](papers/Fruntke-Krinke-2025-Automatically-Fixing-Dependency-Breaking-Changes.pdf)
