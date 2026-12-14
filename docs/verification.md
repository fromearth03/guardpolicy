# Verification results

## Current state, 14 December 2026

- 82 JUnit tests and 139 Python tests pass. The `Dependency security` workflow runs them on
  each pull request.
- The live demo received real GitHub webhooks and deployed five releases. It also rolled one
  release back after a failed check.
- On 8 December 2026 an LLM repair went through the whole path: a failed test, a patch, a
  retest, a human merge and a deployment. The advisories went from 6 to 0.
- LineVul ran on 1,098 PrimeVul functions with precision 0.79, recall 0.22 and F1 0.34. See
  [the LineVul page](linevul.md).

## First rehearsals, before the live deployment

The live rehearsal returned 10 advisory records for the baseline npm and Go inventory,
two for the partial update, and zero for the final candidate. The release controller
blocked the partial update, rolled back after an intentionally failed fixture health check,
and promoted the clean candidate on a subsequent run. OSV advisories can change.

In the webhook rehearsal, the listener accepted a locally signed Dependabot-format
alert for `GHSA-29mw-wpgm-hmr9` in 6 ms. It matched the installed lodash version via
OSV, then upgraded lodash `4.17.20` to `4.18.1` and Go JWT `5.2.1` to `5.2.2`.
Tests and health checks passed, the rescan dropped from six advisory records to zero,
and the release was promoted 31 seconds after the request. An earlier push with an
advisory ID absent from the same inventory led to no update. The rehearsal
did not use a public GitHub delivery. The live demo does.
An independent scheduled watcher run on a fresh sandbox also found six advisory
records, applied the two updates, and promoted the candidate after a clean rescan.

An expanded sandbox run starting from a signed test alert upgraded eight direct
dependencies across npm, Go, Python, Rust, Maven, NuGet, Composer and RubyGems.
All eight smoke tests and both HTTP health checks passed. The candidate scan cleared
23 advisory records, introduced zero, and the release was promoted. In the earlier
run the .NET SDK lacked build files, so the release gate kept the baseline active
despite a clean candidate scan. The rerun used a checksum-verified SDK in the workspace.

The 21 automated tests of that time covered all eight inventory adapters, CVSS parsing, feed failure,
missing evidence, release decisions, updating pinned dependency versions, and webhook
authentication and filtering. The original
Assignment 2 harness remains in its own folder. Chromium rendered the scan findings
and the verified release decision using the local dashboard API.

## Baseline classifier

The C/C++ classifier trained locally on 7,574 functions and used 23,948 validation
functions for threshold selection. On 24,788 held-out functions, the threshold produced
68 true positives, 1,256 false positives, 481 false negatives and 22,983 true negatives.
Precision was 5.14%, recall was 12.39%, and F1 was 7.26%. This yields a
5.18% held-out false-positive rate at the validation-selected threshold. Model
findings require human review and remain outside automatic promotion decisions.

Reproduce the CPU experiment through [the training package](../training/README.md).
The [metrics](benchmark-metrics.json) and [dataset provenance](benchmark-provenance.json)
record the run. The results are for the project's logistic regression baseline.
