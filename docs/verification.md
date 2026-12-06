# Verification results

The live rehearsal returned 10 advisory records for the baseline npm and Go inventory,
two for the partial update, and zero for the final candidate. The release controller
blocked the partial update, rolled back after an intentionally failed fixture health check,
and promoted the clean candidate on a subsequent run. OSV advisories can change.

The 11 automated tests cover all eight inventory adapters, CVSS parsing, feed failure,
missing evidence, immutable policy inputs and release decisions. The original
Assignment 2 harness remains in its own folder. Chromium rendered the scan findings
and the verified release decision using the local dashboard API.

The C/C++ classifier trained locally on 7,574 functions and used 23,948 validation
functions for threshold selection. On 24,788 held-out functions, the threshold produced
68 true positives, 1,256 false positives, 481 false negatives and 22,983 true negatives.
Precision was 5.14%, recall was 12.39%, and F1 was 7.26%. This yields a
5.18% held-out false-positive rate at the validation-selected threshold. Model
findings require human review and remain outside automatic promotion decisions.

Reproduce the CPU experiment through [the training package](../training/README.md).
The [metrics](benchmark-metrics.json) and [dataset provenance](benchmark-provenance.json)
record the run. The results are for the project's logistic regression baseline.
A LineVul transformer run and Windows SSH access remain pending.
