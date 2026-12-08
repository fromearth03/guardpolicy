# Dashboard data inventory

This checklist records the fields, counts, tables and lists displayed before the redesign. The checks cover the corresponding locations in the redesigned dashboard, including conditional fields and missing-data states.

## Shared header and navigation

- [x] Scan target and most recent dashboard refresh time.
- [x] Data availability pill and its app health or data-source explanation.
- [x] Refresh action and accessibility announcement, current page, page description and mobile navigation.
- [x] Loopback dashboard context. The appearance control is replaced by the specified Focus mode toggle and space theme.

## Overview

- [x] Latest scan timestamp, scan status and missing, failed or cached report notices.
- [x] Packages scanned and number of ecosystems, total OSV version matches, Critical and High counts, urgent-review count and maximum EPSS.
- [x] Active release name or state and pointer or recorded timestamp context.
- [x] App health state, HTTP result, latency, check timestamp and missing configuration or unavailable API context.
- [x] Severity chart total and Critical, High, Medium, Low, None and Unscored counts.
- [x] Exposure by ecosystem and per-ecosystem advisory counts, with a link to filter Findings.
- [x] EPSS buckets below 1%, 1% to below 10%, 10% to below 70%, 70% and up, and no score, plus scored and total record counts.
- [x] Up to three recent activity entries showing title, source, time and status, plus missing agent log or empty activity messages.
- [x] Latest release decision status and timestamp, number of updated dependencies for a promotion when recorded, and link to Maintenance.

## Advisory Findings

- [x] Search by package, advisory, CVE or summary, ecosystem and severity filters, count shown out of total, missing or cached report notice and empty results.
- [x] Sortable columns for package, advisory, severity and CVSS, EPSS and policy decision, plus the expand control and horizontal scroll hint.
- [x] Package name, ecosystem and installed version.
- [x] Advisory ID, distinct CVE ID, advisory links and shortened summary.
- [x] Severity label and CVSS score, EPSS percentage and bar or unknown, and primary policy decision.
- [x] Expanded summary, fixed versions, all policy actions and matched rules with unknown or empty states where applicable.

## Maintenance / Remediation

- [x] Latest release decision status, scope, timestamp and missing or cached evidence message.
- [x] Pipeline step statuses, detail and timestamps, including linked alert repository, package and advisory IDs, or unlinked state.
- [x] Linked scan status, packages and advisory totals, or baseline advisory count, and matching policy rules and actions.
- [x] Dependency change count and candidate, test result, LLM model attempts with outcomes, seconds and diagnostic or unavailable reason.
- [x] Preflight and post-activation health, candidate rescan coverage and cleared or remaining advisory counts.
- [x] Promote or rollback result, active and candidate release IDs, source fix status and message and PR number/link when available.
- [x] OSV lookup completeness, count of inventory files and ecosystems, scored and total advisory counts, scan time, scan error, inventory warnings and enrichment errors.
- [x] Staged or promoted changes and before and after advisory totals, package and ecosystem, old and new versions, expandable cleared and remaining advisory lists with count, advisory ID, ecosystem and package.
- [x] Latest pushed alert status, missing or cached evidence message, repository, package, advisory IDs, received and finished timestamps and affected versions.

## Agent

- [x] Source and project filters, displayed and matching decision counts, missing, failed, cached, empty or filtered log state and show-more action.
- [x] Decision timeline project, source, timestamp, status, matched rules, actions, active release and suppressed reasons or diagnostics.
- [x] Observed worker count, each project name and path, decision count and latest status, or no observed workers.

## Source Review

- [x] Model, C/C++ language, GitHub Actions origin when recorded, flagged line count, cached or unavailable notice and empty guidance.
- [x] Commit hash and time when available, expandable count and list of reviewed files, and skipped files and reasons.
- [x] Function name or location, file and line span, truncation, review-required and corroboration badges, model probability, score bar and threshold where available.
- [x] Ranked suspicious lines with line number, source text or missing-text fallback, and attention rank.
- [x] Static analyzer tool, rule ID, line number, severity and message.
- [x] Fallback line-only findings with file, line, confidence and ranked source display.

All 37 entries are accounted for. The live/stale pill reports evidence availability. App health, including the HTTP result and recorded timing, is in the Overview tile. The Docs safety section carries forward the loopback context. The theme switch became Focus mode as specified.
