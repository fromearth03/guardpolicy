# SgrA* (GuardPolicy) bug log

## Deep policy input crashed the Java CLI

- Symptom. A single rule with 10,000 unary `NOT` operators stopped the interpreter
  with a stack overflow. The CLI exited with code 1.
- Reproduction. Write
  `'RULE "deep" WHEN ' + 'NOT ' * 10000 + 'affected == true THEN alert;'`
  to a policy file using Python. Run
  `java -ea -cp 'core/build/classes:core/lib/*' security.PolicyCli POLICY_FILE`
  with `[]` on stdin. The original stderr began with:

  ```text
  Exception in thread "main" java.lang.StackOverflowError
      at org.antlr.v4.runtime.atn.LexerATNSimulator.accept(LexerATNSimulator.java:366)
      at org.antlr.v4.runtime.atn.LexerATNSimulator.failOrAccept(LexerATNSimulator.java:299)
  ```

- Localization. The stack trace pointed to ANTLR's recursive parsing path during
  tokenization. `Policy.checkRep()` had not run because the parser had not built a
  policy. The regression checks the diagnostic with Java assertions enabled.
- Root cause and fix. ANTLR accepted unbounded recursive unary expressions before
  constructing the AST. The engine now checks the token and nesting limits for
  each rule before parsing it. An oversized rule produces a diagnostic, and later
  rules can still compile in recovery mode.
- Regression. `EngineRecoveryTest.nestingBoundaryAndStackOverflowRegression`.

## A null EPSS score aborted the advisory scan

- Symptom. A valid OSV match vanished from the report when enrichment tried to parse
  an EPSS row with a JSON null score.
- Reproduction. Mock `agent.feeds.fetch_json` with a matching OSV batch and advisory,
  followed by `{"status":"OK","data":[{"cve":"CVE-2024-1234","epss":null}]}`.
  Call `Feeds().scan(inventory)` on an inventory that triggers that match. The exact
  exception was:

  ```text
    probability=float(row['epss'])
  TypeError: float() argument must be a string or a real number, not 'NoneType'
  ```

- Localization. The Python traceback isolated the conversion in the optional
  enrichment block, before a Java telemetry or ADT assertion could run. The
  regression asserts that the OSV match and enrichment diagnostic both survive.
- Root cause and fix. `float(None)` raised `TypeError`, which escaped the handler
  for optional EPSS errors. The handler now records it as an enrichment error and
  leaves the unavailable score unknown.
- Regression. `FeedTests.test_null_epss_preserves_osv_findings_and_discloses_enrichment_error`.

## Stray text discarded a completed rule in recovery mode

- Symptom. The first implementation of rule recovery dropped a valid rule when
  stray text followed its terminating semicolon.
- Reproduction. Run
  `bash scripts/test-core.sh --details summary` with
  `RULE "valid" WHEN affected == true THEN alert; stray RULE "later" WHEN affected == true THEN alert;`
  as the test input. The runtime JUnit assertion reported:

  ```text
  org.opentest4j.AssertionFailedError: expected: <[valid, later]> but was: <[later]>
  ```

- Localization. The match-list assertion showed exactly which rule was lost.
  `Policy.checkRep()` still passed because the one retained rule was structurally valid.
- Root cause and fix. Recovery ended fragments only at the next `RULE` token. The
  previous rule's parse therefore included the intervening junk. Recovery now
  ends a fragment at the first rule terminator or the next `RULE`, whichever comes
  first. Stray text gets its own diagnostic.
- Regression. `EngineRecoveryTest.validRulesEitherSideOfStrayTokensAreRetained`.

## Repeated Dependabot alerts dispatched duplicate scans

- Symptom. When 16 senders delivered duplicates and distinct alerts concurrently over
  ten rounds, 40 distinct alerts produced 80 webhook scans. Each alert was scanned twice.
- Reproduction. Build the core, then run the following command.

  ```bash
  java -ea -cp 'core/build/classes:core/build/test-classes:core/lib/*' \
    org.junit.platform.console.ConsoleLauncher execute \
    --select-method 'security.agent.AgentSupervisorTest#concurrentDependabotDeliveriesDispatchEachAlertExactlyOnce'
  ```

  The regression reaches the same dispatcher as the HTTP listener without opening a socket.
  It sends signed duplicates with fresh delivery IDs and changed sender metadata.
  [Original failing output and verification](test-first/webhook-concurrency.txt).
- Root cause and fix. The synchronized dispatcher keyed its cache by delivery UUID and
  body digest. Different signed bodies and UUIDs for the same repository alert bypassed
  both checks. The dispatcher now also tracks the repository and alert number for each
  recent alert event. It includes the action and a reopen event's update timestamp so a
  later reopen can still trigger a scan. The existing monitor covers the identity check,
  queue admission and cache update.
- Regression. `AgentSupervisorTest.concurrentDependabotDeliveriesDispatchEachAlertExactlyOnce`
  and `AgentSupervisorTest.alertDeduplicationIsScopedToTheRepositoryAndReopenEvent`.

## Timed-out Gemini repairs exhausted the daily budget

- Symptom. On the VM on 2026-12-08, four scheduled scans reported
  `llm_repair: no valid proposal was applied` and used 12 of 20 daily requests.
  A fifth scan succeeded with `gemini-2.5-flash`.
- Reproduction. A repair-sized JSON-mode prompt from the laptop received no
  reply from `gemini-3.8-flash` within 120 seconds. `gemini-3-flash-preview`
  returned valid JSON in 21.8 seconds. `gemini-2.5-flash` returned HTTP 503 in
  2.5 seconds during high demand and succeeded in about 3 seconds on other calls.
  The fake Gemini suite reproduces these fallback outcomes with shorter delays.
- Root cause and fix. The client tried the slower models first, gave each 15
  seconds, and discarded the failure details. The next five-minute scan retried
  immediately. The client now prefers `gemini-2.5-flash`, defaults to 60 seconds
  per request, reports each attempt and persists a 30-minute cool-down after a
  failed run. Java budgets the configured requests and test time.
- Regression. `GeminiRepairTest.test_attempt_evidence_records_each_outcome_without_response_text`
  and `GeminiRepairTest.test_all_failures_start_persistent_cooldown_and_retry_after_expiry`.

## Variable npm test output defeated the Gemini repair cache

- Symptom. On the VM on 2026-12-08, two cache files existed for the same
  failure. Repeated scans spent all 20 daily Gemini requests on that failure.
  A repair blocked by the daily cap or cool-down had an empty `llmAttempts`
  list in the decision log.
- Reproduction. Use a successful fake Gemini response, then submit the same
  upgrade and application sources twice. Change only the npm output timings,
  such as `(2.866064ms)` and `duration_ms 101.06853`. The second run made
  another request. Exhaust the cap or retry during an active cool-down to
  reproduce the empty attempt evidence.
- Localization. The request client hashed the raw test output. The cap and
  cool-down exits returned without attempt evidence. A cool-down already active
  at session start also bypassed the repair operation entirely.
- Root cause and fix. The cache key now uses the package, versions, allowlisted
  sources and test output with timings, ANSI codes, absolute temp paths and
  trailing whitespace normalized. The prompt and test evidence retain the raw
  output. A blocked request records `daily_cap_reached` or `cooldown`, with the
  UTC expiry in the cool-down reason. The release session also forwards active
  cool-down evidence at startup.
- Regression. `GeminiRepairTest.test_cache_reuses_failure_despite_volatile_test_output`,
  `GeminiRepairTest.test_daily_cap_counts_failed_attempts_and_survives_restart`,
  `GeminiRepairTest.test_all_failures_start_persistent_cooldown_and_retry_after_expiry`
  and `LlmSessionTest.test_release_ready_includes_cooldown_attempt_when_repair_is_unavailable`.

## A crashed worker left the agent running without scans

- Symptom. An unexpected error ended a project worker. The process stayed up, Docker did not
  restart it, and the dashboard kept the last clean result.
- Reproduction. Run the agent with `-Xmx48m` on a large inventory. The worker died with
  `OutOfMemoryError` and the next scheduled scans were skipped without a message.
- Root cause and fix. The executor swallowed the error. The worker now records a final
  decision, marks the project as failed and completes a shared failure signal. `AgentMain`
  then closes the agent and exits with status 70, so Docker starts it again.
- Regression. `WorkerCrashTest`.

## Every Go project was incomplete

- Symptom. A scan of any `go.mod` reported incomplete coverage, so rule 10 blocked it.
- Root cause and fix. The adapter added a warning for every file. Since Go 1.17 the file lists
  all modules that the build needs. The adapter now warns only for older files and for
  replacements that it cannot follow. Python lockfiles and hashed requirements had the same
  problem and the same fix.
- Regression. `InventoryCoverage` in `tests/test_inventory.py`.

## Exploit facts were never true

- Symptom. Rules 02 and 03 could not match, because `kev` and `exploit` had no data source.
- Root cause and fix. `agent/exploits.py` now reads CISA KEV and Exploit-DB. A failed
  download gives unknown, never false.
- Regression. `tests/test_exploits.py`.

## A missing score counted as a low score

- Symptom. An advisory without a CVSS or EPSS score passed the risk rules as if it had
  scored zero.
- Root cause and fix. The event had no way to say unknown. `cvss_known` and `epss_known` now
  carry that fact, and rules 17 and 18 ask for manual review.
- Regression. `ControllerTests.test_unknown_scores_go_to_a_human_and_measured_zero_does_not`.

## A failed Gemini answer was reused

- Symptom. The cache kept an answer before its tests ran. If the tests failed, each later
  scan used the same wrong answer.
- Root cause and fix. An answer is now cached only after its tests pass. A failed answer goes
  back to the model with the new test output, up to three tries, and then starts the
  cool-down.
- Regression. `LlmSessionTest` in `tests/test_llm_session.py` and `LlmRepairFlowTest`.

## One package without a fix stopped every update

- Symptom. If one vulnerable package had no update, the agent updated nothing.
- Root cause and fix. Planning raised an error for the whole list, and promotion required zero
  remaining advisories. Each package is now planned on its own. A candidate is promoted if it
  has fewer advisories and no new one, and rule 20 asks for manual review of what is left.
- Regression. `SandboxUpdateTests.test_one_package_without_a_fix_does_not_stop_the_others`,
  `ReleaseFlowTest.partialFixIsPromotedWithAReviewRequestForWhatIsLeft` and
  `ReleaseFlowTest.candidateWithANewAdvisoryIsBlockedEvenWhenItHasFewer`.

## Maven hid a library that it could not read

- Symptom. During development of `--resolve-maven`, a project with a library that does not
  exist was reported as complete.
- Root cause and fix. Maven exits with status 0 and only logs `The POM for ... is missing`.
  The libraries below that package are then unknown. The scan now reads this message and
  stays incomplete.
- Regression. `MavenTest.test_failures_keep_the_scan_incomplete_and_give_the_reason`.

## The dashboard could not start after an update

- Symptom. On 2026-12-13 a deployment passed, but the live dashboard answered HTTP 502 for
  several minutes. The shop and the agent worked.
- Localization. The container was up and not listening. Its memory was at the 24 MiB limit and
  the process waited for file pages that the kernel kept removing.
- Root cause and fix. The dashboard command loaded the whole scanner, and new scanner code used
  the last free memory. The dashboard now loads only its own modules, which saves about 5 MB,
  and the limit is 64 MiB. The deployment script checked the shop and the webhook only. It now
  checks the dashboard too.
- Regression. `DashboardStartTest.test_dashboard_starts_without_loading_the_scanner`.

## Routine scans hid older deployments

- Symptom. The Agent page showed zero deployments, although the log files held five
  deployments and one rollback.
- Root cause and fix. The page reads the newest 1,000 decisions. With a scan every five
  minutes, those cover about three days. Older deployments and rollbacks now stay in the list,
  and log cleanup never deletes a file that holds one.
- Regression. `test_old_deployments_stay_visible_behind_many_routine_scans` and
  `DecisionLogTest.rotationKeepsANewestWindowAndAllEvidence`.

## One dropped connection emptied the dashboard

- Symptom. A first visit sometimes showed "Scan evidence is unavailable", although the server
  had answered every request. It stayed that way until the next refresh.
- Root cause and fix. A browser cancels all open requests when the network of the computer
  changes. The page asked once and gave up. It now asks again after 0.5 and 2 seconds. An error
  reply or a timeout is still reported at once.
- Regression. `test_only_a_dropped_connection_is_tried_again`. It needs Node.js.
