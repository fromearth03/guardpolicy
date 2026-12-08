# GuardPolicy bug log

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
