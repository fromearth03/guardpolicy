package security.agent;

import java.io.IOException;
import java.time.Instant;
import java.nio.file.*;
import com.google.gson.Gson;
import java.util.*;
import security.Engine;
import security.Engine.Action;
import security.model.*;

/**
 * AF: the scan and policy supply the evidence for one decision. The collections accumulate
 * affected and approved dependencies, policy results, paths and actions in execution order.
 * The release transaction and history track a candidate while it is being processed.
 * RI: required inputs and evidence entries are nonnull, approved dependencies are affected,
 * and status and active release names are valid. A transaction and its history are present
 * together. A promoted release has a complete, clean verification scan.
 * Safety from rep exposure: decisions and promoted scans are immutable snapshots. The
 * approved dependencies are copied before being sent to the remediation tool.
 * Thread safety argument: confined to the worker processing one observation.
 */
final class CommandContext {
    private static final int MAX_REPAIRS = 3;
    private static final Set<String> STATUSES = Set.of(
        "incomplete", "clean", "findings", "stale", "failed", "blocked", "promoted", "rolled_back", "reviewed");

    private final ScanEvent event;
    private final Engine.ParseResult policy;
    private final AdvisorySource scanner;
    private final RemediationTool updater;
    private final boolean exposed;
    private final DeployHook hook;
    private final List<Decision.HookResult> hookResults = new ArrayList<>();
    private final Set<Dependency> affected = new HashSet<>();
    private final Set<Dependency> approved = new HashSet<>();
    private final Set<String> matched = new LinkedHashSet<>();
    private final List<String> suppressed = new ArrayList<>();
    private final List<Decision.FindingPath> paths = new ArrayList<>();
    private final Set<Action> actions = new LinkedHashSet<>();
    private String status;
    private String active;
    private RemediationTool.ReleaseTransaction release;
    private ReleaseHistory history;
    private ScanEvent verifiedCandidate;
    private List<String> skippedUpdates = List.of();
    private ScanEvent candidateScan;
    private String candidateName;
    private boolean coverage;
    private Boolean testsPassed;
    private Boolean preflightPassed;
    private Boolean activationHealthy;
    private Decision.SourceFix sourceFix;
    private boolean majorUpgrade;
    private boolean llmAvailable;
    private boolean llmAttempted;
    private boolean llmPatchApproved;
    private boolean reviewCandidateVerified;
    private LlmPatch llmPatch;
    private List<Decision.LlmAttempt> llmAttempts = List.of();
    private String llmUnavailableReason;
    private String latestTestOutput;

    /**
     * Starts the command state for one observation.
     * @param event nonnull completed scan
     * @param policy compiled policy and its diagnostics
     * @param scanner source used to rescan a staged candidate
     * @param updater sandbox tool, or null for scan-only reporting
     * @param exposed whether the project is externally exposed
     * @param hook optional live deployment commands
     * Postcondition: the status is incomplete, clean or findings and policy diagnostics are recorded as suppressions.
     */
    CommandContext(ScanEvent event, Engine.ParseResult policy, AdvisorySource scanner,
                   RemediationTool updater, boolean exposed, DeployHook hook) {
        this.event = event;
        this.policy = policy;
        this.scanner = scanner;
        this.updater = updater;
        this.exposed = exposed;
        this.hook = hook;
        status = !event.complete() ? "incomplete" : event.findings().isEmpty() ? "clean" : "findings";
        if (event.sourceReview() != null) status = "reviewed";
        active = event.activeRelease();
        suppressed.addAll(event.diagnostics());
        policy.errors().forEach(error -> suppressed.add("policy: " + error));
        assert checkRep();
    }

    /**
     * Starts a decision without live deployment commands.
     * @param event completed scan
     * @param policy compiled policy and diagnostics
     * @param scanner candidate advisory source
     * @param updater sandbox tool, or null
     * @param exposed whether the project is externally exposed
     * Postcondition: the legacy sandbox transaction supplies its own checks.
     */
    CommandContext(ScanEvent event, Engine.ParseResult policy, AdvisorySource scanner,
                   RemediationTool updater, boolean exposed) {
        this(event, policy, scanner, updater, exposed, null);
    }

    private boolean checkRep() {
        return event != null && policy != null && scanner != null
            && !affected.contains(null) && affected.containsAll(approved)
            && !matched.contains(null) && !suppressed.contains(null) && !paths.contains(null)
            && !actions.contains(null) && !hookResults.contains(null)
            && (hook != null || hookResults.isEmpty())
            && status != null && STATUSES.contains(status) && (active == null || !active.isBlank())
            && (release == null) == (history == null)
            && (llmPatch == null || llmAttempted && hook != null)
            && (!llmPatchApproved || llmAttempted && sourceFix != null && sourceFix.status().equals("merged"))
            && (!status.equals("promoted") || (active != null && verifiedCandidate != null
                && verifiedCandidate.complete() && noNewFindings(event, verifiedCandidate)
                && (!llmAttempted || llmPatchApproved && llmVerified())));
    }

    /**
     * Evaluates every finding against the policy and executes the planned commands.
     * Non-staging actions run first and the staging transaction, if any, runs last.
     * @param current whether the scan became the project's latest observation
     * @return the decision to publish
     * @throws InterruptedException on cancellation
     * Precondition: called at most once, by the worker that owns the project.
     * Postcondition: a stale scan yields status "stale" and no commands; an I/O or runtime failure yields "failed".
     */
    Decision execute(boolean current) throws InterruptedException {
        assert checkRep();
        try {
            if (!current) {
                status = "stale";
                return decision();
            }
            var planned = new LinkedHashSet<Action>();
            for (Finding finding : new LinkedHashSet<>(event.findings())) {
                Dependency dependency = finding.dependency();
                Advisory advisory = finding.advisory();
                affected.add(dependency);
                paths.add(new Decision.FindingPath(dependency, advisory.id(),
                    event.graph().pathTo(dependency, DependencyGraph.MAX_DEPTH)));
                var evaluation = evaluate(finding, event.complete(), false, false, false, false);
                planned.addAll(evaluation.actions());
                if (evaluation.actions().contains(Action.stage_patch)) approved.add(dependency);
            }
            planned.addAll(evaluate(null, event.complete(), false, false, false, false).actions());
            try {
                for (Action action : planned) {
                    if (event.sourceReview() != null && !AgentCommand.supportsSourceReview(action))
                        suppressed.add(action.name() + ": source review can only request human review");
                    else if (action != Action.stage_patch) AgentCommand.from(action).execute(this);
                }
                if (event.sourceReview() == null && !resumeReview() && planned.contains(Action.stage_patch))
                    new AgentCommand.ApplyUpdate().execute(this);
            } catch (IOException | RuntimeException error) {
                status = "failed";
                suppressed.add(error.toString());
            }
            return decision();
        } finally {
            assert checkRep();
        }
    }

    /**
     * Checks the release rule for findings.
     * @param before baseline scan
     * @param after candidate scan
     * @return true if the candidate is clean, or has fewer findings and none that the baseline lacks
     */
    static boolean noNewFindings(ScanEvent before, ScanEvent after) {
        var old = findingKeys(before);
        var left = findingKeys(after);
        return left.isEmpty() || left.size() < old.size() && old.containsAll(left);
    }

    private Decision decision() {
        return new Decision(event.project().toString(), event.source(), Instant.now().toString(), status,
            List.copyOf(matched), actions.stream().map(Action::name).toList(), suppressed, paths, active, hookResults,
            sourceFix, event.sourceReview(), llmAttempts, llmPatchApproved);
    }

    /**
     * Records a command that ran on this observation.
     * @param action nonnull executed DSL action
     * @throws NullPointerException if action is null
     * Precondition: called by a command or release operation on the owning worker.
     * Postcondition: the action appears once in the decision in first-execution order.
     */
    void record(Action action) {
        assert checkRep();
        try {
            actions.add(Objects.requireNonNull(action));
        } finally {
            assert checkRep();
        }
    }

    /**
     * Stages a candidate, verifies it and promotes or blocks it.
     * @throws IOException if a release operation fails
     * @throws InterruptedException on cancellation
     * Precondition: stage_patch approved at least one affected package, the sandbox is opted in, the scan is
     * complete and the policy has no diagnostics; otherwise the method records a suppression and returns.
     * Postcondition: the release transaction is closed, which restores the baseline if activation was left open.
     */
    void stage() throws IOException, InterruptedException {
        assert checkRep();
        try {
            if (updater == null || event.activeRelease() == null || !policy.errors().isEmpty()
                    || !event.complete() || approved.isEmpty()) {
                suppressed.add("stage_patch: not run. Automatic updates need --sandbox, a complete scan, a valid policy and an approved update");
                return;
            }
            if (event.alert() != null && event.findings().stream().noneMatch(event.alert()::matches)) {
                suppressed.add("stage_patch: no verified finding matches the webhook");
                return;
            }
            boolean publishSource = false;
            RemediationTool.ReleaseTransaction staged;
            try {
                staged = updater.stage(event, Set.copyOf(approved));
            } catch (RemediationTool.NoUpdateException none) {
                reportSkipped(none.reasons());
                return;
            }
            try (var transaction = staged) {
                beginRelease(transaction);
                reportSkipped(transaction.skipped());
                record(Action.stage_patch);
                llmAvailable = hook != null && transaction.llmAvailable();
                rememberLlmEvidence();
                testsPassed = testCandidate();
                if (testsPassed) {
                    preflightPassed = preflightCandidate();
                }
                var candidate = scanCandidate();
                boolean scanOk = candidate.complete() && coverage;
                boolean verified = !event.findings().isEmpty() && noNewFindings(event, candidate);
                var approval = evaluate(candidateFinding(), scanOk, testsPassed, Boolean.TRUE.equals(preflightPassed), verified, false);
                if (approval.actions().contains(Action.llm_repair)) {
                    AgentCommand.from(Action.llm_repair).execute(this);
                    if (llmPatch != null) llmPatch = llmPatch.withVerification(testsPassed && scanOk && verified);
                    approval = evaluate(candidateFinding(), scanOk, testsPassed, false, verified, false);
                }
                if (approval.actions().contains(Action.deploy_patch)) {
                    verifiedCandidate = candidate;
                    new AgentCommand.Promote().execute(this);
                    requestLeftoverReview(approval);
                    publishSource = approval.actions().contains(Action.open_fix_pr);
                } else {
                    status = "blocked";
                    for (var action : approval.actions()) {
                        if (action != Action.stage_patch && action != Action.open_fix_pr)
                            AgentCommand.from(action).execute(this);
                    }
                    if (llmVerified()) {
                        verifiedCandidate = candidate;
                        if (approval.actions().contains(Action.open_fix_pr)) {
                            if (hook.hasSourceFix()) AgentCommand.from(Action.open_fix_pr).execute(this);
                            else suppressed.add("open_fix_pr: source fix publishing is not configured");
                        }
                    } else if (llmAttempted || majorUpgrade && !testsPassed) {
                        record(Action.block_deployment);
                        record(Action.manual_review);
                    }
                }
            } finally {
                release = null;
                history = null;
            }
            if (publishSource && status.equals("promoted") && hook != null && hook.hasSourceFix())
                AgentCommand.from(Action.open_fix_pr).execute(this);
        } finally {
            assert checkRep();
        }
    }

    private void reportSkipped(List<String> reasons) {
        skippedUpdates = List.copyOf(reasons);
        if (reasons.isEmpty()) return;
        reasons.forEach(reason -> suppressed.add("stage_patch: " + reason));
        record(Action.manual_review);
    }

    private void requestLeftoverReview(Engine.Result approval) throws IOException, InterruptedException {
        if (approval.actions().contains(Action.manual_review)) AgentCommand.from(Action.manual_review).execute(this);
    }

    private void beginRelease(RemediationTool.ReleaseTransaction transaction) {
        var staged = new ReleaseHistory(event.activeRelease());
        staged.stage(transaction.candidateName());
        history = staged;
        release = transaction;
        candidateName = transaction.candidateName();
        majorUpgrade = transaction.majorUpgrade();
    }

    private boolean resumeReview() throws IOException, InterruptedException {
        if (hook == null || updater == null || event.activeRelease() == null) return false;
        var pending = updater.resumeReview(event);
        if (pending.isEmpty()) return false;
        try (var transaction = pending.get()) {
            beginRelease(transaction);
            llmAttempted = true;
            rememberLlmEvidence();
            sourceFix = Objects.requireNonNull(transaction.llmReview());
            llmPatchApproved = sourceFix.status().equals("merged");
            if (!llmPatchApproved || !event.complete() || !policy.errors().isEmpty()) {
                reviewCandidateVerified = Set.of("open", "closed", "head_changed", "merged").contains(sourceFix.status());
                suppressed.add(sourceFix.message());
                blockLlmRelease();
                return true;
            }
            testsPassed = testCandidate();
            var candidate = scanCandidate();
            boolean scanOk = candidate.complete() && coverage;
            boolean verified = noNewFindings(event, candidate);
            reviewCandidateVerified = testsPassed && scanOk && verified;
            if (reviewCandidateVerified) preflightPassed = preflightCandidate();
            var approval = evaluate(candidateFinding(), scanOk, testsPassed, Boolean.TRUE.equals(preflightPassed),
                verified, false);
            if (approval.actions().contains(Action.deploy_patch)) {
                verifiedCandidate = candidate;
                new AgentCommand.Promote().execute(this);
                requestLeftoverReview(approval);
            } else {
                blockLlmRelease();
            }
            return true;
        } finally {
            release = null;
            history = null;
        }
    }

    private void blockLlmRelease() {
        status = "blocked";
        record(Action.block_deployment);
        record(Action.manual_review);
    }

    private ScanEvent scanCandidate() throws IOException, InterruptedException {
        var request = new ScanRequest(release.inventoryPath(), ScanEvent.Source.SCHEDULE, null);
        var candidate = scanner.scan(request);
        requireMatchingScan(request, candidate);
        candidateScan = candidate;
        coverage = candidate.inventory().manifests().containsAll(event.inventory().manifests())
            && candidate.inventory().versions().keySet().containsAll(event.inventory().versions().keySet());
        if (!coverage) suppressed.add("verification: candidate inventory lost a manifest or package");
        candidate.diagnostics().forEach(message -> suppressed.add("candidate: " + message));
        return candidate;
    }

    private boolean preflightCandidate() throws IOException, InterruptedException {
        return hook == null ? release.preflight() : runHook("build") && runHook("start") && runHook("preflight");
    }

    private void rememberLlmEvidence() {
        llmAttempts = release.llmAttempts();
        llmUnavailableReason = release.llmUnavailableReason();
        if (llmUnavailableReason != null) {
            llmAvailable = false;
            suppressed.add("llm_available: " + llmUnavailableReason);
        }
    }

    private boolean testCandidate() throws IOException, InterruptedException {
        if (hook == null) return release.test();
        boolean passed = runHook("test");
        latestTestOutput = hookResults.getLast().output();
        return passed;
    }

    /**
     * Requests source repairs and runs the isolated test hook after each applied proposal. Each retry
     * receives the latest test output. At most MAX_REPAIRS proposals are tried.
     * @throws InterruptedException on cancellation
     * Precondition: policy allowed repair of a staged candidate after its external tests failed.
     * Postcondition: the repair outcome and test evidence are available for policy evaluation.
     */
    void repairUpgrade() throws InterruptedException {
        if (release == null || !llmAvailable || llmAttempted || !Boolean.FALSE.equals(testsPassed))
            throw new IllegalStateException("Repair requires a failed test in the isolated hook");
        llmAttempted = true;
        record(Action.llm_repair);
        String upgradeFailure = latestTestOutput;
        try {
            for (int attempt = 1; attempt <= MAX_REPAIRS && !testsPassed; attempt++) {
                var proposal = release.llmRepair(latestTestOutput).orElse(null);
                if (proposal == null) {
                    suppressed.add("llm_repair: no valid proposal was applied");
                    break;
                }
                llmPatch = new LlmPatch(proposal.packageName(), proposal.fromVersion(), proposal.toVersion(),
                    proposal.model(), proposal.files(), false, upgradeFailure);
                testsPassed = testCandidate();
                if (!testsPassed) suppressed.add("llm_repair: the tests failed with proposal " + attempt);
            }
            if (llmPatch != null) release.llmResult(testsPassed);
        } catch (IOException | RuntimeException error) {
            testsPassed = false;
            suppressed.add("llm_repair: repair or retest failed");
        } finally {
            rememberLlmEvidence();
        }
    }

    private boolean llmVerified() {
        return llmPatch != null ? llmPatch.verified() : reviewCandidateVerified;
    }

    /**
     * Returns the verified candidate scan after a successful promotion.
     * @return the candidate observation tagged with the new active release, or empty if nothing was promoted
     * Postcondition: this context is unchanged.
     */
    Optional<ScanEvent> promotedScan() {
        assert checkRep();
        try {
            if (!status.equals("promoted")) return Optional.empty();
            return Optional.of(new ScanEvent(event.source(), event.project(), verifiedCandidate.findings(),
                verifiedCandidate.timestamp(), verifiedCandidate.inventory(), verifiedCandidate.graph(),
                verifiedCandidate.complete(), verifiedCandidate.diagnostics(), active, event.alert()));
        } finally {
            assert checkRep();
        }
    }

    /**
     * Activates the staged candidate, then commits it if the health check passes or rolls back otherwise.
     * @throws IOException if activation, commit or rollback cannot be confirmed
     * @throws InterruptedException on cancellation
     * Precondition: a release transaction is open and the candidate passed verification.
     * Postcondition: status is "promoted" with the candidate active, or "rolled_back" with the baseline active.
     */
    void promote() throws IOException, InterruptedException {
        assert checkRep();
        try {
            if (llmAttempted && !llmPatchApproved)
                throw new IOException("LLM repair candidates require human review");
            // Until an acknowledgement arrives, the pointer may have changed or been restored by the tool.
            active = null;
            release.activate();
            history.activate(release.candidateName());
            record(Action.deploy_patch);
            try {
                activationHealthy = hook == null ? release.health() : runHook("activate") && runHook("health");
                if (activationHealthy) release.commit();
            } catch (IOException | InterruptedException | RuntimeException error) {
                if (hook != null) {
                    try { rollback(); }
                    catch (IOException | InterruptedException | RuntimeException recovery) { error.addSuppressed(recovery); }
                }
                throw error;
            }
            if (activationHealthy) {
                history.commit();
                active = history.active();
                status = "promoted";
            } else {
                var recovery = evaluate(null, true, true, false, true, true);
                if (!recovery.actions().contains(Action.rollback))
                    suppressed.add("rollback: restored the baseline after a failed activation health check");
                new AgentCommand.Rollback().execute(this);
                for (var action : recovery.actions()) {
                    if (action != Action.rollback) AgentCommand.from(action).execute(this);
                }
            }
        } finally {
            assert checkRep();
        }
    }

    /**
     * Reactivates the baseline release.
     * @throws IOException if the tool cannot confirm the restoration
     * @throws InterruptedException on cancellation
     * Precondition: a release transaction is open with a tentatively activated candidate.
     * Postcondition: status is "rolled_back" and the baseline is the active release.
     */
    void rollback() throws IOException, InterruptedException {
        assert checkRep();
        try {
            if (hook != null && !runHook("rollback"))
                throw new IOException("Live rollback could not restore the baseline");
            release.rollback();
            history.rollback();
            active = history.active();
            record(Action.rollback);
            status = "rolled_back";
        } finally {
            assert checkRep();
        }
    }

    private boolean runHook(String step) throws InterruptedException {
        var result = hook.run(step, event.project(), event.activeRelease(), candidateName);
        hookResults.add(result);
        return result.status().equals("passed");
    }

    /**
     * Publishes the committed dependency manifests or the verified, review-only LLM patch.
     * @throws InterruptedException on cancellation
     * Precondition: source publishing is configured and the release was promoted or verified for review.
     * Postcondition: the source outcome is recorded and the live release state is unchanged.
     */
    void openFixPr() throws InterruptedException {
        boolean publishRepair = llmVerified() && !llmPatchApproved && llmPatch != null && release != null;
        if (hook == null || !hook.hasSourceFix()
                || !(publishRepair || release == null && status.equals("promoted") && !llmAttempted))
            throw new IllegalStateException("Source publishing requires promotion or verified LLM repair");
        record(Action.open_fix_pr);
        var evidence = new LinkedHashMap<String, Object>();
        evidence.put("alert", event.alert());
        evidence.put("changes", dependencyChanges());
        var remaining = findingKeys(verifiedCandidate);
        var cleared = findingKeys(event);
        cleared.removeAll(remaining);
        evidence.put("cleared", cleared);
        evidence.put("tests_passed", testsPassed);
        evidence.put("preflight_passed", preflightPassed);
        evidence.put("activation_healthy", activationHealthy);
        evidence.put("scans_complete", coverage && verifiedCandidate.complete());
        evidence.put("remaining_findings", remaining);
        if (llmVerified()) {
            evidence.put("llm_patch", true);
            evidence.put("llm_patch_verified", true);
            evidence.put("model", llmPatch.model());
            evidence.put("files", llmPatch.files());
            evidence.put("test_output_before", llmPatch.testOutput());
            evidence.put("test_output_after", latestTestOutput);
            evidence.put("llm_attempts", llmAttempts);
        }
        try {
            var result = hook.sourceFix(event.project(), event.activeRelease(), candidateName, new Gson().toJson(evidence));
            if (result.status().equals("passed")) {
                sourceFix = new Gson().fromJson(result.output(), Decision.SourceFix.class);
                var allowed = llmVerified() ? Set.of("open", "closed", "already_fixed", "failed")
                    : Set.of("merged", "open", "queued", "closed", "already_fixed", "failed");
                if (sourceFix != null && allowed.contains(sourceFix.status())) return;
            }
            sourceFix = new Decision.SourceFix("failed", null, null, result.status().equals("timed_out")
                ? "Source fix command timed out." : "Source fix command returned no valid result.");
        } catch (RuntimeException error) {
            sourceFix = new Decision.SourceFix("failed", null, null, "Source fix command returned no valid result.");
        }
    }

    /**
     * Publishes the latest live release outcome in the dashboard's existing report format.
     * @param decision published decision for this observation
     * @throws IOException if the report cannot be written
     * Postcondition: a live deployment attempt has an atomic report snapshot.
     */
    void publishLiveReport(Decision decision) throws IOException {
        if (hook == null || candidateName == null) return;
        var before = findingKeys(event);
        var after = candidateScan == null ? Set.<List<String>>of() : findingKeys(candidateScan);
        var removed = new LinkedHashSet<>(before);
        removed.removeAll(after);
        var report = new LinkedHashMap<String, Object>();
        report.put("status", decision.status());
        report.put("timestamp", decision.timestamp());
        report.put("active", decision.activeRelease());
        report.put("candidate", candidateName);
        report.put("tests_passed", testsPassed);
        report.put("health_ok", preflightPassed);
        report.put("activation_health_ok", activationHealthy);
        report.put("scans_complete", candidateScan != null && candidateScan.complete() && coverage);
        report.put("major_upgrade", majorUpgrade);
        report.put("llm_patch", llmAttempted);
        report.put("llm_patch_verified", llmVerified());
        report.put("llm_patch_approved", llmPatchApproved);
        report.put("llm_available", llmAvailable);
        report.put("llm_attempts", llmAttempts);
        report.put("llm_unavailable_reason", llmUnavailableReason);
        report.put("policy", Map.of("matchedRules", decision.matchedRules(), "actions", decision.actions()));
        report.put("removed_findings", candidateScan == null ? List.of() : removed);
        report.put("remaining_findings", after);
        report.put("skipped_updates", skippedUpdates);
        if (decision.sourceFix() != null) report.put("source_fix", decision.sourceFix());
        report.put("update_evidence", Map.of("scope", "Live deployment", "changes", dependencyChanges(),
            "before_advisories", before.size(), "after_advisories", after.size()));
        Path output = event.project().resolve("release-result.json");
        Path temporary = Files.createTempFile(event.project(), ".release-", ".json");
        try {
            Files.writeString(temporary, new Gson().toJson(report) + "\n");
            Files.move(temporary, output, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    private List<Map<String, String>> dependencyChanges() {
        var changes = new ArrayList<Map<String, String>>();
        if (candidateScan != null) {
            event.inventory().versions().forEach((key, oldVersions) -> {
                var newVersions = candidateScan.inventory().versions().get(key);
                if (oldVersions.size() == 1 && newVersions != null && newVersions.size() == 1
                        && !oldVersions.equals(newVersions)) {
                    changes.add(Map.of("ecosystem", key.ecosystem(), "package", key.name(),
                        "from", oldVersions.iterator().next(), "to", newVersions.iterator().next()));
                }
            });
        }
        return changes;
    }

    private static Set<List<String>> findingKeys(ScanEvent scan) {
        var keys = new LinkedHashSet<List<String>>();
        for (var finding : scan.findings()) {
            var dependency = finding.dependency();
            keys.add(List.of(dependency.ecosystem(), dependency.name(), finding.advisory().id()));
        }
        return keys;
    }

    private static Finding candidateFinding() {
        return new Finding(new Dependency("release", "candidate", "verified"),
            new Advisory("SCAN", null, List.of(), null, null, null, null, List.of("verified")));
    }

    private Engine.Result evaluate(Finding finding, boolean scanOk, boolean tests, boolean health,
                                   boolean verified, boolean deployed) {
        Advisory advisory = finding == null ? null : finding.advisory();
        String id = advisory == null ? "SCAN" : advisory.cve() == null ? advisory.id() : advisory.cve();
        // The release candidate is judged by its checks and has no advisory scores.
        boolean scored = finding != null && !finding.dependency().ecosystem().equals("release");
        var source = event.sourceReview();
        var evaluation = policy.policy().evaluate(new Engine.Event(Map.ofEntries(
            Map.entry("cve", id), Map.entry("package", finding == null ? "project" : finding.dependency().name()),
            Map.entry("affected", finding != null),
            Map.entry("cvss", advisory == null || advisory.cvss() == null ? 0.0 : advisory.cvss()),
            Map.entry("epss", advisory == null || advisory.epss() == null ? 0.0 : advisory.epss()),
            Map.entry("cvss_known", !scored || advisory.cvss() != null),
            Map.entry("epss_known", !scored || advisory.epss() != null),
            Map.entry("kev", advisory != null && Boolean.TRUE.equals(advisory.kev())),
            Map.entry("exploit", advisory != null && Boolean.TRUE.equals(advisory.publicExploit())),
            Map.entry("exposed", exposed && scored),
            Map.entry("patch_available", advisory != null && !advisory.fixedVersions().isEmpty()),
            Map.entry("scan_ok", scanOk), Map.entry("tests_passed", tests), Map.entry("health_ok", health),
            Map.entry("patch_verified", verified), Map.entry("candidate_deployed", deployed),
            Map.entry("remaining_findings", scored || candidateScan == null ? 0.0
                : (double) findingKeys(candidateScan).size()),
            Map.entry("major_upgrade", majorUpgrade), Map.entry("llm_available", llmAvailable),
            Map.entry("llm_patch", llmAttempted), Map.entry("llm_patch_verified", llmVerified()),
            Map.entry("llm_patch_approved", llmPatchApproved),
            Map.entry("source_review", source != null),
            Map.entry("source_score", source == null ? 0.0 : source.score()),
            Map.entry("source_corroborated", source == null ? 0.0 : (double) source.corroborated()),
            Map.entry("source_checker_findings", source == null ? 0.0 : (double) source.checkerOnly())
        )));
        matched.addAll(evaluation.matchedRules());
        suppressed.addAll(evaluation.suppressed());
        return evaluation;
    }

    /**
     * Checks that a scanner answered the request it was given.
     * @param request nonnull request
     * @param event nonnull scan result
     * @throws IOException if project, source or alert differ
     * Postcondition: neither argument is changed.
     */
    static void requireMatchingScan(ScanRequest request, ScanEvent event) throws IOException {
        if (!request.project().equals(event.project()) || request.source() != event.source()
                || !Objects.equals(request.alert(), event.alert())
                || !Objects.equals(request.run(), event.sourceReview() == null ? null : event.sourceReview().run()))
            throw new IOException("Scanner returned an observation for a different request");
    }
}
