package security.agent;

import java.io.IOException;
import java.time.Instant;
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
    private static final Set<String> STATUSES = Set.of(
        "incomplete", "clean", "findings", "stale", "failed", "blocked", "promoted", "rolled_back");

    private final ScanEvent event;
    private final Engine.ParseResult policy;
    private final AdvisorySource scanner;
    private final RemediationTool updater;
    private final boolean exposed;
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

    /**
     * Starts the command state for one observation.
     * @param event nonnull completed scan
     * @param policy compiled policy and its diagnostics
     * @param scanner source used to rescan a staged candidate
     * @param updater sandbox tool, or null for scan-only reporting
     * @param exposed whether the project is externally exposed
     * Postcondition: the status is incomplete, clean or findings and policy diagnostics are recorded as suppressions.
     */
    CommandContext(ScanEvent event, Engine.ParseResult policy, AdvisorySource scanner,
                   RemediationTool updater, boolean exposed) {
        this.event = event;
        this.policy = policy;
        this.scanner = scanner;
        this.updater = updater;
        this.exposed = exposed;
        status = !event.complete() ? "incomplete" : event.findings().isEmpty() ? "clean" : "findings";
        active = event.activeRelease();
        suppressed.addAll(event.diagnostics());
        policy.errors().forEach(error -> suppressed.add("policy: " + error));
        assert checkRep();
    }

    private boolean checkRep() {
        return event != null && policy != null && scanner != null
            && !affected.contains(null) && affected.containsAll(approved)
            && !matched.contains(null) && !suppressed.contains(null) && !paths.contains(null)
            && !actions.contains(null)
            && status != null && STATUSES.contains(status) && (active == null || !active.isBlank())
            && (release == null) == (history == null)
            && (!status.equals("promoted") || (active != null && verifiedCandidate != null
                && verifiedCandidate.complete() && verifiedCandidate.findings().isEmpty()));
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
                    if (action != Action.stage_patch) AgentCommand.from(action).execute(this);
                }
                if (planned.contains(Action.stage_patch)) new AgentCommand.ApplyUpdate().execute(this);
            } catch (IOException | RuntimeException error) {
                status = "failed";
                suppressed.add(error.toString());
            }
            return decision();
        } finally {
            assert checkRep();
        }
    }

    private Decision decision() {
        return new Decision(event.project().toString(), event.source(), Instant.now().toString(), status,
            List.copyOf(matched), actions.stream().map(Action::name).toList(), suppressed, paths, active);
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
     * Precondition: every affected package was approved by stage_patch, the sandbox is opted in, the scan is
     * complete and the policy has no diagnostics; otherwise the method records a suppression and returns.
     * Postcondition: the release transaction is closed, which restores the baseline if activation was left open.
     */
    void stage() throws IOException, InterruptedException {
        assert checkRep();
        try {
            if (updater == null || event.activeRelease() == null || !policy.errors().isEmpty()
                    || !event.complete() || !approved.containsAll(affected)) {
                suppressed.add("stage_patch: requires opted-in sandbox, valid policy and approval for every affected package version");
                return;
            }
            if (event.alert() != null && event.findings().stream().noneMatch(event.alert()::matches)) {
                suppressed.add("stage_patch: no verified finding matches the webhook");
                return;
            }
            try (var transaction = updater.stage(event, Set.copyOf(approved))) {
                var staged = new ReleaseHistory(event.activeRelease());
                staged.stage(transaction.candidateName());
                history = staged;
                release = transaction;
                record(Action.stage_patch);
                boolean tests = transaction.test();
                boolean preflight = tests && transaction.preflight();
                var request = new ScanRequest(transaction.inventoryPath(), ScanEvent.Source.SCHEDULE, null);
                var candidate = scanner.scan(request);
                requireMatchingScan(request, candidate);
                boolean coverage = candidate.inventory().manifests().containsAll(event.inventory().manifests())
                    && candidate.inventory().versions().keySet().containsAll(event.inventory().versions().keySet());
                boolean scanOk = candidate.complete() && coverage;
                boolean verified = !event.findings().isEmpty() && candidate.findings().isEmpty();
                if (!coverage) suppressed.add("verification: candidate inventory lost a manifest or package");
                candidate.diagnostics().forEach(message -> suppressed.add("candidate: " + message));
                var approval = evaluate(candidateFinding(), scanOk, tests, preflight, verified, false);
                if (approval.actions().contains(Action.deploy_patch)) {
                    verifiedCandidate = candidate;
                    new AgentCommand.Promote().execute(this);
                } else {
                    status = "blocked";
                    for (var action : approval.actions()) {
                        if (action != Action.stage_patch) AgentCommand.from(action).execute(this);
                    }
                }
            } finally {
                release = null;
                history = null;
            }
        } finally {
            assert checkRep();
        }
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
            // Until an acknowledgement arrives, the pointer may have changed or been restored by the tool.
            active = null;
            release.activate();
            history.activate(release.candidateName());
            record(Action.deploy_patch);
            if (release.health()) {
                release.commit();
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
            release.rollback();
            history.rollback();
            active = history.active();
            record(Action.rollback);
            status = "rolled_back";
        } finally {
            assert checkRep();
        }
    }

    private static Finding candidateFinding() {
        return new Finding(new Dependency("release", "candidate", "verified"),
            new Advisory("SCAN", null, List.of(), null, null, null, null, List.of("verified")));
    }

    private Engine.Result evaluate(Finding finding, boolean scanOk, boolean tests, boolean health,
                                   boolean verified, boolean deployed) {
        Advisory advisory = finding == null ? null : finding.advisory();
        String id = advisory == null ? "SCAN" : advisory.cve() == null ? advisory.id() : advisory.cve();
        var evaluation = policy.policy().evaluate(new Engine.Event(Map.ofEntries(
            Map.entry("cve", id), Map.entry("package", finding == null ? "project" : finding.dependency().name()),
            Map.entry("affected", finding != null),
            Map.entry("cvss", advisory == null || advisory.cvss() == null ? 0.0 : advisory.cvss()),
            Map.entry("epss", advisory == null || advisory.epss() == null ? 0.0 : advisory.epss()),
            Map.entry("kev", advisory != null && Boolean.TRUE.equals(advisory.kev())),
            Map.entry("exploit", advisory != null && Boolean.TRUE.equals(advisory.publicExploit())),
            Map.entry("exposed", exposed && finding != null && !finding.dependency().ecosystem().equals("release")),
            Map.entry("patch_available", advisory != null && !advisory.fixedVersions().isEmpty()),
            Map.entry("scan_ok", scanOk), Map.entry("tests_passed", tests), Map.entry("health_ok", health),
            Map.entry("patch_verified", verified), Map.entry("candidate_deployed", deployed)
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
                || !Objects.equals(request.alert(), event.alert()))
            throw new IOException("Scanner returned an observation for a different request");
    }
}
