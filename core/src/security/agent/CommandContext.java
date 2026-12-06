package security.agent;

import java.io.IOException;
import java.time.Instant;
import java.util.*;
import security.Engine;
import security.Engine.Action;
import security.model.*;

/** Thread safety argument: confined to the worker processing one observation. */
final class CommandContext {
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
    final Set<String> actions = new LinkedHashSet<>();
    private String status;
    private String active;
    private RemediationTool.ReleaseTransaction release;
    private ReleaseHistory history;
    private ScanEvent verifiedCandidate;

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
    }

    Decision execute(boolean current) throws InterruptedException {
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
    }

    private Decision decision() {
        return new Decision(event.project().toString(), event.source(), Instant.now().toString(), status,
            List.copyOf(matched), List.copyOf(actions), suppressed, paths, active);
    }

    void stage() throws IOException, InterruptedException {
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
            release = transaction;
            history = new ReleaseHistory(event.activeRelease());
            history.stage(transaction.candidateName());
            actions.add("stage_patch");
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
        }
    }

    Optional<ScanEvent> promotedScan() {
        if (!status.equals("promoted")) return Optional.empty();
        return Optional.of(new ScanEvent(event.source(), event.project(), verifiedCandidate.findings(),
            verifiedCandidate.timestamp(), verifiedCandidate.inventory(), verifiedCandidate.graph(),
            verifiedCandidate.complete(), verifiedCandidate.diagnostics(), active, event.alert()));
    }

    void promote() throws IOException, InterruptedException {
        // Until an acknowledgement arrives, the pointer may have changed or been restored by the tool.
        active = null;
        release.activate();
        history.activate(release.candidateName());
        actions.add("deploy_patch");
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
    }

    void rollback() throws IOException, InterruptedException {
        release.rollback();
        history.rollback();
        active = history.active();
        actions.add("rollback");
        status = "rolled_back";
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

    static void requireMatchingScan(ScanRequest request, ScanEvent event) throws IOException {
        if (!request.project().equals(event.project()) || request.source() != event.source()
                || !Objects.equals(request.alert(), event.alert()))
            throw new IOException("Scanner returned an observation for a different request");
    }
}
