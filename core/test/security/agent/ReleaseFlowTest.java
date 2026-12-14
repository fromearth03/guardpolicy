package security.agent;

import com.google.gson.Gson;
import java.io.IOException;
import java.nio.file.*;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import security.Engine;
import security.model.*;
import static org.junit.jupiter.api.Assertions.*;

/*
 * Testing strategy: scan-only and sandbox runs, complete and incomplete scans, fixed and
 * unresolved findings, partial fixes with and without a new advisory, no possible update, valid and partially recovered policies, matching and nonmatching
 * webhook aliases, preserved/lost candidate coverage, test failure, preflight failure,
 * healthy activation, failed activation, and rollback when the policy omits that action.
 */
class ReleaseFlowTest {
    @TempDir Path workspace;
    private static final Dependency BASE = new Dependency("npm", "pkg", "1");
    private static final Dependency PATCHED = new Dependency("npm", "pkg", "2");
    private static final Advisory ADVISORY = new Advisory("GHSA-aaaa-bbbb-cccc", "CVE-2024-1234",
        List.of("CVE-2024-5678"), 9.0, 0.7, true, false, List.of("2"));
    private static final Finding FINDING = new Finding(BASE, ADVISORY);
    private static final Dependency OTHER = new Dependency("npm", "other", "1");
    private static final Finding SECOND = new Finding(OTHER, new Advisory("GHSA-dddd-eeee-ffff", null, List.of(),
        5.0, 0.1, false, false, List.of()));
    private static final DependencyGraph GRAPH = new DependencyGraph(
        Map.of("pkg", BASE), Map.of("root", List.of("pkg")), List.of("root"));

    @Test void approvedCandidateRunsTestsPreflightRescanAndCommitsHealthyActivation() throws Exception {
        var scenario = new Scenario();
        var decision = scenario.run(policy(), null, true);
        assertEquals("promoted", decision.status());
        assertEquals("candidate", decision.activeRelease());
        assertEquals(List.of("stage", "test", "preflight", "rescan", "activate", "health", "commit", "close"), scenario.calls);
        assertTrue(decision.actions().containsAll(List.of("block_deployment", "stage_patch", "deploy_patch")));
        assertTrue(decision.matchedRules().contains("07 Deploy verified patch"));
        assertEquals(List.of(BASE), decision.paths().getFirst().path());
        assertEquals(ProjectSecurityState.Health.CLEAN, scenario.finalHealth);
    }

    @Test void failedActivationExecutesRollbackAndKeepsPriorReleaseActive() throws Exception {
        var scenario = new Scenario();
        scenario.healthy = false;
        var decision = scenario.run(policy(), null, true);
        assertEquals("rolled_back", decision.status());
        assertEquals("baseline", decision.activeRelease());
        assertTrue(decision.actions().contains("rollback"));
        assertTrue(decision.matchedRules().contains("08 Roll back failed candidate"));
        assertEquals(List.of("stage", "test", "preflight", "rescan", "activate", "health", "rollback", "close"), scenario.calls);
        assertEquals(ProjectSecurityState.Health.FINDINGS, scenario.finalHealth);
    }

    @Test void failedActivationRestoresBaselineEvenWithCustomPolicyOmittingRollback() throws Exception {
        var scenario = new Scenario();
        scenario.healthy = false;
        var policy = Engine.parseRecovering("""
            RULE "stage" WHEN affected == true THEN stage_patch;
            RULE "deploy" WHEN patch_verified == true THEN deploy_patch;
            """);
        var decision = scenario.run(policy, null, true);
        assertEquals("rolled_back", decision.status());
        assertTrue(decision.suppressed().stream().anyMatch(note -> note.startsWith("rollback:")));
        assertEquals("baseline", decision.activeRelease());
    }

    @Test void verificationRejectsFailuresRemainingFindingsIncompleteOrLostCoverage() throws Exception {
        for (String partition : List.of("tests", "preflight", "remaining", "incomplete", "coverage")) {
            var scenario = new Scenario();
            switch (partition) {
                case "tests" -> scenario.tests = false;
                case "preflight" -> scenario.preflight = false;
                case "remaining" -> scenario.remaining = true;
                case "incomplete" -> scenario.candidateComplete = false;
                case "coverage" -> scenario.coverage = false;
                default -> throw new AssertionError(partition);
            }
            var decision = scenario.run(policy(), null, true);
            assertEquals("blocked", decision.status(), partition);
            assertEquals("baseline", decision.activeRelease(), partition);
            assertTrue(scenario.calls.contains("rescan"), partition);
            assertFalse(scenario.calls.contains("activate"), partition);
            if (partition.equals("tests")) assertFalse(scenario.calls.contains("preflight"));
        }
    }

    @Test void partialFixIsPromotedWithAReviewRequestForWhatIsLeft() throws Exception {
        var scenario = new Scenario();
        scenario.secondFinding = true;
        scenario.candidateFindings = List.of(SECOND);
        scenario.skipped = List.of("npm other 1 was not updated: no published version has fewer known advisories");
        scenario.hook = fakeHook("none");
        var decision = scenario.run(policy(), null, true);
        assertEquals("promoted", decision.status());
        assertTrue(decision.actions().contains("manual_review"));
        assertTrue(decision.matchedRules().contains("20 Review remaining findings"));
        assertTrue(decision.suppressed().stream().anyMatch(note -> note.contains("npm other 1 was not updated")));
        assertEquals(ProjectSecurityState.Health.FINDINGS, scenario.finalHealth);
        var report = com.google.gson.JsonParser.parseString(
            Files.readString(scenario.project.resolve("release-result.json"))).getAsJsonObject();
        assertEquals(1, report.getAsJsonArray("removed_findings").size());
        assertEquals(1, report.getAsJsonArray("remaining_findings").size());
        assertEquals(1, report.getAsJsonArray("skipped_updates").size());
    }

    @Test void candidateWithANewAdvisoryIsBlockedEvenWhenItHasFewer() throws Exception {
        var fresh = new Finding(PATCHED, new Advisory("GHSA-new", null, List.of(), 9.0, 0.1, false, false, List.of()));
        for (var findings : List.of(List.of(fresh), List.of(SECOND, fresh))) {
            var scenario = new Scenario();
            scenario.secondFinding = true;
            scenario.candidateFindings = findings;
            var decision = scenario.run(policy(), null, true);
            assertEquals("blocked", decision.status());
            assertFalse(scenario.calls.contains("activate"));
        }
    }

    @Test void noPossibleUpdateAsksForReviewAndKeepsTheBaseline() throws Exception {
        var scenario = new Scenario();
        scenario.noUpdate = true;
        scenario.skipped = List.of("npm pkg 1 was not updated: no published version has fewer known advisories");
        var decision = scenario.run(policy(), null, true);
        assertEquals("findings", decision.status());
        assertEquals("baseline", decision.activeRelease());
        assertTrue(decision.actions().contains("manual_review"));
        assertTrue(decision.suppressed().stream().anyMatch(note -> note.contains("npm pkg 1 was not updated")));
        assertEquals(List.of("stage"), scenario.calls);
    }

    @Test void incompleteBaselineAndScanOnlyOrPartialPolicyDeferStaging() throws Exception {
        var incomplete = new Scenario();
        incomplete.baselineComplete = false;
        var decision = incomplete.run(policy(), null, true);
        assertEquals("incomplete", decision.status());
        assertTrue(decision.actions().contains("block_deployment"));
        assertTrue(incomplete.calls.isEmpty());

        var partial = new Scenario();
        var policy = Engine.parseRecovering("""
            RULE "stage" WHEN affected == true THEN stage_patch;
            RULE "invalid" WHEN affected == THEN deploy_patch;
            """);
        var recovered = partial.run(policy, null, true);
        assertEquals(List.of("stage"), recovered.matchedRules());
        assertTrue(recovered.suppressed().stream().anyMatch(note -> note.startsWith("policy:")));
        assertTrue(partial.calls.isEmpty());

        var scanOnly = new Scenario();
        var observed = scanOnly.run(policy(), null, false);
        assertEquals("findings", observed.status());
        assertTrue(observed.actions().contains("alert"));
        assertTrue(scanOnly.calls.isEmpty());
    }

    @Test void webhookMustMatchLivePackageAndAdvisoryAliasBeforeApplyingUpdates() throws Exception {
        var wrong = new Scenario();
        var missing = new WebhookAlert("npm", "pkg", List.of("CVE-2024-9999"));
        var deferred = wrong.run(policy(), missing, true);
        assertEquals(ScanEvent.Source.WEBHOOK, deferred.source());
        assertTrue(wrong.calls.isEmpty());
        assertTrue(deferred.suppressed().stream().anyMatch(note -> note.contains("no verified finding")));

        var matching = new Scenario();
        var alias = new WebhookAlert("npm", "pkg", List.of("CVE-2024-5678"));
        assertEquals("promoted", matching.run(policy(), alias, true).status());
    }

    @Test void liveHookRunsTestsBuildReadinessAndSwitchInOrder() throws Exception {
        var scenario = new Scenario();
        scenario.hook = fakeHook("none");
        var decision = scenario.run(policy(), null, true);
        assertEquals("promoted", decision.status());
        assertEquals(List.of("test", "build", "start", "preflight", "activate", "health"),
            decision.deployHooks().stream().map(Decision.HookResult::step).toList());
        assertTrue(decision.deployHooks().stream().allMatch(result -> result.status().equals("passed")));
        assertEquals("stage", scenario.calls.getFirst());
        assertTrue(scenario.calls.indexOf("rescan") < scenario.calls.indexOf("activate"));
        assertEquals("test baseline candidate", decision.deployHooks().getFirst().output());
        assertTrue(Files.readString(scenario.project.resolve("release-result.json")).contains("\"activation_health_ok\":true"));
    }

    @Test void livePreflightFailurePreventsSwitch() throws Exception {
        var scenario = new Scenario();
        scenario.hook = fakeHook("preflight");
        var decision = scenario.run(policy(), null, true);
        assertEquals("blocked", decision.status());
        assertEquals("baseline", decision.activeRelease());
        assertFalse(scenario.calls.contains("activate"));
        assertEquals(new Decision.HookResult("preflight", "failed", "preflight baseline candidate"),
            decision.deployHooks().getLast());
    }

    @Test void livePostSwitchFailureRecordsRollbackAndRestoresBaseline() throws Exception {
        var scenario = new Scenario();
        scenario.hook = fakeHook("health");
        var decision = scenario.run(policy(), null, true);
        assertEquals("rolled_back", decision.status());
        assertEquals("baseline", decision.activeRelease());
        assertTrue(decision.actions().contains("rollback"));
        assertEquals(List.of("stage", "rescan", "activate", "rollback", "close"), scenario.calls);
        assertEquals(new Decision.HookResult("health", "failed", "health baseline candidate"), decision.deployHooks().get(5));
        assertEquals(new Decision.HookResult("rollback", "passed", "rollback baseline candidate"), decision.deployHooks().getLast());
    }

    @Test void liveHookTimeoutCapturesOutputAndPreventsSwitch() throws Exception {
        var scenario = new Scenario();
        scenario.hook = fakeHook("timeout");
        var decision = scenario.run(policy(), null, true);
        assertEquals("blocked", decision.status());
        assertEquals("baseline", decision.activeRelease());
        assertFalse(scenario.calls.contains("activate"));
        assertEquals(new Decision.HookResult("preflight", "timed_out", "preflight baseline candidate"),
            decision.deployHooks().getLast());
    }

    @Test void sourceFixReceivesEvidenceAfterTheCommitAndIsInTheDecisionAndReleaseReport() throws Exception {
        var scenario = new Scenario();
        scenario.hook = fakeHook("none", "open");
        var alert = new WebhookAlert("npm", "pkg", List.of("CVE-2024-5678"), 72L);
        var decision = scenario.run(policy(), alert, true);
        assertEquals("promoted", decision.status());
        assertEquals("candidate", decision.activeRelease());
        assertEquals(List.of("deploy_patch", "open_fix_pr"),
            decision.actions().subList(decision.actions().size() - 2, decision.actions().size()));
        assertEquals(new Decision.SourceFix("open", 12L, "https://github.com/demo/shop/pull/12", "Ready"),
            decision.sourceFix());
        var evidence = com.google.gson.JsonParser.parseString(
            Files.readString(workspace.resolve("source-evidence.json"))).getAsJsonObject();
        assertEquals(72, evidence.getAsJsonObject("alert").get("number").getAsInt());
        assertEquals("2", evidence.getAsJsonArray("changes").get(0).getAsJsonObject().get("to").getAsString());
        assertTrue(evidence.get("activation_healthy").getAsBoolean());
        assertTrue(evidence.get("scans_complete").getAsBoolean());
        assertTrue(Files.readString(scenario.project.resolve("release-result.json")).contains("\"source_fix\""));
        assertTrue(Files.readString(scenario.log).contains("\"sourceFix\""));
    }

    @Test void sourceFailureKeepsCommittedReleaseAndRollbackSkipsSourceFix() throws Exception {
        var failed = new Scenario();
        failed.hook = fakeHook("none", "failed");
        var decision = failed.run(policy(), null, true);
        assertEquals("promoted", decision.status());
        assertEquals("candidate", decision.activeRelease());
        assertEquals("failed", decision.sourceFix().status());
        assertFalse(failed.calls.contains("rollback"));

        Files.delete(workspace.resolve("source-evidence.json"));
        var rollback = new Scenario();
        rollback.hook = fakeHook("health", "open");
        decision = rollback.run(policy(), null, true);
        assertEquals("rolled_back", decision.status());
        assertNull(decision.sourceFix());
        assertFalse(decision.actions().contains("open_fix_pr"));
        assertFalse(Files.exists(workspace.resolve("source-evidence.json")));
    }

    private DeployHook fakeHook(String failure) throws IOException {
        return fakeHook(failure, null);
    }

    private DeployHook fakeHook(String failure, String sourceStatus) throws IOException {
        Path script = workspace.resolve("fake-hook.sh");
        Files.writeString(script, """
            printf '%s %s %s\n' "$1" "$GUARDPOLICY_BASELINE" "$GUARDPOLICY_CANDIDATE"
            if [ "$1" = preflight ] && [ "$2" = timeout ]; then sleep 20; fi
            [ "$1" != "$2" ]
            """);
        var config = new LinkedHashMap<String, Object>();
        for (String step : List.of("test", "build", "start", "preflight", "activate", "health", "rollback")) {
            config.put(step, Map.of("command", List.of("/bin/sh", script.toString(), step, failure),
                "timeoutSeconds", step.equals("preflight") && failure.equals("timeout") ? 1 : 5));
        }
        if (sourceStatus != null) {
            Path sourceScript = workspace.resolve("source.sh");
            Files.writeString(sourceScript, """
                set -eu
                test -f "$1/commit-closed"
                cat > "$1/source-evidence.json"
                printf '{"status":"%s","number":12,"url":"https://github.com/demo/shop/pull/12","message":"Ready"}' "$2"
                """);
            config.put("source_fix", Map.of("command", List.of("/bin/sh", sourceScript.toString(),
                workspace.toString(), sourceStatus), "timeoutSeconds", 5));
        }
        Path file = workspace.resolve("hook.json");
        Files.writeString(file, new Gson().toJson(config));
        return DeployHook.load(file);
    }

    private static Engine.ParseResult policy() throws IOException {
        return Engine.parseRecovering(Files.readString(Path.of("core/deployment.guard")));
    }

    private final class Scenario {
        final List<String> calls = Collections.synchronizedList(new ArrayList<>());
        DeployHook hook;
        boolean tests = true;
        boolean preflight = true;
        boolean healthy = true;
        boolean baselineComplete = true;
        boolean candidateComplete = true;
        boolean remaining;
        boolean coverage = true;
        boolean secondFinding;
        boolean noUpdate;
        List<Finding> candidateFindings = List.of();
        List<String> skipped = List.of();
        ProjectSecurityState.Health finalHealth;
        final Path project = workspace.resolve("store");
        final Path inventory = workspace.resolve("candidate").resolve("scan");
        final Path log = workspace.resolve(UUID.randomUUID() + ".json");

        Decision run(Engine.ParseResult policy, WebhookAlert alert, boolean sandbox) throws Exception {
            AdvisorySource source = request -> {
                boolean candidate = request.project().equals(inventory);
                if (candidate) calls.add("rescan");
                var dependencies = candidate && !coverage ? List.<Dependency>of()
                    : List.of(candidate && !remaining ? PATCHED : BASE, OTHER);
                var baselineFindings = secondFinding ? List.of(FINDING, SECOND) : List.of(FINDING);
                return new ScanEvent(request.source(), request.project(),
                    candidate && !remaining ? candidateFindings : baselineFindings,
                    candidate ? Instant.EPOCH.plusSeconds(1) : Instant.EPOCH,
                    new DependencyInventory(dependencies, List.of("bom.json")), GRAPH,
                    candidate ? candidateComplete : baselineComplete, List.of(),
                    candidate || !sandbox ? null : "baseline", request.alert());
            };
            RemediationTool updater = (scan, approved) -> {
                assertTrue(approved.contains(BASE));
                calls.add("stage");
                if (noUpdate) throw new RemediationTool.NoUpdateException(skipped);
                return new RemediationTool.ReleaseTransaction() {
                    private boolean committed;
                    @Override public String candidateName() { return "candidate"; }
                    @Override public Path inventoryPath() { return inventory; }
                    @Override public List<String> skipped() { return skipped; }
                    @Override public boolean test() { calls.add("test"); return tests; }
                    @Override public boolean preflight() { calls.add("preflight"); return preflight; }
                    @Override public void activate() { calls.add("activate"); }
                    @Override public boolean health() { calls.add("health"); return healthy; }
                    @Override public void commit() {
                        calls.add("commit");
                        committed = true;
                    }
                    @Override public void rollback() { calls.add("rollback"); }
                    @Override public void close() throws IOException {
                        calls.add("close");
                        if (committed) Files.writeString(workspace.resolve("commit-closed"), "");
                    }
                };
            };
            Files.createDirectories(project);
            try (var supervisor = new AgentSupervisor(List.of(project), policy, source, sandbox ? updater : null,
                    false, log, hook)) {
                var result = alert == null ? supervisor.scanNow(project) : supervisor.webhook(project, alert);
                var decision = result.get(5, TimeUnit.SECONDS);
                finalHealth = supervisor.health(project);
                return decision;
            }
        }
    }
}
