package security.agent;

import com.google.gson.Gson;
import com.google.gson.JsonParser;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import security.Engine;
import security.model.Advisory;
import security.model.Decision;
import security.model.Dependency;
import security.model.DependencyGraph;
import security.model.DependencyInventory;
import security.model.Finding;
import security.model.LlmPatch;
import security.model.ScanEvent;
import static org.junit.jupiter.api.Assertions.*;

/*
 * Testing strategy: a retest that passes on the first, second or third try opens a review PR,
 * three failing retests block, each retry receives the latest test output, and
 * an unavailable or exhausted repair leaves the baseline active for manual review.
 * All test execution goes through the configured external hook.
 */
class LlmRepairFlowTest {
    private static final Dependency BASE = new Dependency("npm", "marked", "2.1.3");
    private static final Dependency FIX = new Dependency("npm", "marked", "4.0.10");
    private static final Advisory ADVISORY = new Advisory("FIXTURE-ADVISORY", null, List.of(),
        null, null, false, false, List.of(FIX.version()));
    private static final String BEFORE = "initial test failure";
    private static final String AFTER = "patched tests passed";
    private static final String REPLACEMENT = "const { marked } = require('marked');";
    private static final Decision.LlmAttempt ATTEMPT = new Decision.LlmAttempt("fixture-model", "ok", 3.0, null);

    @TempDir Path workspace;

    @Test void verifiedRepairOpensPullRequestWithoutActivatingCandidate() throws Exception {
        var decision = run(true, true, 1);
        assertEquals("baseline", decision.activeRelease());
        assertTrue(decision.actions().containsAll(List.of("llm_repair", "open_fix_pr", "manual_review")));
        assertFalse(decision.actions().contains("deploy_patch"));
        assertNotNull(decision.sourceFix());
        assertEquals("open", decision.sourceFix().status());
        assertEquals(List.of(ATTEMPT), decision.llmAttempts());
        assertEquals(List.of("test", "repair", "test", "source_fix"), calls());
        var evidence = JsonParser.parseString(Files.readString(workspace.resolve("evidence.json"))).getAsJsonObject();
        assertTrue(evidence.get("llm_patch").getAsBoolean());
        assertTrue(evidence.get("llm_patch_verified").getAsBoolean());
        assertEquals("fixture-model", evidence.get("model").getAsString());
        assertEquals(REPLACEMENT, evidence.getAsJsonObject("files").get("server.cjs").getAsString());
        assertTrue(evidence.get("test_output_before").getAsString().contains(BEFORE));
        assertTrue(evidence.get("test_output_after").getAsString().contains(AFTER));
        assertTrue(evidence.get("cleared").toString().contains(ADVISORY.id()));
        assertEquals(3.0, evidence.getAsJsonArray("llm_attempts").get(0).getAsJsonObject()
            .get("elapsed_seconds").getAsDouble());
    }

    @Test void failingRetestBlocksAndNeverPublishes() throws Exception {
        var decision = run(true, true, 4);
        assertBlocked(decision);
        assertTrue(decision.actions().contains("llm_repair"));
        assertEquals(List.of("test", "repair", "test", "repair", "test", "repair", "test"), calls());
        assertEquals(List.of(BEFORE, "patched tests failed 1", "patched tests failed 2", "result false"), outputs());
    }

    @Test void laterTryReceivesTheNewErrorAndCanStillPass() throws Exception {
        var decision = run(true, true, 2);
        assertEquals("open", decision.sourceFix().status());
        assertEquals(List.of("test", "repair", "test", "repair", "test", "source_fix"), calls());
        assertEquals(List.of(BEFORE, "patched tests failed 1", "result true"), outputs());
        var evidence = JsonParser.parseString(Files.readString(workspace.resolve("evidence.json"))).getAsJsonObject();
        assertTrue(evidence.get("test_output_before").getAsString().contains(BEFORE), "The PR shows the upgrade failure");
        assertTrue(evidence.get("test_output_after").getAsString().contains(AFTER));
    }

    @Test void exhaustedRepairsBlockWithoutRetesting() throws Exception {
        var decision = run(true, false, 1);
        assertBlocked(decision);
        assertTrue(decision.actions().contains("llm_repair"));
        assertEquals(List.of("test", "repair"), calls());
    }

    @Test void unavailableLlmBlocksWithoutRequestingRepair() throws Exception {
        var decision = run(false, false, 1);
        assertBlocked(decision);
        assertFalse(decision.actions().contains("llm_repair"));
        assertEquals(List.of("test"), calls());
    }

    @Test void matchingMergedHeadResumesVerifiedCandidateAndPromotes() throws Exception {
        var decision = resume("merged", "GitHub merged the verified head.", true);
        assertEquals("promoted", decision.status());
        assertEquals("candidate", decision.activeRelease());
        assertTrue(decision.llmPatchApproved());
        assertTrue(decision.actions().contains("deploy_patch"));
        assertFalse(decision.actions().contains("open_fix_pr"));
        assertEquals(List.of("test", "build", "start", "preflight", "activate", "health", "commit"), calls());
    }

    @Test void mergedWithDifferentHeadRequiresManualReview() throws Exception {
        assertReviewBlocked(resume("head_changed", "GitHub merged a different head SHA.", true), "different head SHA");
    }

    @Test void closedUnmergedRequiresManualReview() throws Exception {
        assertReviewBlocked(resume("closed", "GitHub closed the pull request without merging.", true), "without merging");
    }

    @Test void unhealthyApprovedPatchRollsBack() throws Exception {
        var decision = resume("merged", "GitHub merged the verified head.", false);
        assertEquals("rolled_back", decision.status());
        assertEquals("baseline", decision.activeRelease());
        assertTrue(decision.actions().containsAll(List.of("deploy_patch", "rollback")));
        assertEquals(List.of("test", "build", "start", "preflight", "activate", "health", "rollback", "restore"), calls());
    }

    private Decision resume(String status, String message, boolean healthy) throws Exception {
        var policy = Engine.parseRecovering(Files.readString(Path.of("core/deployment.guard")));
        Path store = workspace.toRealPath();
        var baseline = observation(store, BASE, List.of(new Finding(BASE, ADVISORY)), "baseline");
        Files.writeString(store.resolve("patched"), "1");
        if (!healthy) Files.createFile(store.resolve("fail-health"));
        AdvisorySource scanner = request -> observation(request.project(), FIX, List.of(), null);
        RemediationTool updater = new RemediationTool() {
            @Override public ReleaseTransaction stage(ScanEvent event, Set<Dependency> approved) {
                throw new AssertionError("A candidate with a published LLM review must be reused");
            }
            @Override public Optional<ReleaseTransaction> resumeReview(ScanEvent event) {
                var result = new Decision.SourceFix(status, 7L, "https://github.com/demo/shop/pull/7", message);
                return Optional.of(new TrialRelease(store, false, false, result));
            }
        };
        return new CommandContext(baseline, policy, scanner, updater, false, hook(1)).execute(true);
    }

    private void assertReviewBlocked(Decision decision, String diagnostic) {
        assertBlocked(decision);
        assertFalse(decision.llmPatchApproved());
        assertTrue(decision.suppressed().stream().anyMatch(message -> message.contains(diagnostic)));
        assertFalse(Files.exists(workspace.resolve("calls")));
    }

    private void assertBlocked(Decision decision) {
        assertEquals("blocked", decision.status());
        assertEquals("baseline", decision.activeRelease());
        assertTrue(decision.actions().containsAll(List.of("block_deployment", "manual_review")));
        assertFalse(decision.actions().contains("deploy_patch"));
        assertFalse(decision.actions().contains("open_fix_pr"));
        assertFalse(Files.exists(workspace.resolve("evidence.json")));
    }

    private List<String> calls() throws IOException {
        return Files.readAllLines(workspace.resolve("calls"));
    }

    private List<String> outputs() throws IOException {
        return Files.readAllLines(workspace.resolve("outputs"));
    }

    private Decision run(boolean available, boolean proposal, int passingTry) throws Exception {
        var policy = Engine.parseRecovering(Files.readString(Path.of("core/deployment.guard")));
        Path store = workspace.toRealPath();
        var baseline = observation(store, BASE, List.of(new Finding(BASE, ADVISORY)), "baseline");
        AdvisorySource scanner = request -> observation(request.project(), FIX, List.of(), null);
        RemediationTool updater = (event, approved) -> {
            assertEquals(Set.of(BASE), approved);
            return new TrialRelease(store, available, proposal);
        };
        return new CommandContext(baseline, policy, scanner, updater, false, hook(passingTry)).execute(true);
    }

    private static ScanEvent observation(Path project, Dependency dependency, List<Finding> findings, String release) {
        return new ScanEvent(ScanEvent.Source.SCHEDULE, project, findings, Instant.now(),
            new DependencyInventory(List.of(dependency), List.of("bom.json")),
            new DependencyGraph(Map.of(), Map.of(), List.of()), true, List.of(), release, null);
    }

    private DeployHook hook(int passingTry) throws IOException {
        Path script = workspace.resolve("hook.sh");
        Files.writeString(script, """
            set -eu
            printf '%s\\n' "$1" >> "$GUARDPOLICY_RELEASE_STORE/calls"
            case "$1" in
              test)
                if [ ! -f "$GUARDPOLICY_RELEASE_STORE/patched" ]; then
                  echo 'initial test failure'
                  exit 1
                fi
                attempt=$(cat "$GUARDPOLICY_RELEASE_STORE/patched")
                if [ "$attempt" -ge "$2" ]; then
                  echo 'patched tests passed'
                else
                  echo "patched tests failed $attempt"
                  exit 1
                fi
                ;;
              source_fix)
                test "$GUARDPOLICY_BASELINE" = baseline
                test "$GUARDPOLICY_CANDIDATE" = candidate
                export GP_AUTO_MERGE=1
                evidence="$GUARDPOLICY_RELEASE_STORE/evidence.json"
                cat > "$evidence"
                status=open
                if [ "$GP_AUTO_MERGE" = 1 ] && ! grep -Eq '"llm_patch"[[:space:]]*:[[:space:]]*true' "$evidence"; then
                  status=merged
                fi
                printf '{"status":"%s","number":7,"url":"https://github.com/demo/shop/pull/7","message":"Ready"}\\n' "$status"
                ;;
              health)
                test ! -f "$GUARDPOLICY_RELEASE_STORE/fail-health"
                ;;
            esac
            """);
        var config = new LinkedHashMap<String, Object>();
        for (String step : List.of("test", "build", "start", "preflight", "activate", "health", "rollback", "source_fix")) {
            config.put(step, Map.of("command", List.of("/bin/sh", script.toString(), step, String.valueOf(passingTry)),
                "timeoutSeconds", 5));
        }
        Path file = workspace.resolve("hook.json");
        Files.writeString(file, new Gson().toJson(config));
        return DeployHook.load(file);
    }

    private record TrialRelease(Path store, boolean available, boolean proposal, Decision.SourceFix review)
            implements RemediationTool.ReleaseTransaction {
        private TrialRelease(Path store, boolean available, boolean proposal) {
            this(store, available, proposal, null);
        }

        @Override public Decision.SourceFix llmReview() { return review; }
        @Override public List<Decision.LlmAttempt> llmAttempts() {
            return Files.exists(store.resolve("patched")) ? List.of(ATTEMPT) : List.of();
        }
        @Override public boolean majorUpgrade() { return true; }
        @Override public boolean llmAvailable() { return available; }
        @Override public Optional<LlmPatch> llmRepair(String testOutput) throws IOException {
            Files.writeString(store.resolve("outputs"), testOutput.strip() + "\n",
                StandardOpenOption.CREATE, StandardOpenOption.APPEND);
            Files.writeString(store.resolve("calls"), "repair\n", StandardOpenOption.APPEND);
            if (!proposal) return Optional.empty();
            Path patched = store.resolve("patched");
            int attempt = Files.exists(patched) ? Integer.parseInt(Files.readString(patched)) + 1 : 1;
            Files.writeString(patched, String.valueOf(attempt));
            return Optional.of(new LlmPatch(BASE.name(), BASE.version(), FIX.version(),
                "fixture-model", Map.of("server.cjs", REPLACEMENT), false, testOutput));
        }

        @Override public void llmResult(boolean testsPassed) throws IOException {
            Files.writeString(store.resolve("outputs"), "result " + testsPassed + "\n", StandardOpenOption.APPEND);
        }

        @Override public String candidateName() { return "candidate"; }
        @Override public Path inventoryPath() { return store.resolve("candidate-scan"); }
        @Override public boolean test() { throw new AssertionError("Use the configured isolated test hook"); }
        @Override public boolean preflight() { throw new AssertionError("Unexpected local preflight"); }
        @Override public void activate() { assertEquals("merged", review.status()); }
        @Override public boolean health() { throw new AssertionError("Unexpected activation health check"); }
        @Override public void commit() throws IOException {
            assertEquals("merged", review.status());
            Files.writeString(store.resolve("calls"), "commit\n", StandardOpenOption.APPEND);
        }
        @Override public void rollback() throws IOException {
            assertEquals("merged", review.status());
            Files.writeString(store.resolve("calls"), "restore\n", StandardOpenOption.APPEND);
        }
        @Override public void close() { }
    }
}
