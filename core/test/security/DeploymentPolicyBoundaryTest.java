package security;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import security.Engine.Action;
import static org.junit.jupiter.api.Assertions.assertEquals;

/*
 * Testing strategy: affected packages near each numeric boundary of deployment.guard.
 * Check the adjacent doubles below and above 7, 9 and 0.7 and the exact threshold values.
 * Isolate each score by holding the other below its thresholds and comparing matches and actions.
 */
class DeploymentPolicyBoundaryTest {
    private static final String STAGE = "05 Prepare available fix";
    private static final String HIGH = "09 Warn about high severity";
    private static final String CRITICAL = "01 Critical vulnerability";
    private static final String PREDICTED = "04 High predicted exploitation";

    @Test void cvssSevenStartsHighSeverityAtTheBoundary() throws Exception {
        var policy = deploymentPolicy();
        assertEvaluation(policy, Math.nextDown(7.0), 0.0, List.of(STAGE), List.of(Action.stage_patch));
        for (double score : new double[] {7.0, Math.nextUp(7.0)}) {
            assertEvaluation(policy, score, 0.0, List.of(STAGE, HIGH), List.of(Action.stage_patch, Action.alert));
        }
    }

    @Test void cvssNineSwitchesFromHighToCriticalAtTheBoundary() throws Exception {
        var policy = deploymentPolicy();
        assertEvaluation(policy, Math.nextDown(9.0), 0.0,
            List.of(STAGE, HIGH), List.of(Action.stage_patch, Action.alert));
        for (double score : new double[] {9.0, Math.nextUp(9.0)}) {
            assertEvaluation(policy, score, 0.0,
                List.of(CRITICAL, STAGE), List.of(Action.block_deployment, Action.alert, Action.stage_patch));
        }
    }

    @Test void epssPointSevenStartsUrgentReviewAtTheBoundary() throws Exception {
        var policy = deploymentPolicy();
        assertEvaluation(policy, 0.0, Math.nextDown(0.7), List.of(STAGE), List.of(Action.stage_patch));
        for (double probability : new double[] {0.7, Math.nextUp(0.7)}) {
            assertEvaluation(policy, 0.0, probability,
                List.of(PREDICTED, STAGE), List.of(Action.urgent_review, Action.stage_patch));
        }
    }

    private static Engine.Policy deploymentPolicy() throws Exception {
        return Engine.parse(Files.readString(Path.of("core/deployment.guard")));
    }

    private static void assertEvaluation(Engine.Policy policy, double cvss, double epss,
                                         List<String> matches, List<Action> actions) {
        var result = policy.evaluate(new Engine.Event(Map.ofEntries(
            Map.entry("cve", "CVE-2024-1234"), Map.entry("package", "example"),
            Map.entry("cvss", cvss), Map.entry("epss", epss), Map.entry("affected", true),
            Map.entry("kev", false), Map.entry("exploit", false), Map.entry("exposed", false),
            Map.entry("patch_available", true), Map.entry("scan_ok", true), Map.entry("tests_passed", false),
            Map.entry("health_ok", false), Map.entry("patch_verified", false), Map.entry("candidate_deployed", false))));
        String scores = "cvss=" + cvss + ", epss=" + epss;
        assertEquals(matches, result.matchedRules(), scores);
        assertEquals(actions, result.actions(), scores);
    }
}
