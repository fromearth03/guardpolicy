package security;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import security.Engine.Action;
import static org.junit.jupiter.api.Assertions.*;

/*
 * Testing strategy: each repair predicate independently prevents repair, verified and
 * failed LLM patches take different actions, and a fully deployable ordinary patch
 * crosses the review boundary when llm_patch becomes true.
 */
class LlmRepairPolicyTest {
    @Test void brokenUpgradeRequestsRepairOnlyWhenEveryPredicateIsTrue() throws Exception {
        var policy = policy();
        var broken = new HashMap<String, Object>(deployable());
        broken.put("tests_passed", false);
        broken.put("llm_available", true);
        broken.put("major_upgrade", true);
        var repair = assertDoesNotThrow(() -> Action.valueOf("llm_repair"));
        var result = evaluate(policy, broken);
        assertTrue(result.actions().contains(repair));
        assertMatched(result, "Repair breaking upgrade with LLM");
        assertFalse(result.actions().contains(Action.deploy_patch));

        for (var flipped : Map.<String, Object>of("affected", false, "patch_available", false,
                "tests_passed", true, "llm_available", false, "llm_patch", true).entrySet()) {
            var event = new HashMap<>(broken);
            event.put(flipped.getKey(), flipped.getValue());
            var skipped = evaluate(policy, event);
            assertFalse(skipped.actions().contains(repair), flipped.getKey());
            assertFalse(matched(skipped, "Repair breaking upgrade with LLM"), flipped.getKey());
        }

        broken.put("major_upgrade", false);
        assertTrue(evaluate(policy, broken).actions().contains(repair));
    }

    @Test void verifiedLlmPatchRequiresHumanReviewEvenAtDeploymentBoundary() throws Exception {
        var policy = policy();
        var otherwiseDeployable = new HashMap<String, Object>(deployable());
        var normal = evaluate(policy, otherwiseDeployable);
        assertMatched(normal, "Deploy verified patch");
        assertTrue(normal.actions().containsAll(List.of(Action.deploy_patch, Action.open_fix_pr)));

        otherwiseDeployable.put("llm_patch", true);
        otherwiseDeployable.put("llm_patch_verified", true);
        var llm = evaluate(policy, otherwiseDeployable);
        assertMatched(llm, "LLM patch needs human review");
        assertFalse(matched(llm, "Deploy verified patch"));
        assertTrue(llm.actions().containsAll(List.of(Action.open_fix_pr, Action.manual_review)));
        assertFalse(llm.actions().contains(Action.deploy_patch));
    }

    @Test void failedLlmPatchBlocksAndRequiresReviewWithoutOpeningPullRequest() throws Exception {
        var event = new HashMap<String, Object>(deployable());
        event.put("llm_patch", true);
        event.put("llm_patch_verified", false);
        var result = evaluate(policy(), event);
        assertMatched(result, "Reject failed LLM patch");
        assertTrue(result.actions().containsAll(List.of(Action.block_deployment, Action.manual_review)));
        assertFalse(result.actions().contains(Action.open_fix_pr));
        assertFalse(result.actions().contains(Action.deploy_patch));
        assertFalse(result.actions().contains(assertDoesNotThrow(() -> Action.valueOf("llm_repair"))));
    }

    @Test void customDeploymentRuleCannotBypassLlmBoundary() {
        var policy = assertDoesNotThrow(() -> Engine.parse("""
            RULE "Override" WHEN major_upgrade == true AND llm_patch == true AND
                llm_patch_verified == true THEN deploy_patch, open_fix_pr;
            """));
        var event = new HashMap<String, Object>(deployable());
        event.put("major_upgrade", true);
        event.put("llm_patch", true);
        event.put("llm_patch_verified", true);
        var result = evaluate(policy, event);
        assertEquals(List.of("Override"), result.matchedRules());
        assertFalse(result.actions().contains(Action.deploy_patch));
    }

    @Test void llmAttributesAreBooleansWithFalseDefaultsForLegacyEvents() {
        var fields = List.of("major_upgrade", "llm_available", "llm_patch", "llm_patch_verified", "llm_patch_approved");
        var legacy = new Engine.Event(deployable());
        for (String field : fields) {
            assertEquals(false, legacy.values().get(field), field);
            var invalid = new HashMap<String, Object>(deployable());
            invalid.put(field, "true");
            assertThrows(IllegalArgumentException.class, () -> new Engine.Event(invalid), field);
        }
    }

    @Test void verifiedApprovedPatchRequiresAllReleaseChecksAndSkipsPublication() throws Exception {
        var policy = policy();
        var event = new HashMap<String, Object>(deployable());
        for (var field : List.of("llm_patch", "llm_patch_verified", "llm_patch_approved")) event.put(field, true);
        var approved = evaluate(policy, event);
        assertMatched(approved, "Deploy approved LLM patch");
        assertTrue(approved.actions().contains(Action.deploy_patch));
        assertFalse(approved.actions().contains(Action.open_fix_pr));
        for (var check : List.of("llm_patch_verified", "llm_patch_approved", "tests_passed", "health_ok", "scan_ok")) {
            event.put(check, false);
            assertFalse(evaluate(policy, event).actions().contains(Action.deploy_patch), check);
            event.put(check, true);
        }
        event.put("cvss", 9.0);
        assertFalse(evaluate(policy, event).actions().contains(Action.deploy_patch));
    }

    private static Engine.Policy policy() throws Exception {
        return Engine.parse(Files.readString(Path.of("core/deployment.guard")));
    }

    private static Engine.Result evaluate(Engine.Policy policy, Map<String, Object> values) {
        return policy.evaluate(assertDoesNotThrow(() -> new Engine.Event(values)));
    }

    private static boolean matched(Engine.Result result, String description) {
        return result.matchedRules().stream().map(name -> name.replaceFirst("^\\d+ ", ""))
            .anyMatch(description::equals);
    }

    private static void assertMatched(Engine.Result result, String description) {
        assertTrue(matched(result, description), () -> "Missing " + description + " in " + result.matchedRules());
    }

    private static Map<String, Object> deployable() {
        return Map.ofEntries(
            Map.entry("cve", "CVE-2024-1234"), Map.entry("package", "marked"),
            Map.entry("cvss", 0.0), Map.entry("epss", 0.0), Map.entry("affected", true),
            Map.entry("kev", false), Map.entry("exploit", false), Map.entry("exposed", false),
            Map.entry("patch_available", true), Map.entry("scan_ok", true), Map.entry("tests_passed", true),
            Map.entry("health_ok", true), Map.entry("patch_verified", true), Map.entry("candidate_deployed", false)
        );
    }
}
