package security;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

/*
 * Testing strategy: valid versus invalid syntax, lexical and semantic errors, duplicate names,
 * missing delimiters between rules, junk between finished rules, no rules, normal versus
 * oversized unary nesting (48/49 and 10,000), and safe versus suppressed release actions.
 */
class EngineRecoveryTest {
    private static final String ALERT = " WHEN affected == true THEN alert;";
    private static final String VALID = "RULE \"valid\"" + ALERT;

    @Test void syntaxLexicalAndSemanticErrorsSkipOnlyTheirRules() {
        var parsed = Engine.parseRecovering("""
            RULE "first" WHEN NOT (affected == false OR cvss < 7) THEN alert;
            RULE "missing terminator" WHEN affected == true THEN alert
            RULE "bad token" WHEN affected == @true THEN rollback;
            RULE "valid" WHEN unsupported == true THEN alert;
            RULE "valid" WHEN affected == true THEN alert;
            RULE "valid" WHEN affected == true THEN block_deployment;
            """);
        assertEquals(4, parsed.errors().size(), parsed.errors().toString());
        assertEquals(2, parsed.policy().size());
        assertEquals(List.of("first", "valid"), parsed.policy().evaluate(event(false)).matchedRules());
        assertThrows(UnsupportedOperationException.class, () -> parsed.errors().clear());
    }

    @Test void validRulesEitherSideOfStrayTokensAreRetained() {
        var parsed = Engine.parseRecovering(VALID + " stray " + "RULE \"later\"" + ALERT);
        assertEquals(List.of("valid", "later"), parsed.policy().evaluate(event(false)).matchedRules());
        assertEquals(1, parsed.errors().size());
    }

    @Test void emptyAndAllInvalidPoliciesHaveNoExecutableRulesAndStrictParseRejectsThem() {
        for (String source : List.of("", "# only comment", "RULE \"bad\" WHEN epss > 1.1 THEN nope;")) {
            assertFalse(Engine.parseRecovering(source).errors().isEmpty());
            assertEquals(0, Engine.parseRecovering(source).policy().size());
            assertThrows(IllegalArgumentException.class, () -> Engine.parse(source));
        }
    }

    @Test void nestingBoundaryAndStackOverflowRegression() {
        String head = "RULE \"deep\" WHEN ";
        String tail = "affected == true THEN alert;";
        assertEquals(1, Engine.parse(head + "NOT ".repeat(48) + tail).size());
        var pastLimit = Engine.parseRecovering(head + "NOT ".repeat(49) + tail + VALID);
        assertTrue(pastLimit.errors().getFirst().contains("48 nested expressions"));
        var oversized = Engine.parseRecovering(head + "NOT ".repeat(10000) + tail + VALID);
        assertTrue(oversized.errors().getFirst().contains("512 tokens"));
        assertEquals(1, oversized.policy().size());
    }

    @Test void deploymentConflictAndRollbackWithoutCandidateAreSuppressed() throws Exception {
        var policy = Engine.parse(Files.readString(Path.of("core/deployment.guard")));
        var original = policy.evaluate(event(false));
        assertTrue(original.actions().contains(Engine.Action.block_deployment));
        assertFalse(original.actions().contains(Engine.Action.deploy_patch));
        var custom = Engine.parse("RULE \"rollback\" WHEN affected == true THEN rollback;");
        assertTrue(custom.evaluate(event(false)).actions().isEmpty());
        assertEquals(List.of(Engine.Action.rollback), custom.evaluate(event(true)).actions());
    }

    @Test void sourceFixRequiresPermissionToPromote() throws Exception {
        var policy = Engine.parse(Files.readString(Path.of("core/deployment.guard")));
        assertEquals(15, policy.size());
        var inputs = new java.util.HashMap<>(event(false).values());
        inputs.put("cvss", 0.0);
        inputs.put("tests_passed", true);
        inputs.put("health_ok", true);
        inputs.put("patch_verified", true);
        var verified = new Engine.Event(inputs);
        assertTrue(policy.evaluate(verified).actions().containsAll(
            List.of(Engine.Action.deploy_patch, Engine.Action.open_fix_pr)));
        var sourceOnly = Engine.parse("RULE \"source\" WHEN affected == true THEN open_fix_pr;");
        assertTrue(sourceOnly.evaluate(verified).actions().isEmpty());
        inputs.put("scan_ok", false);
        assertFalse(policy.evaluate(new Engine.Event(inputs)).actions().contains(Engine.Action.open_fix_pr));
    }

    @Test void sourcePolicyUsesInclusiveBoundaryAndDefaultsForLegacyEvents() throws Exception {
        var policy = Engine.parse(Files.readString(Path.of("core/deployment.guard")));
        var source = new java.util.HashMap<>(event(false).values());
        source.put("affected", false);
        source.remove("source_corroborated");
        assertTrue(policy.evaluate(new Engine.Event(source)).actions().isEmpty());
        source.put("source_review", true);
        source.put("source_score", Math.nextDown(0.5));
        assertTrue(policy.evaluate(new Engine.Event(source)).actions().isEmpty());
        source.put("source_score", 0.5);
        var result = policy.evaluate(new Engine.Event(source));
        assertEquals(List.of("11 Review suspicious source"), result.matchedRules());
        assertEquals(List.of(Engine.Action.alert), result.actions());
        source.put("source_score", Math.nextUp(0.5));
        assertEquals(List.of(Engine.Action.alert), policy.evaluate(new Engine.Event(source)).actions());
        source.put("source_score", Double.NaN);
        assertThrows(IllegalArgumentException.class, () -> new Engine.Event(source));
        assertThrows(IllegalArgumentException.class, () -> Engine.parse(
            "RULE \"out of range\" WHEN source_score > 1.01 THEN alert;"));
    }

    @Test void urgentReviewRequiresBothThresholdsAndASourceReview() throws Exception {
        var policy = Engine.parse(Files.readString(Path.of("core/deployment.guard")));
        var source = new java.util.HashMap<>(event(false).values());
        source.put("affected", false);
        source.put("source_review", true);
        source.put("source_corroborated", 1.0);
        source.put("source_score", Math.nextDown(0.5));
        assertTrue(policy.evaluate(new Engine.Event(source)).actions().isEmpty());
        source.put("source_score", 0.5);
        source.put("source_corroborated", 0.0);
        assertEquals(List.of(Engine.Action.alert), policy.evaluate(new Engine.Event(source)).actions());
        for (double count : new double[] {1.0, 2.0}) {
            source.put("source_corroborated", count);
            var result = policy.evaluate(new Engine.Event(source));
            assertEquals(List.of("11 Review suspicious source", "12 Review corroborated source"), result.matchedRules());
            assertEquals(List.of(Engine.Action.alert, Engine.Action.urgent_review), result.actions());
        }
        source.put("source_review", false);
        assertTrue(policy.evaluate(new Engine.Event(source)).actions().isEmpty());
        for (double count : new double[] {-1.0, 0.5}) {
            source.put("source_corroborated", count);
            assertThrows(IllegalArgumentException.class, () -> new Engine.Event(source));
        }
        assertEquals(1, Engine.parse("RULE \"many\" WHEN source_corroborated >= 2 THEN alert;").size());
    }

    private static Engine.Event event(boolean deployed) {
        return new Engine.Event(Map.ofEntries(
            Map.entry("cve", "CVE-2024-1234"), Map.entry("package", "example"),
            Map.entry("cvss", 9.0), Map.entry("epss", 0.7), Map.entry("affected", true), Map.entry("kev", false),
            Map.entry("exploit", false), Map.entry("exposed", true), Map.entry("patch_available", true),
            Map.entry("tests_passed", true), Map.entry("health_ok", true), Map.entry("patch_verified", true),
            Map.entry("scan_ok", true), Map.entry("candidate_deployed", deployed)));
    }
}
