package security;

import com.google.gson.JsonParser;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class PolicyCliTest {
    @Test void validPolicyReturnsRulesInOrder() {
        var result = JsonParser.parseString(PolicyCli.validate("""
            RULE "First" WHEN affected == true THEN alert;
            RULE "Second" WHEN cvss >= 9 THEN block_deployment;
            """)).getAsJsonObject();
        assertTrue(result.get("valid").getAsBoolean());
        assertTrue(result.getAsJsonArray("diagnostics").isEmpty());
        var rules = result.getAsJsonArray("rules");
        assertEquals(2, rules.size());
        assertEquals("First", rules.get(0).getAsJsonObject().get("name").getAsString());
        assertEquals(2, rules.get(1).getAsJsonObject().get("number").getAsInt());
    }

    @Test void brokenRuleReturnsOriginalLineAndColumn() {
        var result = JsonParser.parseString(PolicyCli.validate("""
            RULE "First" WHEN affected == true THEN alert;
            RULE "Broken" WHEN made_up == true THEN alert;
            """)).getAsJsonObject();
        assertFalse(result.get("valid").getAsBoolean());
        var diagnostic = result.getAsJsonArray("diagnostics").get(0).getAsJsonObject();
        assertEquals(2, diagnostic.get("line").getAsInt());
        assertEquals(1, diagnostic.get("column").getAsInt());
        assertTrue(diagnostic.get("message").getAsString().contains("made_up"));
        assertEquals(1, result.getAsJsonArray("rules").size());
    }
}
