package security.agent;

import com.google.gson.JsonParser;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import security.Engine;
import security.model.*;
import static org.junit.jupiter.api.Assertions.*;

class SourceReviewTest {
    @Test void countsAnalyzerFindingsOnlyInFunctionsAtOrAboveTheThreshold() {
        var run = new WorkflowRun("owner/project", 42, "a".repeat(40));
        var report = JsonParser.parseString("""
            {"commit":"%s","functions":[
              {"probability":0.9},
              {"probability":0.49,"analyzer_findings":[{}]},
              {"probability":0.5,"analyzer_findings":[{},{}]},
              {"probability":0.7,"analyzer_findings":[{}]}
            ]}
            """.formatted(run.commit())).getAsJsonObject();
        var review = new SourceReview(run, report);
        assertEquals(0.9, review.score());
        assertEquals(3, review.corroborated());
    }

    @TempDir Path project;

    @Test void executesReviewCommandsWithoutChangingDependencyState() throws Exception {
        var run = new WorkflowRun("owner/shop", 42, "a".repeat(40));
        var report = JsonParser.parseString("""
            {"commit":"%s","functions":[{"probability":0.5}]}
            """.formatted(run.commit())).getAsJsonObject();
        var review = new SourceReview(run, report);
        report.remove("functions");
        review.report().remove("functions");
        assertEquals(0.5, review.score());

        var policy = Engine.parseRecovering("""
            RULE "Review" WHEN source_score >= 0.5 THEN alert, urgent_review, isolate, block_deployment;
            """);
        var observation = new ScanEvent(ScanEvent.Source.SOURCE_REVIEW, project, List.of(), Instant.EPOCH,
            new DependencyInventory(List.of(), List.of()), new DependencyGraph(Map.of(), Map.of(), List.of()),
            true, List.of(), null, null, review);
        try (var agent = new AgentSupervisor(List.of(project), policy, request -> observation, null, false,
                project.resolve("source-events.json"))) {
            var decision = agent.sourceReview(project, run).get(3, java.util.concurrent.TimeUnit.SECONDS);
            assertEquals("reviewed", decision.status());
            assertEquals(List.of("Review"), decision.matchedRules());
            assertEquals(List.of("alert", "urgent_review"), decision.actions());
            assertEquals(2, decision.suppressed().size());
            assertEquals(run, decision.sourceReview().run());
            assertEquals(ProjectSecurityState.Health.UNKNOWN, agent.health(project));
        }
    }
}
