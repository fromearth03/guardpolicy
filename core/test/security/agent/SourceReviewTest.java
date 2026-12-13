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

/*
 * Testing strategy: checker findings in a function above, at and below the model threshold,
 * outside every function, and absent. Review evidence must never change dependency state.
 */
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
        assertEquals(1, review.checkerOnly());
    }

    @Test void checkerFindingAloneRequestsHumanReview() throws Exception {
        var policy = Engine.parse(java.nio.file.Files.readString(Path.of("core/deployment.guard")));
        var run = new WorkflowRun("owner/shop", 42, "a".repeat(40));
        for (String evidence : List.of(
                "\"functions\":[{\"probability\":0.1,\"analyzer_findings\":[{}]}]",
                "\"functions\":[],\"other_findings\":[{}]",
                "\"functions\":[{\"probability\":0.1,\"analyzer_findings\":[]}],\"other_findings\":[]")) {
            var report = JsonParser.parseString("{\"commit\":\"" + run.commit() + "\"," + evidence + "}").getAsJsonObject();
            var observation = new ScanEvent(ScanEvent.Source.SOURCE_REVIEW, project, List.of(), Instant.EPOCH,
                new DependencyInventory(List.of(), List.of()), new DependencyGraph(Map.of(), Map.of(), List.of()),
                true, List.of(), null, null, new SourceReview(run, report));
            var decision = new CommandContext(observation, new Engine.ParseResult(policy, List.of()),
                request -> observation, null, false).execute(true);
            boolean found = evidence.contains("{}");
            assertEquals(found ? List.of("19 Review source checker finding") : List.of(), decision.matchedRules());
            assertEquals(found ? List.of("manual_review") : List.of(), decision.actions());
        }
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
