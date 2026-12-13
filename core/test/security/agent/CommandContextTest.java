package security.agent;

import java.lang.reflect.Modifier;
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
 * Testing strategy: zero recorded actions, two distinct actions in execution order,
 * a repeated action, and an attempt to edit a returned snapshot or access the backing set.
 * Unknown and measured zero scores must reach the policy as different facts.
 */
class CommandContextTest {
    @TempDir Path project;

    @Test void actionStorageIsPrivateAndDecisionActionsAreImmutableSnapshots() throws Exception {
        var event = new ScanEvent(ScanEvent.Source.SCHEDULE, project, List.of(), Instant.EPOCH,
            new DependencyInventory(List.of(), List.of()), new DependencyGraph(Map.of(), Map.of(), List.of()),
            true, List.of(), null, null);
        var policy = Engine.parseRecovering("RULE \"idle\" WHEN affected == true THEN alert;");
        var empty = new CommandContext(event, policy, request -> event, null, false);
        assertEquals(List.of(), empty.execute(true).actions());

        var context = new CommandContext(event, policy, request -> event, null, false);
        new AgentCommand.Alert().execute(context);
        new AgentCommand.UrgentReview().execute(context);
        new AgentCommand.Alert().execute(context);
        var snapshot = context.execute(true).actions();
        new AgentCommand.ManualReview().execute(context);

        assertEquals(List.of("alert", "urgent_review"), snapshot);
        assertThrows(UnsupportedOperationException.class, () -> snapshot.add("forged"));
        assertTrue(Modifier.isPrivate(CommandContext.class.getDeclaredField("actions").getModifiers()),
            "Even another class in the agent package must go through a command to record an action");
    }

    @Test void missingScoresAreNotReportedAsMeasuredZero() throws Exception {
        var policy = Engine.parseRecovering(
            "RULE \"unknown\" WHEN cvss_known == false AND epss_known == false THEN manual_review;");
        for (Double score : new Double[] {null, 0.0}) {
            var dependency = new Dependency("npm", "demo", "1.0.0");
            var advisory = new Advisory("TEST-1", null, List.of(), score, score, null, null, List.of());
            var event = new ScanEvent(ScanEvent.Source.SCHEDULE, project, List.of(new Finding(dependency, advisory)),
                Instant.EPOCH, new DependencyInventory(List.of(dependency), List.of("package-lock.json")),
                new DependencyGraph(Map.of(), Map.of(), List.of()), true, List.of(), null, null);
            assertEquals(score == null ? List.of("manual_review") : List.of(),
                new CommandContext(event, policy, request -> event, null, false).execute(true).actions());
        }
    }
}
