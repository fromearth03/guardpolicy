package security.agent;

import java.lang.reflect.Modifier;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import security.Engine;
import security.model.DependencyGraph;
import security.model.DependencyInventory;
import security.model.ScanEvent;
import static org.junit.jupiter.api.Assertions.*;

/*
 * Testing strategy: zero recorded actions, two distinct actions in execution order,
 * a repeated action, and an attempt to edit a returned snapshot or access the backing set.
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
}
