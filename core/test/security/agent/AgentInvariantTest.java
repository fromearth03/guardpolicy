package security.agent;

import java.lang.reflect.Field;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import security.Engine;
import security.model.AdvisoryRegistry;
import security.model.DependencyGraph;
import security.model.DependencyInventory;
import security.model.ScanEvent;
import static org.junit.jupiter.api.Assertions.*;

/*
 * Testing strategy: legal initial state versus corrupted command status, relative worker
 * path and null log entry. For enqueue, check zero, one and two inputs, and distinguish
 * the worker's project from another project.
 */
class AgentInvariantTest {
    @TempDir Path project;
    private final Engine.ParseResult policy = Engine.parseRecovering("RULE \"log\" WHEN affected == true THEN alert;");

    @Test void commandContextDetectsCorruptStatusBeforeReturningASnapshot() throws Exception {
        var context = new CommandContext(observation(), policy, request -> observation(), null, false, null);
        assertTrue(context.promotedScan().isEmpty());
        field(CommandContext.class, "status").set(context, "unknown status");
        assertThrows(AssertionError.class, context::promotedScan);
    }

    @Test void workerDetectsAnInvalidProjectBeforeStopping() throws Exception {
        var worker = worker();
        field(ProjectAgentWorker.class, "project").set(worker, Path.of("relative"));
        assertThrows(AssertionError.class, worker::stop);
    }

    @Test void workerRejectsInvalidQueueInputsAndDrainsValidWork() throws Exception {
        var worker = worker();
        var request = new ScanRequest(project, ScanEvent.Source.SCHEDULE, null);
        var wrongProject = new ScanRequest(project.resolve("other"), ScanEvent.Source.SCHEDULE, null);
        assertAll(
            () -> assertThrows(IllegalArgumentException.class, () -> worker.enqueue(null, null)),
            () -> assertThrows(IllegalArgumentException.class, () -> worker.enqueue(request, observation())),
            () -> assertThrows(IllegalArgumentException.class, () -> worker.enqueue(wrongProject, null)));
        var requested = worker.enqueue(request, null);
        var observed = worker.enqueue(null, observation());
        worker.stop();
        worker.run();
        assertEquals("clean", requested.join().status());
        assertEquals("clean", observed.join().status());
    }

    @Test void decisionLogDetectsANullStoredDecisionBeforeCounting() throws Exception {
        var log = new DecisionLog(project.resolve("log.json"));
        assertEquals(0, log.size());
        ((List<?>) field(DecisionLog.class, "decisions").get(log)).add(null);
        assertThrows(AssertionError.class, log::size);
    }

    private ProjectAgentWorker worker() throws Exception {
        return new ProjectAgentWorker(project, new AdvisoryRegistry(), new DecisionLog(project.resolve("log.json")),
            policy, request -> observation(), null, false, null);
    }

    private ScanEvent observation() {
        return new ScanEvent(ScanEvent.Source.SCHEDULE, project, List.of(), Instant.EPOCH,
            new DependencyInventory(List.of(), List.of()), new DependencyGraph(Map.of(), Map.of(), List.of()),
            true, List.of(), null, null);
    }

    private static Field field(Class<?> owner, String name) throws Exception {
        Field field = owner.getDeclaredField(name);
        field.setAccessible(true);
        return field;
    }
}
