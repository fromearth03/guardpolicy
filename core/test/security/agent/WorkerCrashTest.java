package security.agent;

import com.google.gson.JsonParser;
import java.nio.file.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import security.Engine;
import security.model.*;
import static org.junit.jupiter.api.Assertions.*;

/*
 * Testing strategy: partition the scanner outcome into ordinary failure (exception) and crash
 * (Error). Check the crash from a direct request and from the scheduler, the reported health,
 * the recorded decision, later submissions, the failure signal and an unaffected second project.
 */
class WorkerCrashTest {
    @TempDir Path temporary;

    @Test void crashReportsFailedHealthAndSignalsTheSupervisor() throws Exception {
        Path broken = temporary.resolve("broken");
        Path healthy = temporary.resolve("healthy");
        Path log = temporary.resolve("crash.json");
        var calls = new AtomicInteger();
        AdvisorySource scanner = request -> {
            if (request.project().equals(broken) && calls.incrementAndGet() == 2) throw new OutOfMemoryError("simulated");
            return clean(request);
        };
        try (var supervisor = new AgentSupervisor(List.of(broken, healthy), policy(), scanner, null, false, log)) {
            assertEquals("clean", supervisor.scanNow(broken).get(5, TimeUnit.SECONDS).status());
            assertFalse(supervisor.failure().isDone());

            var crash = assertThrows(ExecutionException.class,
                () -> supervisor.scanNow(broken).get(5, TimeUnit.SECONDS));
            assertInstanceOf(OutOfMemoryError.class, crash.getCause());

            var signal = assertThrows(ExecutionException.class, () -> supervisor.failure().get(5, TimeUnit.SECONDS));
            assertInstanceOf(OutOfMemoryError.class, signal.getCause());
            assertEquals(ProjectSecurityState.Health.FAILED, supervisor.health(broken));
            assertThrows(RejectedExecutionException.class, () -> supervisor.scanNow(broken));

            assertEquals("clean", supervisor.scanNow(healthy).get(5, TimeUnit.SECONDS).status());
            assertEquals(ProjectSecurityState.Health.CLEAN, supervisor.health(healthy));
            var recorded = JsonParser.parseString(Files.readString(log)).getAsJsonArray().get(1).getAsJsonObject();
            assertEquals("failed", recorded.get("status").getAsString());
            assertTrue(recorded.toString().contains("Worker crashed"), recorded::toString);
        }
    }

    @Test void scheduledCrashSignalsTheSupervisor() throws Exception {
        Path project = temporary.resolve("scheduled");
        AdvisorySource scanner = request -> { throw new AssertionError("broken invariant"); };
        try (var supervisor = new AgentSupervisor(List.of(project), policy(), scanner, null, false,
                temporary.resolve("scheduled.json"))) {
            supervisor.startSchedule(Duration.ofSeconds(1));
            var signal = assertThrows(ExecutionException.class, () -> supervisor.failure().get(5, TimeUnit.SECONDS));
            assertInstanceOf(AssertionError.class, signal.getCause());
            assertEquals(ProjectSecurityState.Health.FAILED, supervisor.health(project));
        }
    }

    @Test void ordinaryScanFailureDoesNotSignalACrash() throws Exception {
        Path project = temporary.resolve("ordinary");
        AdvisorySource scanner = request -> { throw new java.io.IOException("feed offline"); };
        try (var supervisor = new AgentSupervisor(List.of(project), policy(), scanner, null, false,
                temporary.resolve("ordinary.json"))) {
            assertEquals("failed", supervisor.scanNow(project).get(5, TimeUnit.SECONDS).status());
            assertFalse(supervisor.failure().isDone());
            assertEquals("failed", supervisor.scanNow(project).get(5, TimeUnit.SECONDS).status());
        }
    }

    @Test void callersCannotCompleteTheSharedFailureSignal() throws Exception {
        try (var supervisor = new AgentSupervisor(List.of(temporary.resolve("signal")), policy(),
                WorkerCrashTest::clean, null, false, temporary.resolve("signal.json"))) {
            supervisor.failure().complete(null);
            assertFalse(supervisor.failure().isDone());
        }
    }

    private static Engine.ParseResult policy() throws Exception {
        return Engine.parseRecovering(Files.readString(Path.of("core/deployment.guard")));
    }

    private static ScanEvent clean(ScanRequest request) {
        return new ScanEvent(request.source(), request.project(), List.of(), Instant.now(),
            new DependencyInventory(List.of(), List.of("package-lock.json")),
            new DependencyGraph(Map.of(), Map.of(), List.of()), true, List.of(), null, request.alert());
    }
}
