package security.agent;

import com.google.gson.Gson;
import java.io.IOException;
import java.nio.file.*;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import security.model.ScanEvent;
import static org.junit.jupiter.api.Assertions.*;

/*
 * Testing strategy: real ProcessBuilder scan without inventory, separate subprocess stderr,
 * baseline/candidate paths, lock contention, healthy commit, health failure and explicit rollback,
 * and EOF rollback when a tentative activation is abandoned.
 */
class PythonToolsTest {
    @TempDir Path temporary;
    private final PythonTools tools = new PythonTools(Path.of(""), Set.of());

    @Test void rawProcessBridgeReturnsIncompleteEvidenceWithoutInvokingPolicyCli() throws Exception {
        var result = tools.scan(new ScanRequest(temporary, ScanEvent.Source.SCHEDULE, null));
        assertFalse(result.complete());
        assertTrue(result.findings().isEmpty());
        assertTrue(result.diagnostics().stream().anyMatch(message -> message.contains("No resolved package")));
    }

    @Test void lockedPythonTransactionCommitsOnlyAfterHealthAndRejectsConcurrentSession() throws Exception {
        Path store = store(false);
        try (var release = tools.openRelease(store, "candidate", "baseline")) {
            assertEquals(store.resolve("versions/candidate/scan"), release.inventoryPath());
            assertThrows(IOException.class, () -> tools.openRelease(store, "candidate", "baseline"));
            assertTrue(release.test());
            assertTrue(release.preflight());
            release.activate();
            assertEquals("candidate", active(store));
            assertTrue(release.health());
            release.commit();
        }
        assertEquals("candidate", active(store));
        assertThrows(IOException.class, () -> tools.openRelease(store, "candidate", "baseline"));
    }

    @Test void failedHealthAndAbandonedPythonActivationRestoreBaseline() throws Exception {
        Path store = store(true);
        try (var release = tools.openRelease(store, "candidate", "baseline")) {
            assertTrue(release.test());
            assertTrue(release.preflight());
            release.activate();
            assertFalse(release.health());
            release.rollback();
        }
        assertEquals("baseline", active(store));

        try (var release = tools.openRelease(store, "candidate", "baseline")) {
            assertTrue(release.test());
            assertTrue(release.preflight());
            release.activate();
            assertEquals("candidate", active(store));
        }
        assertEquals("baseline", active(store));
    }

    private Path store(boolean failHealth) throws IOException {
        var store = temporary.resolve("store");
        Files.createDirectories(store.resolve("versions/baseline/scan"));
        Files.createDirectories(store.resolve("versions/candidate/scan"));
        Files.createSymbolicLink(store.resolve("active"), Path.of("versions", "baseline"));
        var command = List.of("python3", "-c", """
            import os
            import sys
            print('operator check', file=sys.stderr)
            sys.exit(int(os.environ['GUARDPOLICY_PHASE'] == 'active' and sys.argv[1] == 'true'))
            """, String.valueOf(failHealth));
        Files.writeString(store.resolve("checks.json"), new Gson().toJson(Map.of("test", command, "health", command)));
        return store;
    }

    private static String active(Path store) throws IOException {
        return store.resolve("active").toRealPath().getFileName().toString();
    }
}
