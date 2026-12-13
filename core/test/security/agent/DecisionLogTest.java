package security.agent;

import com.google.gson.*;
import java.nio.file.*;
import java.nio.file.attribute.FileTime;
import java.util.*;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import security.model.*;
import static org.junit.jupiter.api.Assertions.*;

/*
 * Testing strategy: decision counts below, at and above the per-file limit, several rotations,
 * archive counts below and above the retention limit, and the source-review evidence exception.
 */
class DecisionLogTest {
    @TempDir Path directory;

    @Test void fullLogIsArchivedAndCountingContinues() throws Exception {
        Path path = directory.resolve("agent-events-run.json");
        var log = new DecisionLog(path);
        append(log, 0, DecisionLog.MAX_DECISIONS);
        assertEquals(1, files().size());
        assertEquals(DecisionLog.MAX_DECISIONS, read(path).size());

        append(log, DecisionLog.MAX_DECISIONS, 1);
        assertEquals(1, read(path).size());
        assertEquals(DecisionLog.MAX_DECISIONS + 1, log.size());
        Path archive = directory.resolve("agent-events-run.1.json");
        assertEquals(DecisionLog.MAX_DECISIONS, read(archive).size());

        append(log, DecisionLog.MAX_DECISIONS + 1, DecisionLog.MAX_DECISIONS);
        assertTrue(Files.exists(directory.resolve("agent-events-run.2.json")));
        assertEquals(2 * DecisionLog.MAX_DECISIONS + 1, log.size());
        assertEquals(List.of("note 0", "note " + DecisionLog.MAX_DECISIONS),
            List.of(note(read(archive).get(0)), note(read(directory.resolve("agent-events-run.2.json")).get(0))));
    }

    @Test void rotationKeepsANewestWindowAndAllEvidence() throws Exception {
        for (int index = 0; index < DecisionLog.MAX_FILES + 5; index++) {
            Path old = directory.resolve("agent-events-old" + index + ".json");
            Files.writeString(old, index == 0 ? "[{\"sourceReview\": {}}]"
                : index == 1 ? "[{\"status\": \"promoted\"}]" : "[]");
            Files.setLastModifiedTime(old, FileTime.fromMillis(1000L * (index + 1)));
        }
        Files.writeString(directory.resolve("unrelated.json"), "[]");
        var log = new DecisionLog(directory.resolve("agent-events-run.json"));
        append(log, 0, DecisionLog.MAX_DECISIONS + 1);
        var names = files();
        assertTrue(names.contains("agent-events-old0.json"), "Source review evidence must stay");
        assertTrue(names.contains("agent-events-old1.json"), "Deployment evidence must stay");
        assertFalse(names.contains("agent-events-old2.json"));
        assertTrue(names.contains("agent-events-old" + (DecisionLog.MAX_FILES + 4) + ".json"));
        assertTrue(names.contains("agent-events-run.json") && names.contains("agent-events-run.1.json"));
        assertTrue(names.contains("unrelated.json"));
        // The current log, the two kept logs and the unrelated file come on top of the window.
        assertEquals(DecisionLog.MAX_FILES + 4, names.size());
    }

    private static void append(DecisionLog log, int first, int count) throws Exception {
        for (int index : IntStream.range(first, first + count).toArray())
            log.append(new Decision("/project", ScanEvent.Source.SCHEDULE, "2026-12-13T00:00:00Z", "clean",
                List.of(), List.of(), List.of("note " + index), List.of(), null));
    }

    private static JsonArray read(Path path) throws Exception {
        return JsonParser.parseString(Files.readString(path)).getAsJsonArray();
    }

    private static String note(JsonElement decision) {
        return decision.getAsJsonObject().getAsJsonArray("suppressed").get(0).getAsString();
    }

    private Set<String> files() throws Exception {
        try (var paths = Files.list(directory)) {
            return new TreeSet<>(paths.map(path -> path.getFileName().toString()).toList());
        }
    }
}
