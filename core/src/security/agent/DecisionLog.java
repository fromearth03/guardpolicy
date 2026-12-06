package security.agent;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import java.io.IOException;
import java.nio.file.*;
import java.util.ArrayList;
import java.util.List;
import security.model.Decision;

/**
 * Thread safety argument: synchronized appends serialize JSON publication and count changes.
 * The log file is created exclusively for this run. Readers always see a complete JSON snapshot.
 */
final class DecisionLog {
    private static final Gson JSON = new GsonBuilder().disableHtmlEscaping().setPrettyPrinting().create();
    private final Path path;
    private final List<Decision> decisions = new ArrayList<>();

    DecisionLog(Path path) throws IOException {
        this.path = path.toAbsolutePath().normalize();
        Files.createDirectories(this.path.getParent());
        Files.writeString(this.path, "[]\n", StandardOpenOption.CREATE_NEW);
    }

    synchronized void append(Decision decision) throws IOException {
        Path temporary = Files.createTempFile(path.getParent(), ".agent-events-", ".json");
        try {
            try (var writer = Files.newBufferedWriter(temporary)) {
                var output = JSON.newJsonWriter(writer);
                output.beginArray();
                for (Decision existing : decisions) JSON.toJson(existing, Decision.class, output);
                JSON.toJson(decision, Decision.class, output);
                output.endArray();
                writer.newLine();
            }
            Files.move(temporary, path, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            decisions.add(decision);
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    synchronized int size() { return decisions.size(); }
}
