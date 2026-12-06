package security.agent;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import java.io.IOException;
import java.nio.file.*;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import security.model.Decision;

/**
 * AF: the list is the publication-ordered history of decisions from this run. The file
 * at path publishes that same sequence as a JSON array.
 * RI: the path is absolute and normalized and has a parent. Every decision is nonnull.
 * Safety from rep exposure: the list is private, entries are immutable, and callers get a count.
 * Thread safety argument: the monitor serializes appends, invariant checks and count reads.
 * The file is owned by this run and replaced atomically so readers see a complete snapshot.
 */
final class DecisionLog {
    private static final Gson JSON = new GsonBuilder().disableHtmlEscaping().setPrettyPrinting().create();
    private final Path path;
    private final List<Decision> decisions = new ArrayList<>();

    /**
     * Creates the log file containing an empty JSON array.
     * @param path new log location; its parent directories are created
     * @throws IOException if the file already exists or cannot be written
     * Postcondition: the file holds "[]".
     */
    DecisionLog(Path path) throws IOException {
        this.path = path.toAbsolutePath().normalize();
        Files.createDirectories(this.path.getParent());
        Files.writeString(this.path, "[]\n", StandardOpenOption.CREATE_NEW);
        synchronized (this) {
            assert checkRep();
        }
    }

    private boolean checkRep() {
        assert Thread.holdsLock(this);
        return path != null && path.isAbsolute() && path.equals(path.normalize())
            && path.getParent() != null && !decisions.contains(null);
    }

    /**
     * Publishes a decision by writing the full array to a temporary file and moving it over the log.
     * @param decision nonnull decision
     * @throws IOException if the write or the atomic move fails, in which case the decision is not counted
     * @throws NullPointerException if the decision is null
     * Postcondition: the file and the in-memory list both contain the decision.
     */
    synchronized void append(Decision decision) throws IOException {
        assert checkRep();
        try {
            Objects.requireNonNull(decision);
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
        } finally {
            assert checkRep();
        }
    }

    /**
     * Counts published decisions.
     * @return number of decisions in the log
     * Postcondition: the log is unchanged.
     */
    synchronized int size() {
        assert checkRep();
        int size = decisions.size();
        assert checkRep();
        return size;
    }
}
