package security.agent;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;
import java.io.IOException;
import java.nio.file.*;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import security.model.Decision;
import security.model.WorkflowRun;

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

    /**
     * Looks for a successful import in this log or a prior agent run in the same directory.
     * @param run workflow run identity
     * @return the recorded decision, or null if the run is new
     * @throws IOException if the history cannot be read
     */
    synchronized Decision imported(WorkflowRun run) throws IOException {
        for (Decision decision : decisions) {
            if (sameRun(decision, run)) return decision;
        }
        try (var logs = Files.newDirectoryStream(path.getParent(), "agent-events-*.json")) {
            for (Path file : logs) {
                if (file.equals(path) || !Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) continue;
                try (var reader = JSON.newJsonReader(Files.newBufferedReader(file))) {
                    reader.beginArray();
                    while (reader.hasNext()) {
                        JsonObject entry = JSON.fromJson(reader, JsonObject.class);
                        if (entry != null && entry.has("sourceReview")) {
                            Decision decision = JSON.fromJson(entry, Decision.class);
                            if (sameRun(decision, run)) return decision;
                        }
                    }
                    reader.endArray();
                } catch (NoSuchFileException removed) {
                    // Old reports may be removed while rotating the log directory.
                }
            }
        }
        return null;
    }

    private static boolean sameRun(Decision decision, WorkflowRun run) {
        if (decision == null || decision.sourceReview() == null || !"reviewed".equals(decision.status())) return false;
        var recorded = decision.sourceReview().run();
        return recorded.id() == run.id() && recorded.repository().equals(run.repository());
    }
}
