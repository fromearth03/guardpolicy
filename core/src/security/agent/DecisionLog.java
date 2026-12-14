package security.agent;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;
import java.io.IOException;
import java.nio.file.*;
import java.util.*;
import security.model.Decision;
import security.model.WorkflowRun;

/**
 * AF: the list holds the latest decisions from this run in publication order, and the file at
 * path publishes that same sequence as a JSON array. The archived count covers the earlier
 * decisions, which are in numbered files next to the path.
 * RI: the path is absolute and normalized and has a parent. Every decision is nonnull, the list
 * has at most MAX_DECISIONS entries, and the archived count is a multiple of that limit.
 * Safety from rep exposure: the list is private, entries are immutable, and callers get a count.
 * Thread safety argument: the monitor serializes appends, invariant checks and count reads.
 * The file is owned by this run and replaced atomically so readers see a complete snapshot.
 */
final class DecisionLog {
    private static final Gson JSON = new GsonBuilder().disableHtmlEscaping().setPrettyPrinting().create();
    /** Decisions kept in memory and in one file, which bounds the cost of each append. */
    static final int MAX_DECISIONS = 500;
    /** Newest log files kept in a directory. Files with source-review evidence are never removed. */
    static final int MAX_FILES = 100;
    private static final List<String> EVIDENCE = List.of("\"sourceReview\"", "\"promoted\"", "\"rolled_back\"");
    private static final String PATTERN = "agent-events-*.json";
    private final Path path;
    private final List<Decision> decisions = new ArrayList<>();
    private int archived;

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
            && path.getParent() != null && !decisions.contains(null)
            && decisions.size() <= MAX_DECISIONS && archived >= 0 && archived % MAX_DECISIONS == 0;
    }

    /**
     * Publishes a decision by writing the current list to a temporary file and moving it over the log.
     * A full log is first copied to a numbered archive, and the decision starts a new list.
     * @param decision nonnull decision
     * @throws IOException if the write or the atomic move fails, in which case the decision is not counted
     * @throws NullPointerException if the decision is null
     * Postcondition: the file and the in-memory list both end with the decision.
     */
    synchronized void append(Decision decision) throws IOException {
        assert checkRep();
        try {
            Objects.requireNonNull(decision);
            boolean full = decisions.size() == MAX_DECISIONS;
            Path archive = full ? archivePath() : null;
            try {
                if (full) Files.copy(path, archive);
                publish(full ? List.of() : decisions, decision);
            } catch (IOException | RuntimeException error) {
                if (full) Files.deleteIfExists(archive);
                throw error;
            }
            if (full) {
                decisions.clear();
                archived += MAX_DECISIONS;
            }
            decisions.add(decision);
            if (full) removeOldFiles();
        } finally {
            assert checkRep();
        }
    }

    private void publish(List<Decision> earlier, Decision decision) throws IOException {
        Path temporary = Files.createTempFile(path.getParent(), ".agent-events-", ".json");
        try {
            try (var writer = Files.newBufferedWriter(temporary)) {
                var output = JSON.newJsonWriter(writer);
                output.beginArray();
                for (Decision existing : earlier) JSON.toJson(existing, Decision.class, output);
                JSON.toJson(decision, Decision.class, output);
                output.endArray();
                writer.newLine();
            }
            Files.move(temporary, path, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    private Path archivePath() {
        String stem = path.getFileName().toString().replaceFirst("\\.json$", "");
        return path.resolveSibling(stem + "." + (archived / MAX_DECISIONS + 1) + ".json");
    }

    /** Keeps the newest log files and all release or source review evidence. Cleanup is optional work, so a failure leaves the files in place. */
    private void removeOldFiles() {
        record Log(Path file, long modified) { }
        try {
            var logs = new ArrayList<Log>();
            try (var files = Files.newDirectoryStream(path.getParent(), PATTERN)) {
                for (Path file : files) {
                    if (!file.equals(path) && Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS))
                        logs.add(new Log(file, Files.getLastModifiedTime(file).toMillis()));
                }
            }
            logs.sort(Comparator.comparingLong(Log::modified).reversed());
            for (Log old : logs.subList(Math.min(MAX_FILES, logs.size()), logs.size())) {
                String text = Files.readString(old.file());
                if (EVIDENCE.stream().noneMatch(text::contains)) Files.delete(old.file());
            }
        } catch (IOException | DirectoryIteratorException error) {
            System.err.println("GuardPolicy could not remove old decision logs: " + error);
        }
    }

    /**
     * Counts published decisions.
     * @return number of decisions published in this run, including archived ones
     * Postcondition: the log is unchanged.
     */
    synchronized int size() {
        assert checkRep();
        int size = archived + decisions.size();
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
        try (var logs = Files.newDirectoryStream(path.getParent(), PATTERN)) {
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
