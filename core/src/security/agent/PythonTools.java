package security.agent;

import com.google.gson.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.time.DateTimeException;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import security.model.*;

/**
 * Runs the existing Python package adapters through machine-readable CLI operations.
 * Thread safety argument: configuration is immutable, each invocation owns its process and files,
 * and each release session belongs to one worker. Gson is safe to share across invocations.
 */
public final class PythonTools implements AdvisorySource, RemediationTool {
    private static final Gson JSON = new Gson();
    private final Path root;
    private final Set<Path> sandboxes;
    private final boolean live;

    /**
     * Configures the Python package location and watched release stores.
     * @param root repository directory containing agent/__main__.py
     * @param sandboxes normalized absolute opted-in sandbox paths
     * @throws NullPointerException if an input or sandbox path is null
     * Precondition: root, sandboxes and every sandbox path are nonnull; sandbox paths are absolute and normalized.
     * Postcondition: modifications to the input set cannot change the configuration.
     */
    public PythonTools(Path root, Set<Path> sandboxes) {
        this(root, sandboxes, false);
    }

    /**
     * Configures the bridge for a Java-controlled live deployment or the legacy sandbox.
     * @param root repository directory containing agent/__main__.py
     * @param sandboxes normalized absolute opted-in sandbox paths
     * @param live whether Java supplies release checks and publishes active scan reports
     * Precondition: root, sandboxes and every sandbox path are nonnull; sandbox paths are absolute and normalized.
     * Postcondition: modifications to the input set cannot change the configuration.
     */
    public PythonTools(Path root, Set<Path> sandboxes, boolean live) {
        this.root = Objects.requireNonNull(root).toAbsolutePath().normalize();
        this.sandboxes = Set.copyOf(sandboxes);
        this.live = live;
    }

    /** {@inheritDoc} */
    @Override public ScanEvent scan(ScanRequest request) throws IOException, InterruptedException {
        if (request.run() != null) return importSourceReview(request);
        List<String> args = new ArrayList<>(List.of("scan", request.project().toString(), "--raw-json"));
        if (sandboxes.contains(request.project())) args.add("--sandbox");
        if (live) args.add("--publish-live-report");
        try {
            JsonObject data = invoke(null, 300, args);
            return readScan(request, data);
        } catch (IllegalArgumentException | IllegalStateException | NullPointerException
                 | DateTimeException | JsonParseException error) {
            throw new IOException("Invalid Python scan response: " + error.getMessage(), error);
        }
    }

    private ScanEvent importSourceReview(ScanRequest request) throws IOException, InterruptedException {
        var run = request.run();
        var reply = invokeModule("agent.source_workflow", null, 30,
            List.of(run.repository(), Long.toString(run.id()), run.commit()));
        if (reply.has("error")) throw new IOException(reply.get("error").getAsString());
        var review = new SourceReview(run, reply.getAsJsonObject("report"));
        return new ScanEvent(request.source(), request.project(), List.of(), Instant.now(),
            new DependencyInventory(List.of(), List.of()), new DependencyGraph(Map.of(), Map.of(), List.of()),
            true, List.of(), null, null, review);
    }

    /** {@inheritDoc} */
    @Override public ReleaseTransaction stage(ScanEvent baseline, Set<Dependency> approvedPackages)
            throws IOException, InterruptedException {
        Path project = baseline.project();
        if (!sandboxes.contains(project) || baseline.activeRelease() == null || !baseline.complete())
            throw new IOException("Remediation requires an opted-in sandbox and a complete baseline");
        var dependencies = new ArrayList<Dependency>();
        baseline.inventory().versions().forEach((key, versions) -> versions.forEach(version ->
            dependencies.add(new Dependency(key.ecosystem(), key.name(), version))));
        var findings = baseline.findings().stream().map(finding -> Map.of(
            "ecosystem", finding.dependency().ecosystem(), "package", finding.dependency().name(),
            "version", finding.dependency().version(), "id", finding.advisory().id(),
            "fixed_versions", finding.advisory().fixedVersions(), "policy",
            Map.of("actions", approvedPackages.contains(finding.dependency()) ? List.of("stage_patch") : List.of())
        )).toList();
        String input = JSON.toJson(Map.of("status", "findings", "findings", findings,
            "inventory", Map.of("dependencies", dependencies)));
        var args = new ArrayList<>(List.of("stage-update", project.toString(), baseline.activeRelease()));
        if (live) args.add("--allow-major-upgrade");
        JsonObject staged = invoke(input, 1800, args);
        var skipped = strings(staged, "skipped");
        String candidate = nullable(staged, "candidate", String.class);
        if (candidate == null) throw new NoUpdateException(skipped);
        var release = openRelease(project, candidate, baseline.activeRelease());
        ((PythonRelease) release).skipped = List.copyOf(skipped);
        return release;
    }

    /**
     * Starts the Python release-session process and reads its first acknowledgement.
     * @param project sandbox path
     * @param candidate staged release name
     * @param baseline active release name
     * @return open session; the caller must close it
     * @throws IOException if the process fails to start or answer
     * @throws InterruptedException on cancellation
     * Postcondition: on failure the process has been closed.
     */
    ReleaseTransaction openRelease(Path project, String candidate, String baseline)
            throws IOException, InterruptedException {
        var args = new ArrayList<>(List.of("release-session", project.toString(), candidate, baseline));
        if (live) args.add("--external-checks");
        return startRelease(args, candidate).orElseThrow(() -> new IOException("Missing staged release"));
    }

    /** {@inheritDoc} */
    @Override public Optional<ReleaseTransaction> resumeReview(ScanEvent baseline)
            throws IOException, InterruptedException {
        if (!live || !sandboxes.contains(baseline.project()) || baseline.activeRelease() == null)
            return Optional.empty();
        return startRelease(List.of("review-session", baseline.project().toString(), baseline.activeRelease()), null);
    }

    private Optional<ReleaseTransaction> startRelease(List<String> args, String candidate)
            throws IOException, InterruptedException {
        var session = new PythonRelease(builder(args).start(), candidate);
        try {
            var ready = session.response(PythonRelease.OPERATION_TIMEOUT_SECONDS);
            if (candidate == null && !ready.has("candidate")) {
                session.close();
                return Optional.empty();
            }
            if (candidate == null) session.candidate = ready.get("candidate").getAsString();
            session.inventory = Path.of(ready.get("project").getAsString());
            session.majorUpgrade = ready.get("major_upgrade").getAsBoolean();
            session.llmAvailable = ready.get("llm_available").getAsBoolean();
            if (ready.has("llm_request_budget_seconds"))
                session.llmRequestBudgetSeconds = ready.get("llm_request_budget_seconds").getAsLong();
            session.readLlmEvidence(ready);
            session.llmReview = nullable(ready, "llm_review", Decision.SourceFix.class);
            if (candidate == null && session.llmReview == null) throw new IOException("Missing LLM review result");
            return Optional.of(session);
        } catch (IOException | InterruptedException | RuntimeException error) {
            try { session.close(); } catch (IOException closeError) { error.addSuppressed(closeError); }
            throw error;
        }
    }

    private static ScanEvent readScan(ScanRequest request, JsonObject data) {
        var inventoryData = data.getAsJsonObject("inventory");
        var inventory = new DependencyInventory(
            list(inventoryData, "dependencies", Dependency.class), strings(inventoryData, "manifests"));
        List<Finding> findings = new ArrayList<>();
        for (JsonElement element : data.getAsJsonArray("findings")) {
            JsonObject value = element.getAsJsonObject();
            var dependency = new Dependency(value.get("ecosystem").getAsString(),
                value.get("package").getAsString(), value.get("version").getAsString());
            var advisory = new Advisory(value.get("id").getAsString(), nullable(value, "cve", String.class),
                strings(value, "aliases"), nullable(value, "cvss", Double.class), nullable(value, "epss", Double.class),
                nullable(value, "kev", Boolean.class), nullable(value, "public_exploit", Boolean.class),
                strings(value, "fixed_versions"));
            findings.add(new Finding(dependency, advisory));
        }
        var graphData = data.getAsJsonObject("graph");
        Map<String, Dependency> nodes = new HashMap<>();
        graphData.getAsJsonObject("nodes").asMap().forEach((key, value) ->
            nodes.put(key, JSON.fromJson(value, Dependency.class)));
        Map<String, List<String>> edges = new HashMap<>();
        var edgeData = graphData.getAsJsonObject("edges");
        edgeData.keySet().forEach(key -> edges.put(key, strings(edgeData, key)));
        List<String> diagnostics = new ArrayList<>(strings(inventoryData, "warnings"));
        diagnostics.addAll(strings(data, "enrichment_errors"));
        if (data.has("scan_error")) diagnostics.add(data.get("scan_error").getAsString());
        boolean complete = switch (data.get("status").getAsString()) {
            case "clean", "findings" -> true;
            case "incomplete" -> false;
            default -> throw new IllegalArgumentException("Unknown scan status");
        };
        return new ScanEvent(request.source(), request.project(), findings,
            Instant.parse(data.get("timestamp").getAsString()), inventory,
            new DependencyGraph(nodes, edges, strings(graphData, "roots")),
            complete, diagnostics,
            nullable(data, "active_release", String.class), request.alert());
    }

    private static List<String> strings(JsonObject data, String key) {
        return list(data, key, String.class);
    }

    private static <T> List<T> list(JsonObject data, String key, Class<T> type) {
        List<T> values = new ArrayList<>();
        for (JsonElement item : data.getAsJsonArray(key)) values.add(JSON.fromJson(item, type));
        return values;
    }

    private static <T> T nullable(JsonObject data, String key, Class<T> type) {
        return JSON.fromJson(data.get(key), type);
    }

    private ProcessBuilder builder(List<String> args) {
        return builder("agent", args);
    }

    private ProcessBuilder builder(String module, List<String> args) {
        List<String> command = new ArrayList<>(List.of("python3", "-m", module));
        command.addAll(args);
        var builder = new ProcessBuilder(command).directory(root.toFile())
            .redirectError(ProcessBuilder.Redirect.INHERIT);
        builder.environment().remove("GUARDPOLICY_WEBHOOK_SECRET");
        if (live) builder.environment().put("JAVA_TOOL_OPTIONS",
            "-Xms8m -Xmx32m -XX:+UseSerialGC -XX:ActiveProcessorCount=1 -XX:ReservedCodeCacheSize=16m");
        return builder;
    }

    private JsonObject invoke(String input, int timeoutSeconds, List<String> args)
            throws IOException, InterruptedException {
        return invokeModule("agent", input, timeoutSeconds, args);
    }

    private JsonObject invokeModule(String module, String input, int timeoutSeconds, List<String> args)
            throws IOException, InterruptedException {
        Path output = Files.createTempFile("guardpolicy-python-", ".json");
        Path stdin = null;
        Process process = null;
        try {
            var command = builder(module, args).redirectOutput(output.toFile());
            if (input != null) {
                stdin = Files.createTempFile("guardpolicy-input-", ".json");
                Files.writeString(stdin, input, StandardCharsets.UTF_8);
                command.redirectInput(stdin.toFile());
            }
            process = command.start();
            process.getOutputStream().close();
            if (!process.waitFor(timeoutSeconds, TimeUnit.SECONDS))
                throw new IOException("Python " + args.getFirst() + " timed out");
            if (process.exitValue() != 0)
                throw new IOException("Python " + args.getFirst() + " exited with status " + process.exitValue());
            try (var reader = Files.newBufferedReader(output)) {
                JsonObject reply = JSON.fromJson(reader, JsonObject.class);
                if (reply == null) throw new IOException("Python " + args.getFirst() + " returned no JSON");
                return reply;
            }
        } finally {
            if (process != null && process.isAlive()) {
                process.descendants().forEach(ProcessHandle::destroyForcibly);
                process.destroyForcibly();
            }
            Files.deleteIfExists(output);
            if (stdin != null) Files.deleteIfExists(stdin);
        }
    }

    /** Thread safety argument: the owning worker controls the protocol, with one reader at a time. */
    private static final class PythonRelease implements ReleaseTransaction {
        private static final long OPERATION_TIMEOUT_SECONDS = 315;
        private final Process process;
        private final BufferedReader reader;
        private final BufferedWriter writer;
        private String candidate;
        private Path inventory;
        private boolean majorUpgrade;
        private boolean llmAvailable;
        private long llmRequestBudgetSeconds;
        private String llmUnavailableReason;
        private List<Decision.LlmAttempt> llmAttempts = List.of();
        private Decision.SourceFix llmReview;
        private List<String> skipped = List.of();

        private PythonRelease(Process process, String candidate) {
            this.process = process;
            this.candidate = candidate;
            reader = process.inputReader(StandardCharsets.UTF_8);
            writer = process.outputWriter(StandardCharsets.UTF_8);
        }

        private JsonObject response(long timeoutSeconds) throws IOException, InterruptedException {
            var read = new FutureTask<>(reader::readLine);
            Thread.startVirtualThread(read);
            try {
                String line = read.get(timeoutSeconds, TimeUnit.SECONDS);
                if (line == null) throw new EOFException("Python release session ended before acknowledging operation");
                return JsonParser.parseString(line).getAsJsonObject();
            } catch (ExecutionException | TimeoutException | JsonParseException error) {
                throw new IOException("Python release response failed", error);
            } finally {
                read.cancel(true);
            }
        }

        private JsonObject request(String command, long timeoutSeconds) throws IOException, InterruptedException {
            writer.write(command);
            writer.newLine();
            writer.flush();
            return response(timeoutSeconds);
        }

        private boolean run(String command) throws IOException, InterruptedException {
            return request(command, OPERATION_TIMEOUT_SECONDS).get("ok").getAsBoolean();
        }

        private void require(String command) throws IOException, InterruptedException {
            if (!run(command)) throw new IOException("Release operation failed: " + command);
        }

        /** {@inheritDoc} */
        @Override public String candidateName() { return candidate; }
        /** {@inheritDoc} */
        @Override public Path inventoryPath() { return inventory; }
        /** {@inheritDoc} */
        @Override public List<String> skipped() { return skipped; }
        /** {@inheritDoc} */
        @Override public boolean majorUpgrade() { return majorUpgrade; }
        /** {@inheritDoc} */
        @Override public boolean llmAvailable() { return llmAvailable; }
        /** {@inheritDoc} */
        @Override public String llmUnavailableReason() { return llmUnavailableReason; }
        /** {@inheritDoc} */
        @Override public List<Decision.LlmAttempt> llmAttempts() { return llmAttempts; }
        /** {@inheritDoc} */
        @Override public Decision.SourceFix llmReview() { return llmReview; }

        private void readLlmEvidence(JsonObject response) {
            llmUnavailableReason = nullable(response, "llm_unavailable_reason", String.class);
            if (response.has("llm_attempts"))
                llmAttempts = List.copyOf(list(response, "llm_attempts", Decision.LlmAttempt.class));
        }

        /** {@inheritDoc} */
        @Override public Optional<LlmPatch> llmRepair(String testOutput) throws IOException, InterruptedException {
            var response = request(JSON.toJson(Map.of("operation", "llm_repair", "test_output", testOutput)),
                llmRequestBudgetSeconds + OPERATION_TIMEOUT_SECONDS);
            readLlmEvidence(response);
            var proposal = response.get("patch");
            if (proposal == null || proposal.isJsonNull()) return Optional.empty();
            try {
                var data = proposal.getAsJsonObject();
                var files = new HashMap<String, String>();
                data.getAsJsonObject("files").asMap().forEach((path, value) -> files.put(path, value.getAsString()));
                return Optional.of(new LlmPatch(data.get("package").getAsString(), data.get("from").getAsString(),
                    data.get("to").getAsString(), data.get("model").getAsString(), files, false, testOutput));
            } catch (IllegalArgumentException | IllegalStateException | NullPointerException error) {
                throw new IOException("Invalid LLM repair response");
            }
        }
        /** {@inheritDoc} */
        @Override public void llmResult(boolean testsPassed) throws IOException, InterruptedException {
            readLlmEvidence(request(JSON.toJson(Map.of("operation", "llm_result", "tests_passed", testsPassed)),
                OPERATION_TIMEOUT_SECONDS));
        }
        /** {@inheritDoc} */
        @Override public boolean test() throws IOException, InterruptedException { return run("test"); }
        /** {@inheritDoc} */
        @Override public boolean preflight() throws IOException, InterruptedException { return run("preflight"); }
        /** {@inheritDoc} */
        @Override public void activate() throws IOException, InterruptedException { require("activate"); }
        /** {@inheritDoc} */
        @Override public boolean health() throws IOException, InterruptedException { return run("health"); }
        /** {@inheritDoc} */
        @Override public void commit() throws IOException, InterruptedException { require("commit"); }
        /** {@inheritDoc} */
        @Override public void rollback() throws IOException, InterruptedException { require("rollback"); }

        /** {@inheritDoc} */
        @Override public void close() throws IOException {
            boolean interrupted = Thread.interrupted();
            try {
                if (interrupted) process.descendants().forEach(ProcessHandle::destroy);
                try {
                    writer.close();
                } catch (IOException error) {
                    if (process.isAlive()) throw error;
                } finally {
                    try {
                        if (!process.waitFor(5, TimeUnit.SECONDS)) {
                            process.descendants().forEach(ProcessHandle::destroyForcibly);
                            if (!process.waitFor(5, TimeUnit.SECONDS))
                                throw new IOException("Python release session did not confirm shutdown");
                        }
                    } finally {
                        if (!process.isAlive()) reader.close();
                    }
                }
                if (process.exitValue() != 0) throw new IOException("Python release session failed");
            } catch (InterruptedException error) {
                interrupted = true;
                process.descendants().forEach(ProcessHandle::destroy);
                throw new IOException("Interrupted while closing release session", error);
            } finally {
                if (interrupted) Thread.currentThread().interrupt();
            }
        }
    }
}
