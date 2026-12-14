package security.agent;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.*;
import java.util.function.Supplier;
import security.Engine;
import security.model.*;

/**
 * AF: one project has security state and a FIFO of pending scans or completed observations.
 * Open workers accept requests. Each queued future represents one unpublished decision.
 * The crash future completes exceptionally if an Error ends the consumer.
 * RI: the project path is absolute and normalized, required collaborators are nonnull, and
 * each of at most 256 queued entries contains one input for this project and a result future.
 * Safety from rep exposure: inputs are immutable, callers receive copies of result futures,
 * and the worker exposes only the project's health value.
 * Thread safety argument: one consumer owns project operations. The queue publishes inputs to
 * the consumer and supplies locked snapshots. The worker monitor guards admission, shutdown
 * and invariant checks. Project state, the registry and the log synchronize their own data.
 */
final class ProjectAgentWorker {
    private static final int MAX_QUEUED = 256;
    private final Path project;
    private final BlockingQueue<Work> queue = new ArrayBlockingQueue<>(MAX_QUEUED);
    private final ProjectSecurityState state;
    private final AdvisoryRegistry registry;
    private final DecisionLog log;
    private final Supplier<Engine.ParseResult> policy;
    private final AdvisorySource scanner;
    private final RemediationTool updater;
    private final boolean exposed;
    private final DeployHook hook;
    private final CompletableFuture<Void> crash;
    private boolean open = true;

    // Thread safety argument: immutable inputs are published with a thread-safe future.
    private record Work(ScanRequest request, ScanEvent observation, CompletableFuture<Decision> result) {
        private ScanEvent.Source source() { return request == null ? observation.source() : request.source(); }

        private boolean isFor(Path project) {
            return request == null
                ? observation != null && project.equals(observation.project())
                : observation == null && project.equals(request.project());
        }
    }

    /**
     * Creates the worker for one project with an empty queue.
     * @param project absolute normalized project path
     * @param registry advisory registry shared by all workers
     * @param log decision log shared by all workers
     * @param policy compiled policy and diagnostics
     * @param scanner advisory source
     * @param updater sandbox tool, or null
     * @param exposed whether the project is externally exposed
     * @param hook optional live release commands
     * Postcondition: the worker is open and has no queued work.
     */
    ProjectAgentWorker(Path project, AdvisoryRegistry registry, DecisionLog log, Engine.ParseResult policy,
                       AdvisorySource scanner, RemediationTool updater, boolean exposed, DeployHook hook) {
        this(project, registry, log, () -> policy, scanner, updater, exposed, hook, new CompletableFuture<>());
        assert policy != null;
    }

    /**
     * Creates a worker that reads the active policy for each decision.
     * @param project absolute normalized project path
     * @param registry advisory registry shared by all workers
     * @param log decision log shared by all workers
     * @param policy thread-safe supplier of a parsed policy and diagnostics
     * @param scanner advisory source
     * @param updater sandbox tool, or null
     * @param exposed whether the project is externally exposed
     * @param hook optional live release commands
     * @param crash future shared with the supervisor, completed exceptionally if this worker crashes
     * Postcondition: the worker is open with an empty queue.
     */
    ProjectAgentWorker(Path project, AdvisoryRegistry registry, DecisionLog log, Supplier<Engine.ParseResult> policy,
                       AdvisorySource scanner, RemediationTool updater, boolean exposed, DeployHook hook,
                       CompletableFuture<Void> crash) {
        this.project = project;
        this.registry = registry;
        this.log = log;
        this.policy = policy;
        this.scanner = scanner;
        this.updater = updater;
        this.exposed = exposed;
        this.hook = hook;
        this.crash = crash;
        state = new ProjectSecurityState(project);
        synchronized (this) {
            assert checkRep();
        }
    }

    private boolean checkRep() {
        assert Thread.holdsLock(this);
        if (project == null || !project.isAbsolute() || !project.equals(project.normalize())
                || state == null || registry == null || log == null || policy == null || scanner == null
                || crash == null)
            return false;
        Work[] queued = queue.toArray(Work[]::new);
        for (Work work : queued) {
            if (work.result() == null || !work.isFor(project)) return false;
        }
        return queued.length <= MAX_QUEUED;
    }

    /**
     * Offers one unit of work to the project queue. Exactly one of the arguments is null.
     * @param request scan to run, or null
     * @param observation completed scan to evaluate, or null
     * @return future completed after the decision is logged
     * @throws RejectedExecutionException if the worker is closed or the queue holds 256 items
     * @throws IllegalArgumentException if the work has other than one input for this project
     * Precondition: the sole input belongs to this project.
     * Postcondition: the work is visible to the consumer thread.
     */
    synchronized CompletableFuture<Decision> enqueue(ScanRequest request, ScanEvent observation) {
        assert checkRep();
        try {
            var result = new CompletableFuture<Decision>();
            var work = new Work(request, observation, result);
            if (!work.isFor(project)) throw new IllegalArgumentException("Expected one input for " + project);
            if (!open || !queue.offer(work))
                throw new RejectedExecutionException("Project queue full or closed: " + project);
            return result.copy();
        } finally {
            assert checkRep();
        }
    }

    /**
     * Stops accepting work. The consumer drains the queue and then exits.
     * Postcondition: later calls to enqueue are rejected.
     */
    synchronized void stop() {
        assert checkRep();
        open = false;
        assert checkRep();
    }

    private synchronized boolean hasWork() { return open || !queue.isEmpty(); }

    /**
     * Reads the project's current health.
     * @return health as of the latest accepted observation
     * Precondition: the worker has been constructed.
     * Postcondition: the worker is unchanged.
     */
    synchronized ProjectSecurityState.Health health() {
        assert checkRep();
        var health = state.health();
        assert checkRep();
        return health;
    }

    /**
     * Consumer loop: polls the queue every 200 ms, processes one item at a time and exits when closed and empty.
     * Precondition: called by exactly one thread. Postcondition: queued items left at exit complete exceptionally.
     */
    void run() {
        synchronized (this) {
            assert checkRep();
        }
        try {
            while (hasWork()) {
                Work work = queue.poll(200, TimeUnit.MILLISECONDS);
                if (work != null) {
                    try { process(work); }
                    catch (Error error) {
                        reportCrash(work, error);
                        throw error;
                    }
                }
            }
        } catch (InterruptedException error) {
            Thread.currentThread().interrupt();
        } finally {
            stop();
            Work work;
            while ((work = queue.poll()) != null)
                work.result().completeExceptionally(new CancellationException("Worker stopped"));
            synchronized (this) {
                assert checkRep();
            }
        }
    }

    /**
     * Makes a crash visible before this worker exits. An Error can leave project state damaged, so the
     * worker never continues. The supervisor's owner restarts the program instead.
     * Postcondition: health is FAILED, the request and the shared crash future completed exceptionally.
     */
    private void reportCrash(Work work, Error error) {
        stop();
        state.fail();
        try {
            log.append(new Decision(project.toString(), work.source(), Instant.now().toString(), "failed",
                List.of(), List.of(), List.of("Worker crashed, scanning stopped until the agent restarts: " + error),
                List.of(), null));
        } catch (IOException | RuntimeException | Error ignored) {
            System.err.println("GuardPolicy could not record the worker crash");
        } finally {
            work.result().completeExceptionally(error);
            crash.completeExceptionally(error);
        }
    }

    private void process(Work work) throws InterruptedException {
        Decision result;
        try {
            ScanEvent event = work.observation();
            WorkflowRun run = work.request() != null ? work.request().run()
                : event.sourceReview() == null ? null : event.sourceReview().run();
            if (run != null) {
                var existing = log.imported(run);
                if (existing != null) {
                    work.result().complete(existing);
                    return;
                }
            }
            var activePolicy = policy.get();
            if (event == null) {
                event = scanner.scan(work.request());
                CommandContext.requireMatchingScan(work.request(), event);
            }
            boolean sourceReview = event.sourceReview() != null;
            boolean current = sourceReview || state.record(event);
            if (current && !sourceReview) registry.registerAll(event.findings().stream().map(Finding::advisory).toList());
            var commands = new CommandContext(event, activePolicy, scanner, updater, exposed, hook);
            result = commands.execute(current);
            commands.promotedScan().ifPresent(state::record);
            try { commands.publishLiveReport(result); }
            catch (IOException error) { System.err.println("GuardPolicy could not publish live release report: " + error); }
        } catch (InterruptedException error) {
            work.result().completeExceptionally(error);
            throw error;
        } catch (IOException | RuntimeException error) {
            var run = work.request() == null ? null : work.request().run();
            String detail = run == null ? error.toString() : "Workflow run " + run.id() + ": " + error;
            result = new Decision(project.toString(), work.source(), Instant.now().toString(), "failed",
                List.of(), List.of(), List.of(detail), List.of(), null);
        }
        try {
            log.append(result);
            work.result().complete(result);
        } catch (IOException | RuntimeException error) {
            work.result().completeExceptionally(error);
            System.err.println("GuardPolicy could not publish decision: " + error);
        }
    }
}
