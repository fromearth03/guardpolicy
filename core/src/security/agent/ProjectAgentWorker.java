package security.agent;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.*;
import security.Engine;
import security.model.*;

/**
 * Thread safety argument: one consumer owns project operations. Producers publish immutable
 * requests and observations through the thread-safe queue. Submission and shutdown synchronize
 * on the same monitor, and exposed project state manages its own lock.
 */
final class ProjectAgentWorker {
    private static final int MAX_QUEUED = 256;
    private final Path project;
    private final BlockingQueue<Work> queue = new ArrayBlockingQueue<>(MAX_QUEUED);
    private final ProjectSecurityState state;
    private final AdvisoryRegistry registry;
    private final DecisionLog log;
    private final Engine.ParseResult policy;
    private final AdvisorySource scanner;
    private final RemediationTool updater;
    private final boolean exposed;
    private boolean open = true;

    // Thread safety argument: immutable inputs are published with a thread-safe future.
    private record Work(ScanRequest request, ScanEvent observation, CompletableFuture<Decision> result) {
        private ScanEvent.Source source() { return request == null ? observation.source() : request.source(); }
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
     * Postcondition: the worker is open and has no queued work.
     */
    ProjectAgentWorker(Path project, AdvisoryRegistry registry, DecisionLog log, Engine.ParseResult policy,
                       AdvisorySource scanner, RemediationTool updater, boolean exposed) {
        this.project = project;
        this.registry = registry;
        this.log = log;
        this.policy = policy;
        this.scanner = scanner;
        this.updater = updater;
        this.exposed = exposed;
        state = new ProjectSecurityState(project);
    }

    /**
     * Offers one unit of work to the project queue. Exactly one of the arguments is null.
     * @param request scan to run, or null
     * @param observation completed scan to evaluate, or null
     * @return future completed after the decision is logged
     * @throws RejectedExecutionException if the worker is closed or the queue holds 256 items
     * Postcondition: the work is visible to the consumer thread.
     */
    synchronized CompletableFuture<Decision> enqueue(ScanRequest request, ScanEvent observation) {
        var result = new CompletableFuture<Decision>();
        if (!open || !queue.offer(new Work(request, observation, result)))
            throw new RejectedExecutionException("Project queue full or closed: " + project);
        return result.copy();
    }

    /**
     * Stops accepting work. The consumer drains the queue and then exits.
     * Postcondition: later calls to enqueue are rejected.
     */
    synchronized void stop() { open = false; }
    private synchronized boolean hasWork() { return open || !queue.isEmpty(); }
    /**
     * Exposes the thread-safe health state.
     * @return the project's security state
     * Postcondition: the worker is unchanged.
     */
    ProjectSecurityState state() { return state; }

    /**
     * Consumer loop: polls the queue every 200 ms, processes one item at a time and exits when closed and empty.
     * Precondition: called by exactly one thread. Postcondition: queued items left at exit complete exceptionally.
     */
    void run() {
        try {
            while (hasWork()) {
                Work work = queue.poll(200, TimeUnit.MILLISECONDS);
                if (work != null) {
                    try { process(work); }
                    catch (Error error) {
                        work.result().completeExceptionally(error);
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
        }
    }

    private void process(Work work) throws InterruptedException {
        Decision result;
        try {
            ScanEvent event = work.observation();
            if (event == null) {
                event = scanner.scan(work.request());
                CommandContext.requireMatchingScan(work.request(), event);
            }
            boolean current = state.record(event);
            if (current) registry.registerAll(event.findings().stream().map(Finding::advisory).toList());
            var commands = new CommandContext(event, policy, scanner, updater, exposed);
            result = commands.execute(current);
            commands.promotedScan().ifPresent(state::record);
        } catch (InterruptedException error) {
            work.result().completeExceptionally(error);
            throw error;
        } catch (IOException | RuntimeException error) {
            result = new Decision(project.toString(), work.source(), Instant.now().toString(), "failed",
                List.of(), List.of(), List.of(error.toString()), List.of(), null);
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
