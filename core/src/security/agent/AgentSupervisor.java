package security.agent;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Supplier;
import security.Engine;
import security.model.*;

/**
 * Dispatches scheduled and webhook work into the same queue for a project.
 * Thread safety argument: the registry and decision log synchronize their own state.
 * The worker map and configuration are immutable, submission/close share this monitor,
 * and only the scheduler touches its per-project outstanding markers except atomic completion.
 */
public final class AgentSupervisor implements AutoCloseable {
    private final Map<Path, ProjectAgentWorker> workers;
    private final AdvisoryRegistry registry = new AdvisoryRegistry();
    private final DecisionLog log;
    private final ExecutorService executor;
    private final ScheduledExecutorService timer;
    private final CompletableFuture<Void> failure = new CompletableFuture<>();
    private boolean closed;
    private boolean scheduled;

    /**
     * Starts one consumer per configured project.
     * @param projects nonempty distinct absolute normalized paths
     * @param policy parsed deployment policy
     * @param scanner concurrent advisory source
     * @param updater concurrent sandbox tool, or null for scan-only reporting
     * @param exposed whether each watched project is externally exposed
     * @param logFile unused location for this run's JSON decision log
     * @throws IOException if the log cannot be created
     * @throws IllegalArgumentException if projects are empty, duplicate or unnormalized
     * @throws NullPointerException if required input is null
     * Precondition: projects are nonempty, distinct, absolute and normalized; policy and scanner are nonnull; logFile is unused.
     * Postcondition: all workers can accept scans and scheduling is initially idle.
     */
    public AgentSupervisor(Collection<Path> projects, Engine.ParseResult policy, AdvisorySource scanner,
                           RemediationTool updater, boolean exposed, Path logFile) throws IOException {
        this(projects, policy, scanner, updater, exposed, logFile, null);
    }

    /**
     * Starts workers with optional live deployment commands.
     * @param projects nonempty distinct absolute normalized paths
     * @param policy parsed deployment policy
     * @param scanner concurrent advisory source
     * @param updater concurrent sandbox tool, or null for scan-only reporting
     * @param exposed whether each watched project is externally exposed
     * @param logFile unused path for this run's decision log
     * @param hook optional operator-owned live commands for sandbox projects
     * @throws IOException if the decision log cannot be created
     * Precondition: projects are nonempty, distinct, absolute and normalized; policy and scanner are nonnull; a hook requires an updater.
     * Postcondition: all workers can accept scans and scheduling is initially idle.
     */
    public AgentSupervisor(Collection<Path> projects, Engine.ParseResult policy, AdvisorySource scanner,
                           RemediationTool updater, boolean exposed, Path logFile, DeployHook hook) throws IOException {
        this(projects, constantPolicy(policy), scanner, updater, exposed, logFile, hook);
    }

    /**
     * Starts workers that resolve their policy on each scan.
     * @param projects nonempty distinct absolute normalized paths
     * @param policy thread-safe supplier of the current deployment policy
     * @param scanner concurrent advisory source
     * @param updater concurrent sandbox tool, or null for scan-only reporting
     * @param exposed whether each watched project is externally exposed
     * @param logFile unused path for this run's decision log
     * @param hook optional operator-owned live commands for sandbox projects
     * @throws IOException if the decision log cannot be created
     * Precondition: projects are nonempty, distinct, absolute and normalized; policy and scanner are nonnull; a hook requires an updater.
     * Postcondition: all workers can accept scans and scheduling is initially idle.
     */
    public AgentSupervisor(Collection<Path> projects, Supplier<Engine.ParseResult> policy, AdvisorySource scanner,
                           RemediationTool updater, boolean exposed, Path logFile, DeployHook hook) throws IOException {
        if (hook != null && updater == null) throw new IllegalArgumentException("Live hooks require a sandbox updater");
        var configured = List.copyOf(projects);
        if (configured.isEmpty() || new HashSet<>(configured).size() != configured.size()
                || configured.stream().anyMatch(path -> !path.isAbsolute() || !path.equals(path.normalize())))
            throw new IllegalArgumentException("Expected distinct absolute, normalized projects");
        Objects.requireNonNull(scanner);
        Objects.requireNonNull(policy);
        log = new DecisionLog(logFile);
        Map<Path, ProjectAgentWorker> byProject = new LinkedHashMap<>();
        for (Path project : configured)
            byProject.put(project, new ProjectAgentWorker(project, registry, log, policy, scanner, updater, exposed, hook, failure));
        workers = Collections.unmodifiableMap(byProject);
        executor = Executors.newFixedThreadPool(workers.size(), Thread.ofPlatform().name("guardpolicy-project-", 1).factory());
        timer = Executors.newSingleThreadScheduledExecutor(Thread.ofPlatform().name("guardpolicy-scheduler").factory());
        workers.values().forEach(worker -> executor.submit(worker::run));
    }

    private static Supplier<Engine.ParseResult> constantPolicy(Engine.ParseResult policy) {
        Objects.requireNonNull(policy);
        return () -> policy;
    }

    /**
     * Starts an immediate scan and schedules subsequent scans at a fixed interval.
     * @param interval positive whole-second period
     * @throws IllegalArgumentException if interval is invalid
     * @throws IllegalStateException if already started or closed
     * @throws NullPointerException if interval is null
     * Precondition: interval is nonnull and a positive whole number of seconds; scheduling has not started and the supervisor is open.
     * Postcondition: at most one timer-triggered scan per project is outstanding.
     */
    public synchronized void startSchedule(Duration interval) {
        startSchedule(interval, Duration.ZERO);
    }

    /**
     * Schedules periodic scans with a configurable first tick.
     * @param interval positive whole-second period
     * @param initialDelay nonnegative whole seconds before the first scheduled scan
     * @throws IllegalArgumentException if either duration is invalid
     * @throws IllegalStateException if already started or closed
     * Precondition: interval and initialDelay are nonnull whole seconds, interval is positive and initialDelay is nonnegative; scheduling has not started and the supervisor is open.
     * Postcondition: at most one timer-triggered scan per project is outstanding.
     */
    public synchronized void startSchedule(Duration interval, Duration initialDelay) {
        if (closed || scheduled) throw new IllegalStateException("Scheduling already started or closed");
        if (interval.isNegative() || interval.getSeconds() == 0 || interval.getNano() != 0)
            throw new IllegalArgumentException("Interval must be a positive whole number of seconds");
        if (initialDelay.isNegative() || initialDelay.getNano() != 0)
            throw new IllegalArgumentException("Initial scan delay must be a nonnegative whole number of seconds");
        Map<Path, AtomicBoolean> pending = new HashMap<>();
        workers.keySet().forEach(path -> pending.put(path, new AtomicBoolean()));
        timer.scheduleWithFixedDelay(() -> pending.forEach((project, outstanding) -> {
            if (outstanding.compareAndSet(false, true)) {
                try {
                    scanNow(project).whenComplete((decision, error) -> outstanding.set(false));
                } catch (RejectedExecutionException error) {
                    outstanding.set(false);
                    System.err.println("GuardPolicy skipped a scheduled scan: " + error.getMessage());
                }
            }
        }), initialDelay.getSeconds(), interval.getSeconds(), TimeUnit.SECONDS);
        scheduled = true;
    }

    /**
     * Requests a scan in the configured project's queue.
     * @param project watched normalized absolute path
     * @return completion after the decision is recorded
     * @throws IllegalArgumentException if the project is unconfigured
     * @throws RejectedExecutionException if the queue is full or closed
     * Precondition: project is configured and its queue is open with free space.
     * Postcondition: accepted requests are visible to the worker.
     */
    public synchronized CompletableFuture<Decision> scanNow(Path project) {
        return worker(project).enqueue(new ScanRequest(project, ScanEvent.Source.SCHEDULE, null), null);
    }

    /**
     * Submits an already verified delivery.
     * @param project watched normalized absolute path
     * @param alert verified advisory metadata
     * @return completion after the decision is written
     * @throws IllegalArgumentException if project is unconfigured or alert is missing
     * @throws RejectedExecutionException if the queue is full or closed
     * Precondition: project is configured, alert is nonnull, the caller has verified the alert, and the queue is open with free space.
     * Postcondition: accepted requests can wake an idle worker immediately.
     */
    public synchronized CompletableFuture<Decision> webhook(Path project, WebhookAlert alert) {
        return worker(project).enqueue(new ScanRequest(project, ScanEvent.Source.WEBHOOK, alert), null);
    }

    /**
     * Queues a source review after signature and workflow verification.
     * @param project watched normalized absolute path
     * @param run verified workflow run identity
     * @return completion after the source review is recorded
     * @throws RejectedExecutionException if the queue is full or closed
     */
    synchronized CompletableFuture<Decision> sourceReview(Path project, WorkflowRun run) {
        return worker(project).enqueue(new ScanRequest(project, ScanEvent.Source.SOURCE_REVIEW, null, run), null);
    }

    /**
     * Queues scanner telemetry obtained by an in-process caller.
     * @param observation nonnull scan for a watched project
     * @return completion after the decision is recorded
     * @throws IllegalArgumentException if the project is unconfigured
     * @throws RejectedExecutionException if the queue is full or closed
     * @throws NullPointerException if observation is null
     * Precondition: observation is nonnull, its project is configured, and the queue is open with free space.
     * Postcondition: accepted observations enter the same queue as scheduled and webhook scans.
     */
    public synchronized CompletableFuture<Decision> submit(ScanEvent observation) {
        return worker(observation.project()).enqueue(null, observation);
    }

    /**
     * Reads point-in-time health.
     * @param project watched normalized absolute path
     * @return last observed security health
     * @throws IllegalArgumentException if project is unconfigured
     * Precondition: project is configured.
     * Postcondition: worker state is unchanged.
     */
    public ProjectSecurityState.Health health(Path project) { return configuredWorker(project).health(); }

    /**
     * Returns the advisory evidence shared by all workers.
     * @return immutable shared advisory snapshot
     * Precondition: none.
     * Postcondition: the registry is unchanged.
     */
    public Map<String, Advisory> advisories() { return registry.snapshot(); }

    /**
     * Counts the decisions written to the log in this run.
     * @return count of decisions published in this run
     * Precondition: none.
     * Postcondition: the log is unchanged.
     */
    public int completed() { return log.size(); }

    /**
     * Reports a crash that stopped the scans of any project.
     * @return copy of a future that completes exceptionally with the Error that ended a worker
     * Precondition: none.
     * Postcondition: completing the returned future has no effect on the supervisor.
     */
    public CompletableFuture<Void> failure() { return failure.copy(); }

    private ProjectAgentWorker worker(Path project) {
        if (closed) throw new RejectedExecutionException("Supervisor closed");
        return configuredWorker(project);
    }

    private ProjectAgentWorker configuredWorker(Path project) {
        ProjectAgentWorker worker = workers.get(project);
        if (worker == null) throw new IllegalArgumentException("Unknown project: " + project);
        return worker;
    }

    /**
     * Stops new submissions and waits briefly for accepted work, then interrupts workers.
     * Precondition: none. Postcondition: scheduling has stopped and workers cannot accept additional work.
     */
    @Override public void close() {
        synchronized (this) {
            if (closed) return;
            closed = true;
            timer.shutdownNow();
            workers.values().forEach(ProjectAgentWorker::stop);
            executor.shutdown();
        }
        try {
            if (!executor.awaitTermination(5, TimeUnit.SECONDS)) {
                executor.shutdownNow();
                executor.awaitTermination(11, TimeUnit.SECONDS);
            }
        } catch (InterruptedException error) {
            executor.shutdownNow();
            Thread.currentThread().interrupt();
        }
    }
}
