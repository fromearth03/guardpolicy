package security;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.Supplier;
import security.agent.*;

/** Java entry point for scheduled and Dependabot-triggered GuardPolicy scans. */
public final class AgentMain {
    /** Exit status after a worker crash, so a service manager restarts the agent. */
    static final int CRASHED = 70;

    private AgentMain() { }

    /**
     * Runs the agent from the GuardPolicy repository root.
     * @param args nonnull run arguments including at least one --project path
     * Precondition: args is nonnull and the working directory is the GuardPolicy repository root.
     * Postcondition: a one-shot run records its decisions before exiting; a watch run waits for shutdown.
     */
    public static void main(String[] args) {
        try {
            int status = run(args);
            if (status != 0) System.exit(status);
        } catch (InterruptedException error) {
            Thread.currentThread().interrupt();
            System.exit(130);
        } catch (IllegalArgumentException | IOException | ExecutionException error) {
            System.err.println("GuardPolicy: " + error.getMessage());
            System.exit(2);
        }
    }

    private static int run(String[] args) throws IOException, ExecutionException, InterruptedException {
        if (args.length == 0 || args[0].equals("--help")) {
            System.out.println("Usage: security.AgentMain run --project DIR [--project DIR] "
                + "[--interval-seconds N] [--once] [--sandbox] [--exposed] [--policy FILE] [--log FILE] "
                + "[--webhook OWNER/REPO DIR] [--webhook-port N] [--webhook-bind ADDRESS] "
                + "[--webhook-secret-file FILE] [--deploy-hook FILE] [--delay-first-scan]");
            return args.length == 0 ? 2 : 0;
        }
        if (!args[0].equals("run")) throw new IllegalArgumentException("Expected the run command");
        var options = Options.parse(Arrays.asList(args).subList(1, args.length).iterator());
        Path root = Path.of("").toAbsolutePath();
        var defaultPolicy = Engine.parseRecovering(Files.readString(options.policy));
        Path policyOverride = Path.of(System.getenv().getOrDefault("GP_STATE_DIR", "data"),
            "config", "deployment.guard");
        Supplier<Engine.ParseResult> policy = () -> {
            try {
                var parsed = Engine.parseRecovering(Files.readString(policyOverride));
                if (!parsed.errors().isEmpty()) throw new IllegalArgumentException("Invalid custom deployment policy");
                return parsed;
            } catch (NoSuchFileException absent) {
                return defaultPolicy;
            } catch (IOException error) {
                throw new UncheckedIOException("Custom deployment policy could not be read", error);
            }
        };
        var deployHook = options.deployHook == null ? null : DeployHook.load(options.deployHook);
        var tools = new PythonTools(root, options.sandbox ? Set.copyOf(options.projects) : Set.of(), deployHook != null);
        Supplier<byte[]> secret = () -> webhookSecret(options.secretFile);
        if (!options.webhooks.isEmpty() && secret.get().length < 20)
            throw new IllegalArgumentException("Set a webhook secret using the secret file or environment");
        try (var supervisor = new AgentSupervisor(options.projects, policy, tools,
                 options.sandbox ? tools : null, options.exposed, options.log, deployHook);
             var webhook = options.webhooks.isEmpty() ? null
                 : new WebhookServer(options.bind, options.port, secret, options.webhooks, supervisor,
                     Integer.toString(options.port).equals(System.getenv("GP_POLICY_VALIDATOR_PORT")))) {
            System.out.println("Decision log " + options.log.toAbsolutePath());
            if (options.once) {
                var scans = options.projects.stream().map(supervisor::scanNow).toList();
                int exit = defaultPolicy.errors().isEmpty() ? 0 : 1;
                for (var scan : scans) {
                    var decision = scan.get();
                    System.out.println(decision.status() + " " + decision.project());
                    if (List.of("failed", "incomplete", "blocked", "rolled_back").contains(decision.status())) exit = 1;
                }
                return exit;
            }
            if (webhook != null)
                System.out.println("Webhook listening at http://" + options.bind + ":" + webhook.port() + "/webhook/github");
            var shutdown = new CompletableFuture<Void>();
            var hook = new Thread(() -> {
                if (webhook != null) webhook.close();
                supervisor.close();
                shutdown.complete(null);
            }, "guardpolicy-shutdown");
            Runtime.getRuntime().addShutdownHook(hook);
            try {
                var interval = Duration.ofSeconds(options.interval);
                supervisor.startSchedule(interval, options.delayFirstScan ? interval : Duration.ZERO);
                CompletableFuture.anyOf(shutdown, supervisor.failure()).get();
            } catch (ExecutionException crash) {
                System.err.println("GuardPolicy stopped because a project worker crashed: " + crash.getCause());
                return CRASHED;
            } finally {
                try { Runtime.getRuntime().removeShutdownHook(hook); }
                catch (IllegalStateException shuttingDown) { /* JVM shutdown has already started. */ }
            }
            return 0;
        }
    }

    private static byte[] webhookSecret(Path fallback) {
        Path override = Path.of(System.getenv().getOrDefault("GP_SECRETS_DIR", "/run/gp-secrets"), "webhook-secret");
        try {
            try {
                return Files.readString(override).getBytes(StandardCharsets.UTF_8);
            } catch (NoSuchFileException absent) {
                String legacy = fallback == null ? System.getenv().getOrDefault("GUARDPOLICY_WEBHOOK_SECRET", "")
                    : Files.readString(fallback).stripTrailing();
                byte[] value = legacy.getBytes(StandardCharsets.UTF_8);
                return value.length >= 32 ? value : new byte[0];
            }
        } catch (IOException error) {
            return new byte[0];
        }
    }

    private static final class Options {
        private final Set<Path> projects = new LinkedHashSet<>();
        private final Map<String, Path> webhooks = new HashMap<>();
        private Path policy = Path.of("core/deployment.guard");
        private Path log = Path.of("data", "agent-events-" + UUID.randomUUID() + ".json");
        private int interval = 300;
        private int port = 8766;
        private String bind = "127.0.0.1";
        private Path secretFile;
        private Path deployHook;
        private boolean delayFirstScan;
        private boolean once;
        private boolean sandbox;
        private boolean exposed;

        private static Options parse(Iterator<String> args) throws IOException {
            var result = new Options();
            while (args.hasNext()) {
                String flag = args.next();
                switch (flag) {
                    case "--project" -> {
                        if (!result.projects.add(directory(next(args, flag))))
                            throw new IllegalArgumentException("Duplicate project directory");
                    }
                    case "--policy" -> result.policy = Path.of(next(args, flag));
                    case "--log" -> result.log = Path.of(next(args, flag));
                    case "--interval-seconds" -> result.interval = Integer.parseInt(next(args, flag));
                    case "--webhook-port" -> result.port = Integer.parseInt(next(args, flag));
                    case "--webhook-bind" -> result.bind = next(args, flag);
                    case "--webhook-secret-file" -> result.secretFile = Path.of(next(args, flag));
                    case "--deploy-hook" -> result.deployHook = Path.of(next(args, flag));
                    case "--delay-first-scan" -> result.delayFirstScan = true;
                    case "--once" -> result.once = true;
                    case "--sandbox" -> result.sandbox = true;
                    case "--exposed" -> result.exposed = true;
                    case "--webhook" -> {
                        String repo = next(args, flag).toLowerCase(Locale.ROOT);
                        Path project = directory(next(args, flag));
                        if (!repo.matches("[a-z0-9_.-]+/[a-z0-9_.-]+") || result.webhooks.putIfAbsent(repo, project) != null)
                            throw new IllegalArgumentException("Expected a unique webhook repository as owner/name");
                    }
                    default -> throw new IllegalArgumentException("Unknown option " + flag);
                }
            }
            if (result.projects.isEmpty() || result.interval < 1 || result.port < 0 || result.port > 65535
                    || !result.projects.containsAll(result.webhooks.values()) || (result.once && !result.webhooks.isEmpty()))
                throw new IllegalArgumentException("Specify a project, positive interval and valid webhook mappings for watch mode");
            if (result.deployHook != null && (!result.sandbox || result.projects.size() != 1))
                throw new IllegalArgumentException("Live deployment requires exactly one opted-in sandbox project");
            return result;
        }

        private static String next(Iterator<String> args, String option) {
            if (!args.hasNext()) throw new IllegalArgumentException("Missing value for " + option);
            return args.next();
        }

        private static Path directory(String argument) throws IOException {
            Path path = Path.of(argument).toRealPath();
            if (!Files.isDirectory(path)) throw new IllegalArgumentException("Expected a directory " + argument);
            return path;
        }
    }
}
