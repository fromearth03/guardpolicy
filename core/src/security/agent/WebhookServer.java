package security.agent;

import com.google.gson.*;
import com.sun.net.httpserver.*;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.Supplier;
import java.util.regex.Pattern;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import security.PolicyCli;
import security.model.WebhookAlert;
import security.model.WorkflowRun;

/**
 * GitHub webhook transport. Thread safety argument: configuration is immutable,
 * a new Mac is used per request, and delivery deduplication and enqueue are synchronized.
 */
public final class WebhookServer implements AutoCloseable {
    private static final int MAX_BODY = 1024 * 1024;
    private static final int DEDUP_LIMIT = 4096;
    private static final String SOURCE_WORKFLOW = "GuardPolicy LineVul";
    private static final Pattern DELIVERY = Pattern.compile("[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}");
    private static final Pattern ADVISORY = Pattern.compile("CVE-[0-9]{4}-[0-9]{4,}|GHSA-[a-z0-9]{4}(?:-[a-z0-9]{4}){2}");
    private static final Map<String, String> ECOSYSTEMS = Map.ofEntries(
        Map.entry("npm", "npm"), Map.entry("pip", "PyPI"), Map.entry("go", "Go"), Map.entry("gomod", "Go"),
        Map.entry("rust", "crates.io"), Map.entry("cargo", "crates.io"), Map.entry("maven", "Maven"),
        Map.entry("nuget", "NuGet"), Map.entry("composer", "Packagist"), Map.entry("rubygems", "RubyGems"),
        Map.entry("bundler", "RubyGems"));

    private final HttpServer server;
    private final ExecutorService threads = Executors.newFixedThreadPool(2);
    private final Dispatcher dispatcher;

    /**
     * Binds a loopback listener for repository-scoped Dependabot events.
     * @param port valid TCP port, or zero for a transient port
     * @param secret shared secret of at least 32 bytes
     * @param repositories lowercase repository names mapped to watched paths
     * @param supervisor running agent supervisor
     * @throws IOException if the socket cannot be bound
     * @throws IllegalArgumentException if the secret is too short or no repositories are configured
     * @throws NullPointerException if a required argument is null
     * Precondition: port is zero or a valid free port, secret has at least 32 bytes, repositories are nonempty and supervisor is running.
     * Postcondition: signature-verified deliveries may enqueue scans.
     */
    public WebhookServer(int port, byte[] secret, Map<String, Path> repositories, AgentSupervisor supervisor)
            throws IOException {
        this("127.0.0.1", port, secret, repositories, supervisor);
    }

    /**
     * Binds the listener on the operator's selected interface.
     * @param address local bind address
     * @param port valid TCP port, or zero for a transient port
     * @param secret shared secret of at least 32 bytes
     * @param repositories lowercase repository names mapped to watched paths
     * @param supervisor running agent supervisor
     * @throws IOException if the socket cannot be bound
     * @throws IllegalArgumentException if the secret is too short or no repositories are configured
     * Precondition: address is local, port is zero or a valid free port, secret has at least 32 bytes, repositories are nonempty and supervisor is running.
     * Postcondition: signature-verified deliveries may enqueue scans.
     */
    public WebhookServer(String address, int port, byte[] secret, Map<String, Path> repositories,
                         AgentSupervisor supervisor) throws IOException {
        dispatcher = new Dispatcher(secret, repositories, supervisor);
        server = start(address, port, false);
    }

    /**
     * Binds a listener that reads the current signing secret on each delivery.
     * @param address local bind address
     * @param port valid TCP port, or zero for a transient port
     * @param secret supplier of a secret with at least 20 bytes, or an empty array when unavailable
     * @param repositories lowercase repository names mapped to watched paths
     * @param supervisor running agent supervisor
     * @param policyValidation whether to expose policy validation to loopback in the same container
     * @throws IOException if the socket cannot be bound
     * Precondition: address is local, port is zero or a valid free port, secret and repositories are nonnull and supervisor is running.
     * Postcondition: deliveries require a signature with the current secret.
     */
    public WebhookServer(String address, int port, Supplier<byte[]> secret, Map<String, Path> repositories,
                         AgentSupervisor supervisor, boolean policyValidation) throws IOException {
        dispatcher = new Dispatcher(secret, repositories, supervisor);
        server = start(address, port, policyValidation);
    }

    private HttpServer start(String address, int port, boolean policyValidation) throws IOException {
        var listener = HttpServer.create(new InetSocketAddress(address, port), 16);
        listener.createContext("/webhook/github", this::receive);
        if (policyValidation) listener.createContext("/internal/policy/validate", WebhookServer::validatePolicy);
        listener.setExecutor(threads);
        listener.start();
        return listener;
    }

    private static void validatePolicy(HttpExchange exchange) throws IOException {
        try (exchange) {
            if (!exchange.getRemoteAddress().getAddress().isLoopbackAddress()
                    || !exchange.getRequestURI().getPath().equals("/internal/policy/validate")) {
                exchange.sendResponseHeaders(404, -1);
                return;
            }
            if (!exchange.getRequestMethod().equals("POST")) {
                exchange.sendResponseHeaders(405, -1);
                return;
            }
            byte[] result;
            try {
                result = PolicyCli.validate(exchange.getRequestBody()).getBytes(StandardCharsets.UTF_8);
            } catch (IllegalArgumentException error) {
                exchange.sendResponseHeaders(413, -1);
                return;
            }
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, result.length);
            exchange.getResponseBody().write(result);
        }
    }

    /**
     * Returns the port the listener is bound to.
     * @return bound TCP port
     * Precondition: none.
     * Postcondition: the server state is unchanged.
     */
    public int port() { return server.getAddress().getPort(); }

    private void receive(HttpExchange exchange) throws IOException {
        try (exchange) {
            int status = 404;
            if (exchange.getRequestURI().getPath().equals("/webhook/github")) {
                status = 405;
                if (exchange.getRequestMethod().equals("POST")) {
                    byte[] body = exchange.getRequestBody().readNBytes(MAX_BODY + 1);
                    Headers headers = exchange.getRequestHeaders();
                    status = accept(body, headers.getFirst("X-Hub-Signature-256"),
                        headers.getFirst("X-GitHub-Event"), headers.getFirst("X-GitHub-Delivery"));
                }
            }
            exchange.sendResponseHeaders(status, -1);
        }
    }

    /**
     * Validates one delivery and queues a scan for the mapped project.
     * @param body raw request body
     * @param signature X-Hub-Signature-256 header, or null
     * @param event X-GitHub-Event header, or null
     * @param delivery X-GitHub-Delivery header, or null
     * @return HTTP status: 202 queued, 204 ignored or duplicate, 400 malformed, 403 bad signature or unknown repository,
     *         413 bad size, 503 queue full or closed
     * Postcondition: recent delivery IDs, body digests and repository alert events queue at most one scan each.
     */
    int accept(byte[] body, String signature, String event, String delivery) {
        return dispatcher.accept(body, signature, event, delivery);
    }

    /** Validates deliveries and serializes deduplication with queue admission. */
    static final class Dispatcher {
        private final Supplier<byte[]> secret;
        private final Map<String, Path> repositories;
        private final AgentSupervisor supervisor;
        private final LinkedHashMap<String, Receipt> deliveries = new LinkedHashMap<>();
        private final Set<String> digests = new HashSet<>();
        private final Set<AlertEvent> alertEvents = new HashSet<>();
        private final Set<RunKey> pendingRuns = new HashSet<>();
        private final LinkedHashSet<RunKey> completedRuns = new LinkedHashSet<>();

        private record AlertEvent(String repository, long number, String action, String updatedAt) {}
        private record Receipt(String digest, AlertEvent alertEvent) {}
        private record RunKey(String repository, long id) {}

        /**
         * Configures delivery validation and dispatch to the watched projects.
         * @param secret nonnull shared secret of at least 32 bytes
         * @param repositories nonempty mapping of lowercase repository names to watched paths
         * @param supervisor nonnull agent supervisor
         * @throws IllegalArgumentException if the secret is too short or the mapping is empty
         * @throws NullPointerException if a required argument is null
         * Postcondition: later edits to the inputs cannot affect validation.
         */
        Dispatcher(byte[] secret, Map<String, Path> repositories, AgentSupervisor supervisor) {
            this(fixedSecret(secret), repositories, supervisor);
        }

        private Dispatcher(Supplier<byte[]> secret, Map<String, Path> repositories, AgentSupervisor supervisor) {
            if (repositories.isEmpty()) throw new IllegalArgumentException("Webhooks require a repository mapping");
            this.secret = Objects.requireNonNull(secret);
            this.repositories = Map.copyOf(repositories);
            this.supervisor = Objects.requireNonNull(supervisor);
        }

        private static Supplier<byte[]> fixedSecret(byte[] secret) {
            if (secret.length < 32) throw new IllegalArgumentException("Webhooks require at least a 32-byte secret");
            byte[] copy = secret.clone();
            return () -> copy;
        }

        /**
         * Validates and dispatches an incoming request to the mapped project.
         * @param body nonnull raw request body
         * @param signature signature header, or null
         * @param event event type header, or null
         * @param delivery delivery ID header, or null
         * @return the status described by {@link WebhookServer#accept}
         * Postcondition: a 202 response means the scan was queued.
         */
        int accept(byte[] body, String signature, String event, String delivery) {
            if (body.length == 0 || body.length > MAX_BODY) return 413;
            byte[] current = secret.get();
            if (current.length < 20) return 503;
            String digest = sign(body, current);
            if (signature == null || !MessageDigest.isEqual(("sha256=" + digest).getBytes(StandardCharsets.US_ASCII),
                    signature.getBytes(StandardCharsets.US_ASCII))) return 403;
            boolean sourceReview = "workflow_run".equals(event);
            if (!sourceReview && !"dependabot_alert".equals(event)) return 204;
            if (delivery == null || !DELIVERY.matcher(delivery).matches()) return 400;
            try {
                var payload = JsonParser.parseString(new String(body, StandardCharsets.UTF_8)).getAsJsonObject();
                String repository = string(payload.getAsJsonObject("repository"), "full_name").toLowerCase(Locale.ROOT);
                Path project = repositories.get(repository);
                if (project == null) return 403;
                String action = string(payload, "action");
                if (sourceReview) {
                    if (!action.equals("completed")) return 204;
                    var run = payload.getAsJsonObject("workflow_run");
                    if (!SOURCE_WORKFLOW.equals(string(run, "name")) || !"success".equals(string(run, "conclusion")))
                        return 204;
                    var id = run.getAsJsonPrimitive("id");
                    if (!id.isNumber()) return 400;
                    return dispatchSource(project, new WorkflowRun(repository,
                        Long.parseLong(id.getAsString()), string(run, "head_sha")));
                }
                if (!List.of("created", "reopened", "auto_reopened").contains(action)) return 204;
                var alert = payload.getAsJsonObject("alert");
                var packageData = alert.getAsJsonObject("dependency").getAsJsonObject("package");
                String name = string(packageData, "name");
                if (name.length() > 200 || name.codePoints().anyMatch(Character::isISOControl)) return 400;
                String ecosystem = ECOSYSTEMS.getOrDefault(string(packageData, "ecosystem").toLowerCase(Locale.ROOT), "");
                var advisory = alert.getAsJsonObject("security_advisory");
                List<String> identifiers = new ArrayList<>();
                for (String key : List.of("ghsa_id", "cve_id")) {
                    JsonElement value = advisory.get(key);
                    if (value != null && value.isJsonPrimitive() && value.getAsJsonPrimitive().isString()
                            && ADVISORY.matcher(value.getAsString()).matches()) identifiers.add(value.getAsString());
                }
                var alertEvent = alertEvent(repository, action, alert);
                return dispatch(delivery.toLowerCase(Locale.ROOT), new Receipt(digest, alertEvent), project,
                    new WebhookAlert(ecosystem, name, identifiers, alertEvent == null ? null : alertEvent.number()));
            } catch (RejectedExecutionException error) {
                return 503;
            } catch (JsonParseException | IllegalArgumentException | IllegalStateException | NullPointerException
                     | ClassCastException error) {
                return 400;
            }
        }

        private synchronized int dispatchSource(Path project, WorkflowRun run) {
            var key = new RunKey(run.repository(), run.id());
            if (completedRuns.contains(key) || pendingRuns.contains(key)) return 204;
            var result = supervisor.sourceReview(project, run);
            pendingRuns.add(key);
            result.whenComplete((decision, error) -> finishSource(key,
                error == null && decision.sourceReview() != null && decision.status().equals("reviewed")));
            return 202;
        }

        private synchronized void finishSource(RunKey key, boolean success) {
            pendingRuns.remove(key);
            if (success) {
                completedRuns.add(key);
                if (completedRuns.size() > DEDUP_LIMIT) completedRuns.removeFirst();
            }
        }

        private synchronized int dispatch(String delivery, Receipt receipt, Path project, WebhookAlert alert) {
            var alertEvent = receipt.alertEvent();
            if (deliveries.containsKey(delivery) || digests.contains(receipt.digest())
                    || (alertEvent != null && alertEvents.contains(alertEvent))) return 204;
            supervisor.webhook(project, alert);
            deliveries.put(delivery, receipt);
            digests.add(receipt.digest());
            if (alertEvent != null) alertEvents.add(alertEvent);
            if (deliveries.size() > DEDUP_LIMIT) {
                var oldest = deliveries.pollFirstEntry().getValue();
                digests.remove(oldest.digest());
                if (oldest.alertEvent() != null) alertEvents.remove(oldest.alertEvent());
            }
            return 202;
        }

        private static AlertEvent alertEvent(String repository, String action, JsonObject alert) {
            var number = alert.get("number");
            if (number == null || number.isJsonNull()) return null;
            if (!number.isJsonPrimitive() || !number.getAsJsonPrimitive().isNumber())
                throw new IllegalArgumentException("Expected numeric Dependabot alert number");
            long id = Long.parseLong(number.getAsString());
            if (id < 1) throw new IllegalArgumentException("Dependabot alert number must be positive");

            // A new reopen event for the same alert must be able to trigger another scan.
            var updated = alert.get("updated_at");
            String updatedAt = !action.equals("created") && updated != null && updated.isJsonPrimitive()
                && updated.getAsJsonPrimitive().isString() ? updated.getAsString() : null;
            return new AlertEvent(repository, id, action, updatedAt);
        }

        private static String string(JsonObject object, String field) {
            var value = object.getAsJsonPrimitive(field);
            if (!value.isString()) throw new IllegalArgumentException("Expected webhook string: " + field);
            return value.getAsString();
        }

        private static String sign(byte[] body, byte[] secret) {
            try {
                Mac mac = Mac.getInstance("HmacSHA256");
                mac.init(new SecretKeySpec(secret, "HmacSHA256"));
                return HexFormat.of().formatHex(mac.doFinal(body));
            } catch (GeneralSecurityException error) {
                throw new IllegalStateException("HmacSHA256 unavailable", error);
            }
        }
    }

    /** Stops accepting HTTP requests. Precondition: none. Postcondition: the bound listener is closed. */
    @Override public void close() {
        server.stop(0);
        threads.shutdownNow();
    }
}
