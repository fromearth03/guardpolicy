package security.agent;

import com.google.gson.JsonParser;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import security.Engine;
import security.model.*;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/*
 * Testing strategy: two independent projects, serialized same-project work, mixed scheduled,
 * webhook and supplied observations, one-second scheduler boundary, rejected closed submissions,
 * stale telemetry and failed scans, webhook signature/repository/action/dedup boundaries,
 * concurrent producers and complete JSON decision publication.
 */
class AgentSupervisorTest {
    @TempDir Path temporary;

    @Test void concurrentProducersKeepAllDecisionsAndSerializeEachProject() throws Exception {
        Path one = temporary.resolve("one");
        Path two = temporary.resolve("two");
        Path log = temporary.resolve("concurrent.json");
        var counts = new ConcurrentHashMap<Path, AtomicInteger>();
        var calls = new AtomicInteger();
        var firstScans = new CountDownLatch(2);
        AdvisorySource scanner = request -> {
            var active = counts.computeIfAbsent(request.project(), ignored -> new AtomicInteger());
            assertEquals(1, active.incrementAndGet());
            try {
                firstScans.countDown();
                assertTrue(firstScans.await(5, TimeUnit.SECONDS), "Projects must scan independently");
                return event(request, Instant.EPOCH.plusSeconds(calls.incrementAndGet()));
            } finally {
                active.decrementAndGet();
            }
        };
        WebhookAlert alert = new WebhookAlert("npm", "dependency", List.of("TEST-1"));
        try (var supervisor = new AgentSupervisor(List.of(one, two), policy(), scanner, null, false, log);
             var pool = Executors.newFixedThreadPool(8)) {
            var work = new ArrayList<Future<CompletableFuture<Decision>>>();
            for (int index = 0; index < 80; index++) {
                int current = index;
                Path project = index % 2 == 0 ? one : two;
                work.add(pool.submit(() -> current % 4 < 2 ? supervisor.scanNow(project)
                    : supervisor.webhook(project, alert)));
            }
            int webhooks = 0;
            for (var accepted : work) {
                var decision = accepted.get(10, TimeUnit.SECONDS).get(10, TimeUnit.SECONDS);
                assertEquals("findings", decision.status());
                if (decision.source() == ScanEvent.Source.WEBHOOK) webhooks++;
            }
            assertEquals(80, calls.get());
            assertEquals(80, supervisor.completed());
            assertEquals(40, webhooks);
            assertEquals(80, supervisor.advisories().size());
            assertEquals(ProjectSecurityState.Health.FINDINGS, supervisor.health(one));
            var json = JsonParser.parseString(Files.readString(log)).getAsJsonArray();
            assertEquals(80, json.size());
            assertTrue(json.asList().stream().allMatch(entry -> entry.getAsJsonObject().has("matchedRules")));
        }
    }

    @Test void timerStartsImmediatelyWebhookDoesNotWaitAndStaleTelemetryCannotReplaceHealth() throws Exception {
        Path project = temporary.resolve("single");
        var seen = new LinkedBlockingQueue<ScanEvent.Source>();
        var received = new AtomicInteger();
        AdvisorySource scanner = request -> {
            seen.add(request.source());
            return event(request, Instant.EPOCH.plusSeconds(received.incrementAndGet()));
        };
        var supervisor = new AgentSupervisor(List.of(project), policy(), scanner, null, false, temporary.resolve("timer.json"));
        try (supervisor) {
            assertThrows(IllegalArgumentException.class, () -> supervisor.startSchedule(Duration.ZERO));
            supervisor.startSchedule(Duration.ofSeconds(1));
            assertEquals(ScanEvent.Source.SCHEDULE, seen.poll(3, TimeUnit.SECONDS));
            var alert = new WebhookAlert("npm", "dependency", List.of("TEST-1"));
            assertEquals(ScanEvent.Source.WEBHOOK, supervisor.webhook(project, alert).get(2, TimeUnit.SECONDS).source());
            assertEquals(ScanEvent.Source.WEBHOOK, seen.poll(2, TimeUnit.SECONDS));
            assertEquals(ScanEvent.Source.SCHEDULE, seen.poll(3, TimeUnit.SECONDS));
            var older = event(new ScanRequest(project, ScanEvent.Source.SCHEDULE, null), Instant.EPOCH);
            assertEquals("stale", supervisor.submit(older).get(2, TimeUnit.SECONDS).status());
            assertThrows(IllegalArgumentException.class, () -> supervisor.scanNow(temporary.resolve("unknown")));
        }
        assertThrows(RejectedExecutionException.class, () -> supervisor.scanNow(project));
    }

    @Test void scanFailureIsRecordedAndTheWorkerAcceptsTheNextObservation() throws Exception {
        Path project = temporary.resolve("single");
        AdvisorySource scanner = request -> { throw new java.io.IOException("offline test"); };
        try (var supervisor = new AgentSupervisor(List.of(project), policy(), scanner, null, false,
                                                   temporary.resolve("failures.json"))) {
            var failure = supervisor.scanNow(project).get(2, TimeUnit.SECONDS);
            assertEquals("failed", failure.status());
            assertTrue(failure.suppressed().getFirst().contains("offline test"));
            var observation = event(new ScanRequest(project, ScanEvent.Source.SCHEDULE, null), Instant.EPOCH);
            assertEquals("findings", supervisor.submit(observation).get(2, TimeUnit.SECONDS).status());
        }
    }

    @Test void signedWebhookRejectsWrongScopeAndIgnoresDuplicateAndInactiveAlerts() throws Exception {
        Path project = temporary.resolve("project");
        var seen = new LinkedBlockingQueue<ScanRequest>();
        AdvisorySource scanner = request -> {
            seen.add(request);
            return event(request, Instant.EPOCH);
        };
        byte[] secret = "test-only-secret-test-only-secret-".getBytes(UTF_8);
        String payload = """
            {"action":"created","repository":{"full_name":"owner/project"},"alert":{
              "number":17,
              "dependency":{"package":{"ecosystem":"npm","name":"dependency"}},
              "security_advisory":{"ghsa_id":"GHSA-aaaa-bbbb-cccc"}}}
            """;
        try (var supervisor = new AgentSupervisor(List.of(project), policy(), scanner, null, false,
                temporary.resolve("webhook.json"));
             var webhook = new WebhookServer(0, secret, Map.of("owner/project", project), supervisor)) {
            byte[] body = payload.getBytes(UTF_8);
            String first = UUID.randomUUID().toString();
            assertEquals(403, webhook.accept(body, "sha256=invalid", "dependabot_alert", first));
            assertEquals(400, webhook.accept(body, signature(secret, body), "dependabot_alert", "bad-id"));
            assertEquals(413, webhook.accept(new byte[1024 * 1024 + 1], "", "dependabot_alert", first));
            byte[] outside = payload.replace("owner/project", "owner/elsewhere").getBytes(UTF_8);
            assertEquals(403, webhook.accept(outside, signature(secret, outside), "dependabot_alert", first));
            byte[] resolved = payload.replace("created", "fixed").getBytes(UTF_8);
            assertEquals(204, webhook.accept(resolved, signature(secret, resolved), "dependabot_alert", first));
            var connection = (java.net.HttpURLConnection) java.net.URI.create(
                "http://127.0.0.1:" + webhook.port() + "/webhook/github").toURL().openConnection();
            connection.setRequestMethod("POST");
            connection.setConnectTimeout(3000);
            connection.setReadTimeout(3000);
            connection.setRequestProperty("X-Hub-Signature-256", signature(secret, body));
            connection.setRequestProperty("X-GitHub-Event", "dependabot_alert");
            connection.setRequestProperty("X-GitHub-Delivery", first);
            connection.setDoOutput(true);
            try {
                try (var output = connection.getOutputStream()) { output.write(body); }
                assertEquals(202, connection.getResponseCode());
            } finally { connection.disconnect(); }
            var event = seen.poll(2, TimeUnit.SECONDS);
            assertNotNull(event);
            assertEquals(project, event.project());
            assertEquals(ScanEvent.Source.WEBHOOK, event.source());
            assertEquals("dependency", event.alert().packageName());
            assertEquals(17L, event.alert().number());
            assertEquals(204, webhook.accept(body, signature(secret, body), "dependabot_alert", UUID.randomUUID().toString()));
            assertNull(seen.poll(150, TimeUnit.MILLISECONDS));
        }
    }

    @Test void reloadsPolicyAndSigningSecretWhileServingLocalValidation() throws Exception {
        Path project = temporary.resolve("project");
        String first = "RULE \"First\" WHEN affected == true THEN alert;";
        String second = "RULE \"Second\" WHEN affected == true THEN alert;";
        var active = new AtomicReference<>(first);
        byte[] original = "test-original-signing-secret".getBytes(UTF_8);
        byte[] rotated = "rotated secret value ".getBytes(UTF_8);
        var secret = new AtomicReference<>(original);
        var scans = new AtomicInteger();
        try (var supervisor = new AgentSupervisor(List.of(project), () -> Engine.parseRecovering(active.get()),
                 request -> event(request, Instant.EPOCH.plusSeconds(scans.incrementAndGet())),
                 null, false, temporary.resolve("hot-reload.json"), null);
             var webhook = new WebhookServer("127.0.0.1", 0, secret::get, Map.of("owner/project", project),
                 supervisor, true);
             var http = HttpClient.newHttpClient()) {
            assertEquals(List.of("First"), supervisor.scanNow(project).get(2, TimeUnit.SECONDS).matchedRules());
            active.set(second);
            assertEquals(List.of("Second"), supervisor.scanNow(project).get(2, TimeUnit.SECONDS).matchedRules());

            byte[] ping = "{}".getBytes(UTF_8);
            assertEquals(204, webhook.accept(ping, signature(original, ping), "ping", null));
            secret.set(rotated);
            assertEquals(403, webhook.accept(ping, signature(original, ping), "ping", null));
            assertEquals(204, webhook.accept(ping, signature(rotated, ping), "ping", null));

            var endpoint = URI.create("http://127.0.0.1:" + webhook.port() + "/internal/policy/validate");
            var request = HttpRequest.newBuilder(endpoint).timeout(Duration.ofSeconds(3))
                .POST(HttpRequest.BodyPublishers.ofString(second)).build();
            var response = http.send(request, HttpResponse.BodyHandlers.ofString());
            assertEquals(200, response.statusCode());
            var validation = JsonParser.parseString(response.body()).getAsJsonObject();
            assertTrue(validation.get("valid").getAsBoolean());
            assertEquals("Second", validation.getAsJsonArray("rules").get(0).getAsJsonObject().get("name").getAsString());
        }
    }

    /*
     * Testing strategy: concurrent distinct alert numbers, repeated delivery IDs, repeated
     * signed bodies under fresh delivery IDs, and the same alert with different signed
     * metadata. Check one accepted response and one processed scan per alert across ten
     * rounds, plus the same numeric ID in two repos and successive reopen events.
     */
    @Test void concurrentDependabotDeliveriesDispatchEachAlertExactlyOnce() throws Exception {
        int alertsPerRound = 4;
        int deliveriesPerAlert = 4;
        int concurrentDeliveries = alertsPerRound * deliveriesPerAlert;
        int rounds = 10;
        Path project = temporary.resolve("project");
        var expected = new HashMap<String, Integer>();
        var accepted = new HashMap<String, Integer>();
        var scanned = new ConcurrentHashMap<String, Integer>();
        AdvisorySource scanner = request -> {
            if (request.source() == ScanEvent.Source.WEBHOOK)
                scanned.merge(request.alert().advisoryIds().getFirst(), 1, Integer::sum);
            return event(request, Instant.EPOCH);
        };
        byte[] secret = "test-only-secret-test-only-secret-".getBytes(UTF_8);
        try (var supervisor = new AgentSupervisor(List.of(project), policy(), scanner, null, false,
                temporary.resolve("parallel-webhooks.json"));
             var pool = Executors.newFixedThreadPool(concurrentDeliveries)) {
            var webhook = new WebhookServer.Dispatcher(secret, Map.of("owner/project", project), supervisor);
            for (int round = 0; round < rounds; round++) {
                var ready = new CountDownLatch(concurrentDeliveries);
                var start = new CountDownLatch(1);
                var attempts = new ArrayList<DeliveryAttempt>();
                try {
                    for (int index = 1; index <= alertsPerRound; index++) {
                        int number = round * alertsPerRound + index;
                        String advisoryId = advisoryId(number);
                        expected.put(advisoryId, 1);
                        for (int copy = 0; copy < deliveriesPerAlert; copy++) {
                            byte[] body = dependabotBody("owner/project", "created", number,
                                "2026-01-01T00:00:00Z", copy == 3 ? "another-sender" : "sender");
                            String signed = signature(secret, body);
                            String delivery = new UUID(0, number * deliveriesPerAlert + Math.max(1, copy)).toString();
                            attempts.add(new DeliveryAttempt(advisoryId, pool.submit(() -> {
                                ready.countDown();
                                assertTrue(start.await(5, TimeUnit.SECONDS), "Start gate did not open");
                                return webhook.accept(body, signed, "dependabot_alert", delivery);
                            })));
                        }
                    }
                    assertTrue(ready.await(5, TimeUnit.SECONDS), "Senders did not all reach the start gate");
                } finally {
                    start.countDown();
                }
                for (var attempt : attempts) {
                    int status = attempt.response().get(5, TimeUnit.SECONDS);
                    assertTrue(status == 202 || status == 204, "Unexpected webhook response: " + status);
                    if (status == 202) accepted.merge(attempt.advisoryId(), 1, Integer::sum);
                }
            }
            // The scheduled scan sits behind every accepted webhook in the same FIFO.
            supervisor.scanNow(project).get(10, TimeUnit.SECONDS);
            assertAll(
                () -> assertEquals(expected, accepted, "Accepted deliveries per alert"),
                () -> assertEquals(expected, scanned, "Completed webhook scans per alert"),
                () -> assertEquals(expected.size() + 1, supervisor.completed(), "Decisions including the final scan"));
        }
    }

    @Test void alertDeduplicationIsScopedToTheRepositoryAndReopenEvent() throws Exception {
        Path one = temporary.resolve("one");
        Path two = temporary.resolve("two");
        byte[] secret = "test-only-secret-test-only-secret-".getBytes(UTF_8);
        try (var supervisor = new AgentSupervisor(List.of(one, two), policy(), request -> event(request, Instant.EPOCH),
                null, false, temporary.resolve("alert-lifecycle.json"))) {
            var webhook = new WebhookServer.Dispatcher(secret, Map.of("owner/one", one, "owner/two", two), supervisor);
            assertEquals(202, deliver(webhook, secret, "owner/one", "created", "2026-01-01T00:00:00Z", "first"));
            assertEquals(202, deliver(webhook, secret, "owner/two", "created", "2026-01-01T00:00:00Z", "first"));
            assertEquals(202, deliver(webhook, secret, "owner/one", "reopened", "2026-01-02T00:00:00Z", "first"));
            assertEquals(204, deliver(webhook, secret, "owner/one", "reopened", "2026-01-02T00:00:00Z", "second"));
            assertEquals(202, deliver(webhook, secret, "owner/one", "reopened", "2026-01-03T00:00:00Z", "first"));
        }
    }

    private record DeliveryAttempt(String advisoryId, Future<Integer> response) {}

    private static int deliver(WebhookServer.Dispatcher webhook, byte[] secret, String repository, String action,
                               String updated, String sender) throws Exception {
        byte[] body = dependabotBody(repository, action, 1, updated, sender);
        return webhook.accept(body, signature(secret, body), "dependabot_alert", UUID.randomUUID().toString());
    }

    private static byte[] dependabotBody(String repository, String action, int number, String updated, String sender) {
        return """
            {"action":"%s","repository":{"full_name":"%s"},"alert":{"number":%s,"updated_at":"%s",
              "dependency":{"package":{"ecosystem":"npm","name":"dependency"}},
              "security_advisory":{"cve_id":"%s"}},"sender":{"login":"%s"}}
            """.formatted(action, repository, number, updated, advisoryId(number), sender).getBytes(UTF_8);
    }

    private static String advisoryId(int number) { return "CVE-2026-" + (1000 + number); }

    private static String signature(byte[] secret, byte[] body) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(secret, "HmacSHA256"));
        return "sha256=" + HexFormat.of().formatHex(mac.doFinal(body));
    }

    private static Engine.ParseResult policy() {
        return Engine.parseRecovering("RULE \"log\" WHEN affected == true THEN alert;");
    }

    private static ScanEvent event(ScanRequest request, Instant time) {
        var dependency = new Dependency("npm", "dependency", "1");
        var advisory = new Advisory("TEST-" + time.getEpochSecond(), null, List.of(), 7.0, 0.7,
            false, false, List.of("2"));
        return new ScanEvent(request.source(), request.project(), List.of(new Finding(dependency, advisory)), time,
            new DependencyInventory(List.of(dependency), List.of("bom.json")),
            new DependencyGraph(Map.of("dependency", dependency), Map.of("project", List.of("dependency")), List.of("project")),
            true, List.of(), null, request.alert());
    }
}
