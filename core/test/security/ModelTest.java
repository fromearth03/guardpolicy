package security;

import java.lang.reflect.Field;
import java.nio.file.Path;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import org.junit.jupiter.api.Test;
import security.model.*;
import static org.junit.jupiter.api.Assertions.*;

/*
 * Testing strategy: empty, duplicate, distinct versions and distinct ecosystems; score endpoints
 * and invalid inputs; nested mutable inputs and outputs; current, stale and cross-project scan;
 * new, staged, active, committed and rolled-back releases; invariant corruption; concurrent
 * distinct advisory IDs and overwritten shared ID.
 */
class ModelTest {
    private static final Path PROJECT = Path.of("/project");
    private static final Dependency BASE = new Dependency("npm", "demo", "1");
    private static final Dependency NEW = new Dependency("npm", "demo", "2");
    private static final Dependency OTHER = new Dependency("PyPI", "demo", "1");
    private static final DependencyGraph EMPTY_GRAPH = new DependencyGraph(Map.of(), Map.of(), List.of());

    @Test void inventoryDeduplicatesRowsButKeepsVersionsAndEcosystems() {
        var dependencies = new ArrayList<>(List.of(BASE, BASE, NEW, OTHER));
        var manifests = new ArrayList<>(List.of("bom.json", "bom.json"));
        var inventory = new DependencyInventory(dependencies, manifests);
        dependencies.clear();
        manifests.clear();
        assertEquals(2, inventory.versions().size());
        assertEquals(Set.of("1", "2"), inventory.versions().get(BASE.packageKey()));
        assertEquals(Set.of("bom.json"), inventory.manifests());
        assertThrows(UnsupportedOperationException.class, () -> inventory.versions().clear());
        assertThrows(UnsupportedOperationException.class, () -> inventory.versions().get(BASE.packageKey()).clear());
        assertThrows(UnsupportedOperationException.class, () -> inventory.manifests().clear());
        assertTrue(inventory.contains(OTHER));
        assertFalse(new DependencyInventory(List.of(), List.of()).contains(BASE));
        assertThrows(IllegalArgumentException.class, () -> new Dependency("npm", "demo", " "));
        assertThrows(IllegalArgumentException.class, () -> new DependencyInventory(List.of(BASE), List.of(" ")));
    }

    @Test void advisoryScanAndDecisionSnapshotMutableInputsAndReturnImmutableLists() {
        var aliases = new ArrayList<>(List.of("CVE-2024-1234"));
        var fixes = new ArrayList<>(List.of("2"));
        var advisory = new Advisory("TEST-1", null, aliases, 10.0, 0.0, false, null, fixes);
        aliases.clear();
        fixes.clear();
        assertEquals(List.of("CVE-2024-1234"), advisory.aliases());
        assertEquals(List.of("2"), advisory.fixedVersions());
        assertThrows(UnsupportedOperationException.class, () -> advisory.aliases().clear());
        assertThrows(UnsupportedOperationException.class, () -> advisory.fixedVersions().clear());
        assertThrows(IllegalArgumentException.class, () ->
            new Advisory("TEST-2", null, List.of(), 10.01, 1.0, null, null, List.of()));
        assertThrows(IllegalArgumentException.class, () ->
            new Advisory("TEST-2", null, List.of(), 0.0, Double.NaN, null, null, List.of()));

        var findings = new ArrayList<>(List.of(new Finding(BASE, advisory)));
        var notes = new ArrayList<>(List.of("note"));
        var scan = new ScanEvent(ScanEvent.Source.SCHEDULE, PROJECT, findings, Instant.EPOCH,
            new DependencyInventory(List.of(BASE), List.of()), EMPTY_GRAPH, true, notes, null, null);
        findings.clear();
        notes.clear();
        assertEquals(1, scan.findings().size());
        assertEquals(List.of("note"), scan.diagnostics());
        assertThrows(UnsupportedOperationException.class, () -> scan.findings().clear());
        assertThrows(UnsupportedOperationException.class, () -> scan.diagnostics().clear());

        var chain = new ArrayList<>(List.of(BASE));
        var paths = new ArrayList<>(List.of(new Decision.FindingPath(BASE, advisory.id(), chain)));
        var strings = new ArrayList<>(List.of("one"));
        var decision = new Decision("/project", ScanEvent.Source.SCHEDULE, Instant.EPOCH.toString(), "findings",
            strings, strings, strings, paths, null);
        paths.clear();
        chain.clear();
        strings.clear();
        assertEquals(List.of("one"), decision.matchedRules());
        assertEquals(List.of("one"), decision.actions());
        assertEquals(List.of("one"), decision.suppressed());
        assertEquals(List.of(BASE), decision.paths().getFirst().path());
        assertThrows(UnsupportedOperationException.class, () -> decision.matchedRules().clear());
        assertThrows(UnsupportedOperationException.class, () -> decision.actions().clear());
        assertThrows(UnsupportedOperationException.class, () -> decision.suppressed().clear());
        assertThrows(UnsupportedOperationException.class, () -> decision.paths().clear());
        assertThrows(UnsupportedOperationException.class, () -> decision.paths().getFirst().path().clear());

        var ids = new ArrayList<>(List.of(advisory.id()));
        var alert = new WebhookAlert("npm", "demo", ids);
        ids.clear();
        assertTrue(alert.matches(new Finding(BASE, advisory)));
        assertThrows(UnsupportedOperationException.class, () -> alert.advisoryIds().clear());
    }

    @Test void snapshotsPreserveCurrentScanAcrossStaleAndWrongProjectInputs() {
        var state = new ProjectSecurityState(PROJECT);
        assertTrue(state.latest().isEmpty());
        assertEquals(ProjectSecurityState.Health.UNKNOWN, state.health());
        ScanEvent current = scan(PROJECT, Instant.EPOCH.plusSeconds(1), false);
        assertTrue(state.record(current));
        assertEquals(ProjectSecurityState.Health.INCOMPLETE, state.health());
        assertFalse(state.record(scan(PROJECT, Instant.EPOCH, true)));
        assertThrows(IllegalArgumentException.class, () -> state.record(scan(Path.of("/elsewhere"), Instant.EPOCH, true)));
        assertEquals(current, state.latest().orElseThrow());
        assertTrue(state.record(scan(PROJECT, Instant.EPOCH.plusSeconds(2), true)));
        assertEquals(ProjectSecurityState.Health.CLEAN, state.health());
    }

    @Test void releaseFollowsStageActivateRollbackAndCommitTransitions() {
        var history = new ReleaseHistory("baseline");
        assertThrows(IllegalStateException.class, history::rollback);
        assertThrows(IllegalStateException.class, history::commit);
        assertThrows(IllegalStateException.class, () -> history.activate("unstaged"));
        assertThrows(IllegalArgumentException.class, () -> history.stage("baseline"));
        history.stage("candidate");
        var snapshot = history.releases();
        history.activate("candidate");
        assertEquals("candidate", history.active());
        history.rollback();
        assertEquals("baseline", history.active());
        history.stage("candidate2");
        history.activate("candidate2");
        history.commit();
        assertEquals("candidate2", history.active());
        assertEquals(List.of("baseline", "candidate"), snapshot);
        assertThrows(UnsupportedOperationException.class, snapshot::clear);
        assertThrows(IllegalStateException.class, () -> history.activate("candidate"));
    }

    @Test void enabledAssertionsDetectCorruptedRepresentationsAtPublicEntry() throws Exception {
        assertTrue(DependencyInventory.class.desiredAssertionStatus());
        var inventory = new DependencyInventory(List.of(BASE), List.of());
        field(inventory, "versions").set(inventory, Map.of(BASE.packageKey(), Set.of()));
        assertThrows(AssertionError.class, inventory::versions);

        var history = new ReleaseHistory("baseline");
        field(history, "active").set(history, "outside");
        assertThrows(AssertionError.class, history::active);

        var state = new ProjectSecurityState(PROJECT);
        field(state, "latest").set(state, scan(Path.of("/wrong-project"), Instant.EPOCH, true));
        assertThrows(AssertionError.class, state::latest);

        var registry = new AdvisoryRegistry();
        field(registry, "advisories").set(registry, Map.of("wrong", advisory("RIGHT")));
        assertThrows(AssertionError.class, registry::snapshot);
    }

    @Test void concurrentRegistryWritersKeepAllDistinctKeysAndReplaceOneSharedKey() throws Exception {
        var registry = new AdvisoryRegistry();
        try (var pool = Executors.newFixedThreadPool(8)) {
            var gate = new CountDownLatch(1);
            var calls = new ArrayList<Future<?>>();
            for (int thread = 0; thread < 8; thread++) {
                int writer = thread;
                calls.add(pool.submit(() -> {
                    gate.await();
                    for (int index = 0; index < 70; index++) {
                        registry.registerAll(List.of(advisory("TEST-" + writer + "-" + index), advisory("SHARED")));
                        registry.snapshot();
                    }
                    return null;
                }));
            }
            gate.countDown();
            for (var call : calls) call.get(10, TimeUnit.SECONDS);
        }
        var snapshot = registry.snapshot();
        assertEquals(561, snapshot.size());
        assertTrue(snapshot.entrySet().stream().allMatch(entry -> entry.getKey().equals(entry.getValue().id())));
        assertThrows(UnsupportedOperationException.class, snapshot::clear);
        var incoming = new ArrayList<>(List.of(advisory("LATER")));
        registry.registerAll(incoming);
        incoming.clear();
        assertTrue(registry.snapshot().containsKey("LATER"));
        assertFalse(snapshot.containsKey("LATER"));
    }

    private static Advisory advisory(String id) {
        return new Advisory(id, null, List.of(), null, 1.0, null, null, List.of());
    }

    private static ScanEvent scan(Path project, Instant time, boolean complete) {
        return new ScanEvent(ScanEvent.Source.SCHEDULE, project, List.of(), time,
            new DependencyInventory(List.of(), List.of()), EMPTY_GRAPH, complete, List.of(), null, null);
    }

    private static Field field(Object owner, String name) throws ReflectiveOperationException {
        var field = owner.getClass().getDeclaredField(name);
        field.setAccessible(true);
        return field;
    }
}
