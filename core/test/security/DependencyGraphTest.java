package security;

import java.util.*;
import org.junit.jupiter.api.Test;
import security.model.*;
import static org.junit.jupiter.api.Assertions.*;

/*
 * Testing strategy: empty roots, target at root, direct versus transitive exact version,
 * insufficient depth versus exact bound, unrelated target, self-cycle and longer cycle,
 * shorter revisits, depth bounds -1/0/128/129, mutable maps and nested adjacency inputs.
 */
class DependencyGraphTest {
    private static final Dependency DIRECT = new Dependency("npm", "direct", "1");
    private static final Dependency TRANSITIVE = new Dependency("npm", "transitive", "1");

    @Test void emptyGraphAndUnreachableTargetReturnEmpty() {
        assertTrue(new DependencyGraph(Map.of(), Map.of(), List.of()).pathTo(DIRECT, 0).isEmpty());
        var graph = new DependencyGraph(Map.of("direct", DIRECT), Map.of("root", List.of("direct")), List.of("root"));
        assertTrue(graph.pathTo(TRANSITIVE, DependencyGraph.MAX_DEPTH).isEmpty());
        assertTrue(graph.pathTo(new Dependency("npm", "direct", "2"), 1).isEmpty());
    }

    @Test void depthZeroRootMatchAndExactDepthForDirectAndTransitive() {
        var graph = new DependencyGraph(Map.of("root", DIRECT, "target", TRANSITIVE),
            Map.of("root", List.of("direct", "target"), "direct", List.of()), List.of("root"));
        assertEquals(List.of(DIRECT), graph.pathTo(DIRECT, 0));
        assertEquals(List.of(DIRECT, TRANSITIVE), graph.pathTo(TRANSITIVE, 1));
        assertTrue(graph.pathTo(TRANSITIVE, 0).isEmpty());
        assertThrows(IllegalArgumentException.class, () -> graph.pathTo(DIRECT, -1));
        assertThrows(IllegalArgumentException.class, () -> graph.pathTo(DIRECT, DependencyGraph.MAX_DEPTH + 1));
    }

    @Test void cyclesArePrunedAndShorterPathRevisitsNodeAtTheExactBudget() {
        var graph = new DependencyGraph(Map.of("shared", DIRECT, "target", TRANSITIVE), Map.of(
            "root", List.of("root", "detour", "shared"), "detour", List.of("shared"),
            "shared", List.of("root", "target"), "target", List.of("shared")), List.of("root"));
        assertTrue(graph.pathTo(TRANSITIVE, 1).isEmpty());
        assertEquals(List.of(DIRECT, TRANSITIVE), graph.pathTo(TRANSITIVE, 2));
    }

    @Test void deeplyCopiesAdjacencyAndReturnsImmutablePath() {
        var nodes = new HashMap<>(Map.of("direct", DIRECT, "target", TRANSITIVE));
        var child = new ArrayList<>(List.of("target"));
        var edges = new HashMap<String, List<String>>();
        edges.put("root", List.of("direct"));
        edges.put("direct", child);
        var roots = new ArrayList<>(List.of("root"));
        var graph = new DependencyGraph(nodes, edges, roots);
        child.clear();
        nodes.clear();
        edges.clear();
        roots.clear();
        var path = graph.pathTo(TRANSITIVE, 2);
        assertEquals(List.of(DIRECT, TRANSITIVE), path);
        assertThrows(UnsupportedOperationException.class, path::clear);
    }
}
