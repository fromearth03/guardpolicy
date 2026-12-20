package security.model;

import java.util.*;

/**
 * AF: reachable paths start at a supplied project root and follow directed dependency edges.
 * RI: every dependency node ID is nonblank, each root has outgoing edges and represents a
 * project or a manifest, and all inputs have been copied to immutable collections.
 * Safety from rep exposure: the graph accepts only immutable dependencies and exposes paths
 * as immutable lists. Root and intermediate nodes without package data are omitted from paths.
 * Thread safety argument: graph data is immutable and each search allocates its own state.
 */
public final class DependencyGraph {
    /** Largest supported search depth in edges. */
    public static final int MAX_DEPTH = 128;

    private final Map<String, Dependency> nodes;
    private final Map<String, List<String>> edges;
    private final List<String> roots;

    /**
     * Creates a graph from source-scoped node IDs.
     * @param nodes nonnull map of node IDs with resolved package evidence
     * @param edges nonnull outgoing adjacency lists, including edges across metadata-only nodes
     * @param roots nonnull ordered project or manifest root IDs with outgoing edge lists
     * @throws NullPointerException if any input collection, key, or value is null
     * @throws IllegalArgumentException if a node ID is blank or a root has no adjacency entry
     * Precondition: all collections and their elements are nonnull, node IDs are nonblank and every root has an adjacency entry.
     * Postcondition: later edits to any supplied map or adjacency list have no effect.
     */
    public DependencyGraph(Map<String, Dependency> nodes, Map<String, List<String>> edges, List<String> roots) {
        this.nodes = Map.copyOf(nodes);
        Map<String, List<String>> copied = new HashMap<>();
        edges.forEach((key, children) -> copied.put(key, List.copyOf(children)));
        this.edges = Map.copyOf(copied);
        this.roots = List.copyOf(roots);
        if (!checkRep()) throw new IllegalArgumentException("Invalid dependency graph");
        assert checkRep();
    }

    private boolean checkRep() {
        return nodes.keySet().stream().noneMatch(String::isBlank)
            && edges.keySet().stream().noneMatch(String::isBlank)
            && edges.values().stream().flatMap(Collection::stream).noneMatch(String::isBlank)
            && roots.stream().allMatch(root -> !root.isBlank() && edges.containsKey(root));
    }

    /**
     * Finds a package path by bounded depth-first search through actual dependency edges.
     * @param target nonnull exact vulnerable package version
     * @param maxDepth edge budget in [0, MAX_DEPTH]
     * @return immutable root-to-package dependency path, or empty if unreachable within the budget
     * @throws NullPointerException if target is null
     * @throws IllegalArgumentException if the depth budget is out of range
     * Precondition: the caller supplies a resolved package. Postcondition: the graph is unchanged.
     */
    public List<Dependency> pathTo(Dependency target, int maxDepth) {
        assert checkRep();
        Objects.requireNonNull(target);
        if (maxDepth < 0 || maxDepth > MAX_DEPTH) throw new IllegalArgumentException("Invalid graph depth");
        Map<String, Integer> visitedBudget = new HashMap<>();
        List<Dependency> path = new ArrayList<>();
        for (String root : roots) {
            if (search(root, target, maxDepth, visitedBudget, path)) break;
        }
        var result = List.copyOf(path);
        assert result.isEmpty() || result.getLast().equals(target);
        assert checkRep();
        return result;
    }

    /**
     * The base cases are a previously visited node with equal or more budget, a target
     * match, and exhausted budget or children. Each child call strictly decreases the
     * nonnegative edge budget. Remembering the best budget prunes cycles but still
     * permits a revisit via a shorter path.
     */
    private boolean search(String node, Dependency target, int remaining,
                           Map<String, Integer> visitedBudget, List<Dependency> path) {
        if (visitedBudget.getOrDefault(node, -1) >= remaining) return false;
        visitedBudget.put(node, remaining);
        Dependency dependency = nodes.get(node);
        if (dependency != null) path.add(dependency);
        if (target.equals(dependency)) return true;
        if (remaining > 0) {
            for (String child : edges.getOrDefault(node, List.of())) {
                if (search(child, target, remaining - 1, visitedBudget, path)) return true;
            }
        }
        if (dependency != null) path.removeLast();
        return false;
    }
}
