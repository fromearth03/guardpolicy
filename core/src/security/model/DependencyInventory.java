package security.model;

import java.util.*;

/**
 * AF: each package key maps to the distinct versions resolved for that package. Manifests name
 * the inputs examined. RI: every key maps to a nonempty set of nonblank versions, every key
 * names a nonblank ecosystem and package, and manifests are nonblank.
 * Safety from rep exposure: inputs are copied, all nested values are immutable, and accessors
 * return immutable snapshots.
 * Thread safety argument: the entire representation is immutable and published through final fields.
 */
public final class DependencyInventory {
    private final Map<Dependency.PackageKey, Set<String>> versions;
    private final Set<String> manifests;

    /**
     * Groups resolved entries by ecosystem and package, preserving distinct installed versions.
     * @param dependencies nonnull collection of nonnull resolved dependencies
     * @param manifests nonnull collection of nonblank manifest paths
     * @throws NullPointerException if the inputs or their elements are null
     * @throws IllegalArgumentException if a manifest path is blank
     * Precondition: both collections and their elements are nonnull, and manifest paths are nonblank.
     * Postcondition: duplicate rows are collapsed and distinct versions remain.
     */
    public DependencyInventory(Collection<Dependency> dependencies, Collection<String> manifests) {
        Map<Dependency.PackageKey, Set<String>> grouped = new HashMap<>();
        for (Dependency dependency : dependencies)
            grouped.computeIfAbsent(dependency.packageKey(), key -> new HashSet<>()).add(dependency.version());
        grouped.replaceAll((key, values) -> Set.copyOf(values));
        versions = Map.copyOf(grouped);
        this.manifests = Set.copyOf(manifests);
        if (this.manifests.stream().anyMatch(String::isBlank))
            throw new IllegalArgumentException("Blank manifest path");
        assert checkRep();
    }

    private boolean checkRep() {
        return versions.entrySet().stream().allMatch(entry ->
            !entry.getKey().ecosystem().isBlank() && !entry.getKey().name().isBlank()
            && !entry.getValue().isEmpty() && entry.getValue().stream().noneMatch(String::isBlank))
            && manifests.stream().noneMatch(String::isBlank);
    }

    /**
     * Tests whether an exact package version was resolved.
     * @param dependency nonnull exact package version
     * @return whether that exact version was resolved
     * @throws NullPointerException if dependency is null
     * Precondition: dependency is nonnull.
     * Postcondition: inventory is unchanged.
     */
    public boolean contains(Dependency dependency) {
        assert checkRep();
        boolean found = versions.getOrDefault(dependency.packageKey(), Set.of()).contains(dependency.version());
        assert checkRep();
        return found;
    }

    /**
     * Returns the resolved versions grouped by package.
     * @return a deeply immutable package-to-versions view
     * Precondition: none.
     * Postcondition: the inventory is unchanged.
     */
    public Map<Dependency.PackageKey, Set<String>> versions() {
        assert checkRep();
        var copy = Map.copyOf(versions);
        assert checkRep();
        return copy;
    }

    /**
     * Returns the manifests that were examined.
     * @return an immutable set of scanned input paths
     * Precondition: none.
     * Postcondition: the inventory is unchanged.
     */
    public Set<String> manifests() {
        assert checkRep();
        var copy = Set.copyOf(manifests);
        assert checkRep();
        return copy;
    }
}
