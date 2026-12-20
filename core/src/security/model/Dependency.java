package security.model;

/**
 * An exact resolved package version. Thread safety argument: all components are immutable Strings.
 * @param ecosystem nonblank package ecosystem
 * @param name nonblank package name
 * @param version nonblank resolved version
 */
public record Dependency(String ecosystem, String name, String version) {
    /**
     * Constructs a resolved dependency.
     * @param ecosystem package ecosystem
     * @param name package name
     * @param version resolved version
     * @throws IllegalArgumentException if any component is null or blank
     * Precondition: all components identify a resolved dependency. Postcondition: components are retained.
     */
    public Dependency {
        if (ecosystem == null || ecosystem.isBlank() || name == null || name.isBlank()
                || version == null || version.isBlank())
            throw new IllegalArgumentException("Dependency ecosystem, name and version are required");
    }

    /**
     * Returns the package identity across versions.
     * @return immutable ecosystem and name
     * Precondition: none.
     * Postcondition: this dependency is unchanged.
     */
    public PackageKey packageKey() { return new PackageKey(ecosystem, name); }

    /**
     * Package identity. Thread safety argument: components are immutable Strings.
     * @param ecosystem package ecosystem
     * @param name package name
     */
    public record PackageKey(String ecosystem, String name) { }
}
