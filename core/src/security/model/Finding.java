package security.model;

import java.util.Objects;

/**
 * An advisory matched to an exact version. Thread safety argument: both components are immutable.
 * @param dependency affected resolved dependency
 * @param advisory package-specific advisory evidence
 */
public record Finding(Dependency dependency, Advisory advisory) {
    /**
     * Stores immutable finding data.
     * @param dependency nonnull dependency
     * @param advisory nonnull evidence
     * @throws NullPointerException if either component is null
     * Precondition: dependency and advisory are nonnull.
     * Postcondition: the finding identifies the exact affected version.
     */
    public Finding {
        Objects.requireNonNull(dependency);
        Objects.requireNonNull(advisory);
    }
}
