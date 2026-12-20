package security.model;

import java.util.List;
import java.util.Locale;
import java.util.Objects;

/**
 * Repository-scoped advisory metadata from a verified delivery.
 * Thread safety argument: the immutable record copies the identifier list.
 * @param ecosystem OSV ecosystem, or empty when unsupported
 * @param packageName package reported by GitHub
 * @param advisoryIds GitHub advisory identifiers
 * @param number Dependabot alert number, or null when absent
 */
public record WebhookAlert(String ecosystem, String packageName, List<String> advisoryIds, Long number) {
    /**
     * Captures webhook identity.
     * @param ecosystem nonnull ecosystem
     * @param packageName nonblank package name
     * @param advisoryIds nonempty list of identifiers
     * @param number positive Dependabot alert number, or null when absent
     * @throws NullPointerException if any component or identifier is null
     * @throws IllegalArgumentException if the package or identifier list is empty or the number is invalid
     * Precondition: ecosystem is nonnull, packageName is nonblank, advisoryIds is nonempty and number is null or positive.
     * Postcondition: inputs cannot alter captured identity.
     */
    public WebhookAlert {
        Objects.requireNonNull(ecosystem);
        Objects.requireNonNull(packageName);
        advisoryIds = List.copyOf(advisoryIds);
        if (packageName.isBlank() || advisoryIds.isEmpty())
            throw new IllegalArgumentException("Webhook package and advisory IDs are required");
        if (number != null && number < 1) throw new IllegalArgumentException("Expected a positive alert number");
    }

    /**
     * Captures webhook identity when an alert number is unavailable.
     * @param ecosystem nonnull ecosystem
     * @param packageName nonblank package name
     * @param advisoryIds nonempty list of identifiers
     * Precondition: ecosystem is nonnull, packageName is nonblank and advisoryIds is nonempty.
     * Postcondition: inputs cannot alter captured identity.
     */
    public WebhookAlert(String ecosystem, String packageName, List<String> advisoryIds) {
        this(ecosystem, packageName, advisoryIds, null);
    }

    /**
     * Returns the GHSA and CVE identifiers named by the delivery.
     * @return immutable identifiers
     * Precondition: none. Postcondition: the alert is unchanged.
     */
    @Override public List<String> advisoryIds() { return List.copyOf(advisoryIds); }

    /**
     * Checks a live finding against the delivery's package and advisory identity.
     * @param finding nonnull live finding
     * @return whether ecosystem, normalized package and an identifier match
     * @throws NullPointerException if finding is null
     * Precondition: finding is nonnull.
     * Postcondition: alert and finding are unchanged.
     */
    public boolean matches(Finding finding) {
        var dependency = finding.dependency();
        var advisory = finding.advisory();
        return ecosystem.equals(dependency.ecosystem()) && packageKey(packageName).equals(packageKey(dependency.name()))
            && advisoryIds.stream().anyMatch(id -> id.equals(advisory.id())
                || id.equals(advisory.cve()) || advisory.aliases().contains(id));
    }

    private String packageKey(String name) {
        return switch (ecosystem) {
            case "PyPI" -> name.replaceAll("[-_.]+", "-").toLowerCase(Locale.ROOT);
            case "NuGet" -> name.toLowerCase(Locale.ROOT);
            default -> name;
        };
    }
}
