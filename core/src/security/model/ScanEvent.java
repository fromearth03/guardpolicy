package security.model;

import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Objects;

/**
 * Completed scan observation, including package evidence and any authoritative dependency edges.
 * Thread safety argument: the record and all reachable values are immutable.
 * @param source scheduled or webhook scan
 * @param project absolute normalized watched directory
 * @param findings findings for resolved dependency versions
 * @param timestamp completion time
 * @param inventory scanned inventory
 * @param graph dependency edges, possibly empty
 * @param complete whether lookup and inventory coverage are complete
 * @param diagnostics scanner and enrichment messages
 * @param activeRelease active release name for a sandbox, or null
 * @param alert verified alert for a webhook, or null for a schedule
 */
public record ScanEvent(Source source, Path project, List<Finding> findings, Instant timestamp,
                        DependencyInventory inventory, DependencyGraph graph, boolean complete,
                        List<String> diagnostics, String activeRelease, WebhookAlert alert) {
    /** Input that triggered a project scan. */
    public enum Source {
        /** The periodic timer or a one-shot request. */
        SCHEDULE,
        /** A signature-verified Dependabot alert. */
        WEBHOOK
    }

    /**
     * Takes a snapshot of a completed scan.
     * @param source trigger type
     * @param project nonnull absolute watched directory
     * @param findings nonnull list of findings present in the inventory
     * @param timestamp observed completion time
     * @param inventory inventory used for lookup
     * @param graph dependency edges from that inventory
     * @param complete completeness of inventory and advisory lookup
     * @param diagnostics nonnull list of scanner messages
     * @param activeRelease sandbox baseline name, or null for a directory
     * @param alert webhook alert if and only if the source is WEBHOOK
     * @throws NullPointerException if a required input is null
     * @throws IllegalArgumentException if the project, alert, or finding contradicts the scan
     * Postcondition: the observation cannot change after publication.
     */
    public ScanEvent {
        Objects.requireNonNull(source);
        Objects.requireNonNull(project);
        Objects.requireNonNull(timestamp);
        Objects.requireNonNull(inventory);
        Objects.requireNonNull(graph);
        findings = List.copyOf(findings);
        diagnostics = List.copyOf(diagnostics);
        if (!project.isAbsolute() || !project.equals(project.normalize()) || (source == Source.WEBHOOK) != (alert != null)
                || (activeRelease != null && activeRelease.isBlank()))
            throw new IllegalArgumentException("Invalid scan project, source or active release");
        var packages = inventory.versions();
        for (Finding finding : findings) {
            var dependency = finding.dependency();
            if (!packages.getOrDefault(dependency.packageKey(), java.util.Set.of()).contains(dependency.version()))
                throw new IllegalArgumentException("Finding absent from inventory: " + dependency);
        }
    }

    /**
     * Returns the findings of this scan.
     * @return immutable list of scan findings
     * Postcondition: the event is unchanged.
     */
    @Override public List<Finding> findings() { return List.copyOf(findings); }
    /**
     * Returns the scanner and enrichment messages.
     * @return immutable list of scan diagnostics
     * Postcondition: the event is unchanged.
     */
    @Override public List<String> diagnostics() { return List.copyOf(diagnostics); }
}
