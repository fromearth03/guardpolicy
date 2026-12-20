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
 * @param sourceReview imported workflow evidence, or null for a dependency scan
 */
public record ScanEvent(Source source, Path project, List<Finding> findings, Instant timestamp,
                        DependencyInventory inventory, DependencyGraph graph, boolean complete,
                        List<String> diagnostics, String activeRelease, WebhookAlert alert, SourceReview sourceReview) {
    /** Input that triggered a project scan. */
    public enum Source {
        /** The periodic timer or a one-shot request. */
        SCHEDULE,
        /** A signature-verified Dependabot alert. */
        WEBHOOK,
        /** A signature-verified source review workflow completion. */
        SOURCE_REVIEW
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
     * @param sourceReview workflow evidence if and only if the source is SOURCE_REVIEW
     * @throws NullPointerException if a required input is null
     * @throws IllegalArgumentException if the project, alert, or finding contradicts the scan
     * Precondition: required inputs are nonnull, project is absolute and normalized, and every finding is in the inventory;
     * alert is nonnull exactly for WEBHOOK and sourceReview is nonnull exactly for SOURCE_REVIEW;
     * a SOURCE_REVIEW event has no findings, no active release and complete is true; activeRelease is null or nonblank.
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
                || (source == Source.SOURCE_REVIEW) != (sourceReview != null)
                || (sourceReview != null && (!findings.isEmpty() || activeRelease != null || !complete))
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
     * Captures a dependency scan.
     * @param source schedule or webhook trigger
     * @param project absolute watched directory
     * @param findings findings present in the inventory
     * @param timestamp observation time
     * @param inventory scanned inventory
     * @param graph dependency edges
     * @param complete lookup and inventory coverage
     * @param diagnostics scanner messages
     * @param activeRelease sandbox baseline, or null
     * @param alert verified Dependabot metadata, or null
     * Precondition: source, project, findings, timestamp, inventory, graph and diagnostics are nonnull, project is absolute and normalized, alert is nonnull exactly when source is WEBHOOK, and every finding is in the inventory.
     * Postcondition: later edits to the supplied collections cannot change this event.
     */
    public ScanEvent(Source source, Path project, List<Finding> findings, Instant timestamp,
                     DependencyInventory inventory, DependencyGraph graph, boolean complete,
                     List<String> diagnostics, String activeRelease, WebhookAlert alert) {
        this(source, project, findings, timestamp, inventory, graph, complete, diagnostics, activeRelease, alert, null);
    }

    /**
     * Returns the findings of this scan.
     * @return immutable list of scan findings
     * Precondition: none. Postcondition: the event is unchanged.
     */
    @Override public List<Finding> findings() { return List.copyOf(findings); }
    /**
     * Returns the scanner and enrichment messages.
     * @return immutable list of scan diagnostics
     * Precondition: none. Postcondition: the event is unchanged.
     */
    @Override public List<String> diagnostics() { return List.copyOf(diagnostics); }
}
