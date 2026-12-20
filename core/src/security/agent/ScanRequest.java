package security.agent;

import java.nio.file.Path;
import java.util.Objects;
import security.model.ScanEvent.Source;
import security.model.WebhookAlert;
import security.model.WorkflowRun;

/**
 * Request to take a scan. Thread safety argument: all record components are immutable.
 * @param project absolute normalized directory
 * @param source trigger source
 * @param alert verified alert, or null for a scheduled scan
 * @param run verified source review workflow identity, or null for dependency scans
 */
public record ScanRequest(Path project, Source source, WebhookAlert alert, WorkflowRun run) {
    /**
     * Captures the configured scan request.
     * @param project absolute normalized directory
     * @param source scheduled or webhook
     * @param alert alert required only for WEBHOOK
     * @param run workflow identity required only for SOURCE_REVIEW
     * @throws NullPointerException if project or source is null
     * @throws IllegalArgumentException if project or alert does not match the contract
     * Precondition: project is absolute and normalized, alert is nonnull exactly for WEBHOOK and run is nonnull exactly for SOURCE_REVIEW.
     * Postcondition: the request is safe to hand across threads.
     */
    public ScanRequest {
        Objects.requireNonNull(project);
        Objects.requireNonNull(source);
        if (!project.isAbsolute() || !project.normalize().equals(project) || (source == Source.WEBHOOK) != (alert != null)
                || (source == Source.SOURCE_REVIEW) != (run != null))
            throw new IllegalArgumentException("Invalid scan request");
    }

    /**
     * Captures a request to scan dependencies.
     * @param project absolute normalized directory
     * @param source schedule or webhook trigger
     * @param alert verified alert, or null for a scheduled scan
     * Precondition: project is absolute and normalized; source is SCHEDULE or WEBHOOK; alert is nonnull exactly when source is WEBHOOK.
     * Postcondition: the request has no workflow identity.
     */
    public ScanRequest(Path project, Source source, WebhookAlert alert) { this(project, source, alert, null); }
}
