package security.agent;

import java.nio.file.Path;
import java.util.Objects;
import security.model.ScanEvent.Source;
import security.model.WebhookAlert;

/**
 * Request to take a scan. Thread safety argument: all record components are immutable.
 * @param project absolute normalized directory
 * @param source trigger source
 * @param alert verified alert, or null for a scheduled scan
 */
public record ScanRequest(Path project, Source source, WebhookAlert alert) {
    /**
     * Captures the configured scan request.
     * @param project absolute normalized directory
     * @param source scheduled or webhook
     * @param alert alert required only for WEBHOOK
     * @throws NullPointerException if project or source is null
     * @throws IllegalArgumentException if project or alert does not match the contract
     * Postcondition: the request is safe to hand across threads.
     */
    public ScanRequest {
        Objects.requireNonNull(project);
        Objects.requireNonNull(source);
        if (!project.isAbsolute() || !project.normalize().equals(project) || (source == Source.WEBHOOK) != (alert != null))
            throw new IllegalArgumentException("Invalid scan request");
    }
}
