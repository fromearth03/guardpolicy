package security.model;

import java.util.Objects;

/**
 * Identity from a signature-verified workflow run delivery. All components are immutable.
 * @param repository configured repository in lowercase owner/name form
 * @param id positive GitHub workflow run ID
 * @param commit full lowercase Git commit SHA
 */
public record WorkflowRun(String repository, long id, String commit) {
    /**
     * Validates the identity before it can be used in a GitHub request.
     * @param repository nonnull configured owner/name
     * @param id positive GitHub workflow run ID
     * @param commit nonnull full Git SHA
     * @throws IllegalArgumentException if the identity is malformed
     * @throws NullPointerException if a required value is null
     * Precondition: repository is a lowercase owner/name, id is positive and commit is a full Git SHA.
     * Postcondition: the identity is valid and immutable.
     */
    public WorkflowRun {
        if (!Objects.requireNonNull(repository).matches("[a-z0-9-]+/[a-z0-9_.-]+")
                || id < 1 || !Objects.requireNonNull(commit).matches("[0-9a-f]{40}"))
            throw new IllegalArgumentException("Invalid workflow run identity");
    }
}
