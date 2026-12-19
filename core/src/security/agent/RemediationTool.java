package security.agent;

import java.io.IOException;
import java.nio.file.Path;
import java.util.Optional;
import java.util.List;
import java.util.Set;
import security.model.Decision;
import security.model.Dependency;
import security.model.LlmPatch;
import security.model.ScanEvent;

/** Sandbox operations. Implementations shared by workers must support independent projects concurrently. */
public interface RemediationTool {
    /**
     * Stages a candidate and starts an exclusive transaction on the release store.
     * @param baseline complete authorized baseline scan of a configured sandbox
     * @param approvedPackages exact affected dependencies authorized for staging
     * @return open transaction; caller must close it
     * @throws NoUpdateException if none of the approved packages can be updated
     * @throws IOException if staging or locking fails
     * @throws InterruptedException if cancelled before the transaction is returned
     * Postcondition: the baseline remains active and the candidate can be checked.
     */
    ReleaseTransaction stage(ScanEvent baseline, Set<Dependency> approvedPackages)
        throws IOException, InterruptedException;

    /**
     * Opens the existing candidate for an LLM patch review, if one was published for this baseline.
     * @param baseline current baseline observation
     * @return pending review transaction, which the caller must close
     * @throws IOException if the review transaction could not be opened
     * @throws InterruptedException on cancellation
     */
    default Optional<ReleaseTransaction> resumeReview(ScanEvent baseline) throws IOException, InterruptedException {
        return Optional.empty();
    }

    /** Reports that no approved package has a usable update. No candidate exists in this case. */
    final class NoUpdateException extends IOException {
        private final List<String> reasons;

        /**
         * Keeps one reason for each package.
         * @param reasons nonnull reasons, defensively copied
         * Precondition: reasons and every element are nonnull.
         * Postcondition: later edits to the input list cannot change the reasons.
         */
        public NoUpdateException(List<String> reasons) {
            super("No update is possible: " + String.join("; ", reasons));
            this.reasons = List.copyOf(reasons);
        }

        /**
         * Returns the reasons in package order.
         * @return immutable list
         * Precondition: none.
         * Postcondition: this exception is unchanged.
         */
        public List<String> reasons() { return reasons; }
    }

    /** A release session confined to the project worker that opened it. */
    interface ReleaseTransaction extends AutoCloseable {
        /**
         * Names the staged candidate release.
         * @return staged release name
         * Postcondition: the transaction is unchanged.
         */
        String candidateName();
        /**
         * Locates the staged inventory so that it can be rescanned.
         * @return staged inventory directory
         * Postcondition: the transaction is unchanged.
         */
        Path inventoryPath();

        /**
         * Explains which affected packages the candidate does not update.
         * @return immutable reasons, empty when every affected package was updated
         */
        default List<String> skipped() { return List.of(); }

        /**
         * Reports whether the candidate includes a cross-major update.
         * @return true if the staged plan includes a newer major version
         * Postcondition: the transaction is unchanged.
         */
        default boolean majorUpgrade() { return false; }

        /**
         * Reports whether the transaction can request source repair for the isolated test hook.
         * @return true if this transaction can request a proposal
         * Postcondition: the transaction is unchanged.
         */
        default boolean llmAvailable() { return false; }

        /**
         * Describes a cooldown that prevented or followed a repair request.
         * @return recorded reason, or null when none was reported
         */
        default String llmUnavailableReason() { return null; }

        /**
         * Returns the recorded outcomes for the candidate's model requests.
         * @return immutable attempt evidence, possibly empty
         */
        default List<Decision.LlmAttempt> llmAttempts() { return List.of(); }

        /**
         * Returns the review status checked directly against GitHub.
         * @return the candidate's PR review status, or null for a newly staged candidate
         */
        default Decision.SourceFix llmReview() { return null; }

        /**
         * Requests and stages one source repair without executing candidate code.
         * A repeated call replaces the previous proposal, whose tests failed with the given output.
         * @param testOutput captured output from the latest failed isolated test
         * @return applied proposal, or empty when no proposal was applied
         * @throws IOException if the repair operation fails
         * @throws InterruptedException on cancellation
         * Postcondition: the baseline remains active and any repaired candidate is review-only.
         */
        default Optional<LlmPatch> llmRepair(String testOutput) throws IOException, InterruptedException {
            return Optional.empty();
        }

        /**
         * Reports the final test outcome, so that only a tested proposal can be reused later.
         * @param testsPassed whether the isolated tests passed with the last applied proposal
         * @throws IOException if the outcome cannot be recorded
         * @throws InterruptedException on cancellation
         * Precondition: llmRepair returned a proposal. Postcondition: no further repair can be requested.
         */
        default void llmResult(boolean testsPassed) throws IOException, InterruptedException { }

        /**
         * Runs operator-owned tests on the staged candidate.
         * @return true if tests passed
         * @throws IOException if execution fails
         * @throws InterruptedException on cancellation
         * Postcondition: the active pointer is unchanged.
         */
        boolean test() throws IOException, InterruptedException;

        /**
         * Runs the preflight health check after successful tests.
         * @return true if the candidate passed the check
         * @throws IOException if the operation fails
         * @throws InterruptedException on cancellation
         * Postcondition: the active pointer is unchanged.
         */
        boolean preflight() throws IOException, InterruptedException;

        /**
         * Switches the active pointer after verification and policy approval.
         * @throws IOException if the switch cannot be confirmed
         * @throws InterruptedException on cancellation
         * Postcondition: the candidate is tentatively active.
         */
        void activate() throws IOException, InterruptedException;

        /**
         * Checks post-activation health.
         * @return true if the tentatively active candidate is healthy
         * @throws IOException if the operation fails
         * @throws InterruptedException on cancellation
         * Postcondition: release selection is unchanged.
         */
        boolean health() throws IOException, InterruptedException;

        /**
         * Finalizes a healthy tentative activation.
         * @throws IOException if the operation cannot be confirmed
         * @throws InterruptedException on cancellation
         * Postcondition: the candidate remains active.
         */
        void commit() throws IOException, InterruptedException;

        /**
         * Reactivates the previous release during a tentative activation.
         * @throws IOException if the operation fails
         * @throws InterruptedException on cancellation
         * Postcondition: the baseline is active.
         */
        void rollback() throws IOException, InterruptedException;

        /**
         * Releases the lock and restores the baseline if activation is outstanding.
         * @throws IOException if process shutdown fails
         * Postcondition: no tentative activation or held lock remains on success.
         */
        @Override void close() throws IOException;
    }
}
