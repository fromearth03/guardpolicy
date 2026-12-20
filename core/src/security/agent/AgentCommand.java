package security.agent;

import java.io.IOException;
import security.Engine.Action;

/**
 * Executable interpretation of a whitelisted DSL action. Thread safety argument: command
 * objects are stateless and execution state belongs to one worker and one observation.
 */
sealed interface AgentCommand {
    /**
     * Interprets this action in the current worker.
     * @param context nonnull current command state
     * @throws IOException if an external operation fails
     * @throws InterruptedException on cancellation
     * Postcondition: the action or the reason it was skipped is accounted for.
     */
    void execute(CommandContext context) throws IOException, InterruptedException;

    /**
     * Maps a DSL action to its executable command.
     * @param action nonnull whitelisted action
     * @return executable form of the DSL action
     * @throws NullPointerException if action is null
     * Postcondition: construction performs no action.
     */
    static AgentCommand from(Action action) {
        return switch (action) {
            case block_deployment -> new BlockDeployment();
            case alert -> new Alert();
            case urgent_review -> new UrgentReview();
            case isolate -> new Isolate();
            case stage_patch -> new ApplyUpdate();
            case llm_repair -> new RepairUpgrade();
            case manual_review -> new ManualReview();
            case deploy_patch -> new Promote();
            case open_fix_pr -> new OpenFixPr();
            case rollback -> new Rollback();
        };
    }

    /**
     * Limits workflow artifacts to publishing human review requests.
     * @param action proposed policy action
     * @return whether the action can run on source review evidence alone
     */
    static boolean supportsSourceReview(Action action) {
        return action == Action.alert || action == Action.urgent_review || action == Action.manual_review;
    }

    /** Records the block on unsafe deployment. */
    record BlockDeployment() implements AgentCommand {
        /** @param context current scan. Precondition: context is nonnull. Postcondition: deployment block is recorded. */
        @Override public void execute(CommandContext context) { context.record(Action.block_deployment); }
    }

    /** Publishes an alert in the decision log. */
    record Alert() implements AgentCommand {
        /** @param context current scan. Precondition: context is nonnull. Postcondition: an alert is recorded. */
        @Override public void execute(CommandContext context) { context.record(Action.alert); }
    }

    /** Publishes an urgent review request. */
    record UrgentReview() implements AgentCommand {
        /** @param context current scan. Precondition: context is nonnull. Postcondition: urgent review is recorded. */
        @Override public void execute(CommandContext context) { context.record(Action.urgent_review); }
    }

    /** Records the policy request to isolate the affected project. */
    record Isolate() implements AgentCommand {
        /** @param context current scan. Precondition: context is nonnull. Postcondition: an isolation request is recorded. */
        @Override public void execute(CommandContext context) { context.record(Action.isolate); }
    }

    /** Publishes a manual review request. */
    record ManualReview() implements AgentCommand {
        /** @param context current scan. Precondition: context is nonnull. Postcondition: manual review is recorded. */
        @Override public void execute(CommandContext context) { context.record(Action.manual_review); }
    }

    /** Prepares a candidate and runs the verification workflow. */
    record ApplyUpdate() implements AgentCommand {
        /**
         * @param context current scan with evaluated findings
         * @throws IOException if a release operation fails
         * @throws InterruptedException on cancellation
         * Precondition: context holds an evaluated scan. Postcondition: a policy-approved candidate is checked or the reason for skipping is recorded.
         */
        @Override public void execute(CommandContext context) throws IOException, InterruptedException {
            context.stage();
        }
    }

    /** Activates a verified candidate and decides its fate after the health check. */
    record Promote() implements AgentCommand {
        /**
         * @param context current candidate with an open verification transaction
         * @throws IOException if the activation cannot be completed
         * @throws InterruptedException on cancellation
         * Precondition: context has an open transaction. Postcondition: the candidate is committed or the baseline is restored on a failed check.
         */
        @Override public void execute(CommandContext context) throws IOException, InterruptedException {
            context.promote();
        }
    }

    /** Requests a repair and retests it through the isolated test hook. */
    record RepairUpgrade() implements AgentCommand {
        /**
         * @param context staged candidate with a failed isolated test
         * @throws InterruptedException on cancellation
         * Precondition: a staged test has failed. Postcondition: the attempt and any retest are recorded, with the baseline still active.
         */
        @Override public void execute(CommandContext context) throws InterruptedException {
            context.repairUpgrade();
        }
    }

    /** Publishes the source fix after the release transaction has closed. */
    record OpenFixPr() implements AgentCommand {
        /**
         * @param context current decision with a committed release or a verified LLM patch
         * @throws InterruptedException on cancellation
         * Precondition: the release transaction has closed. Postcondition: the source fix outcome is recorded independently of promotion.
         */
        @Override public void execute(CommandContext context) throws InterruptedException {
            context.openFixPr();
        }
    }

    /** Restores the prior release following a failed activation check. */
    record Rollback() implements AgentCommand {
        /**
         * @param context open transaction with a tentatively activated candidate
         * @throws IOException if restoration cannot be confirmed
         * @throws InterruptedException on cancellation
         * Precondition: a candidate is tentatively active. Postcondition: the baseline is active and rollback is recorded on success.
         */
        @Override public void execute(CommandContext context) throws IOException, InterruptedException {
            context.rollback();
        }
    }
}
