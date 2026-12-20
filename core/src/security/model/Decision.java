package security.model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

/**
 * One JSON-ready decision log entry. Thread safety argument: the record and nested evidence are immutable.
 * @param project watched project path
 * @param source triggering source
 * @param timestamp ISO-8601 decision time
 * @param status scan or deployment outcome
 * @param matchedRules matched rule names in evaluation order
 * @param actions executed commands in execution order
 * @param suppressed skipped actions and diagnostics
 * @param paths dependency path evidence for findings, empty paths indicate no known chain
 * @param activeRelease last confirmed active release, or null
 * @param deployHooks live command outcomes in execution order
 * @param sourceFix source pull request outcome, or null when the action did not run
 * @param sourceReview imported workflow evidence, or null for other decisions
 * @param llmAttempts model request outcomes for the repair under consideration
 * @param llmPatchApproved whether GitHub confirmed the exact verified head was merged
 */
public record Decision(String project, ScanEvent.Source source, String timestamp, String status,
                       List<String> matchedRules, List<String> actions, List<String> suppressed,
                       List<FindingPath> paths, String activeRelease, List<HookResult> deployHooks, SourceFix sourceFix,
                       SourceReview sourceReview, List<LlmAttempt> llmAttempts, boolean llmPatchApproved) {
    /**
     * Takes immutable copies of decision evidence.
     * @param project watched project path
     * @param source triggering source
     * @param timestamp decision time
     * @param status outcome
     * @param matchedRules matching rules
     * @param actions executed actions
     * @param suppressed skipped actions and diagnostics
     * @param paths finding and path pairs
     * @param activeRelease confirmed active release, or null
     * @param deployHooks live command outcomes in execution order
     * @param sourceFix source pull request outcome, or null
     * @param sourceReview imported source evidence, or null
     * @param llmAttempts model request outcomes
     * @param llmPatchApproved approval of the published patch head
     * @throws NullPointerException if any list or its element is null
     * Precondition: every list and list element is nonnull, except that llmAttempts may be null.
     * Postcondition: later input edits cannot change the decision.
     */
    public Decision {
        matchedRules = List.copyOf(matchedRules);
        actions = List.copyOf(actions);
        suppressed = List.copyOf(suppressed);
        paths = List.copyOf(paths);
        deployHooks = List.copyOf(deployHooks);
        llmAttempts = llmAttempts == null ? List.of() : List.copyOf(llmAttempts);
    }

    /**
     * Captures a decision with hooks and optional source evidence.
     * @param project watched project path
     * @param source triggering source
     * @param timestamp ISO-8601 decision time
     * @param status outcome
     * @param matchedRules matching rules
     * @param actions executed actions
     * @param suppressed skipped actions and diagnostics
     * @param paths finding and path pairs
     * @param activeRelease confirmed active release, or null
     * @param deployHooks live command outcomes
     * @param sourceFix source fix outcome, or null
     * @param sourceReview imported source review, or null
     * Precondition: every list and list element is nonnull.
     * Postcondition: later edits to the supplied collections cannot change this decision.
     */
    public Decision(String project, ScanEvent.Source source, String timestamp, String status,
                    List<String> matchedRules, List<String> actions, List<String> suppressed,
                    List<FindingPath> paths, String activeRelease, List<HookResult> deployHooks,
                    SourceFix sourceFix, SourceReview sourceReview) {
        this(project, source, timestamp, status, matchedRules, actions, suppressed, paths, activeRelease,
            deployHooks, sourceFix, sourceReview, List.of(), false);
    }

    /**
     * Captures a decision with no live deployment commands.
     * @param project watched project path
     * @param source triggering source
     * @param timestamp decision time
     * @param status outcome
     * @param matchedRules matching rules
     * @param actions executed actions
     * @param suppressed skipped actions and diagnostics
     * @param paths finding and path pairs
     * @param activeRelease confirmed active release, or null
     * Precondition: every list and list element is nonnull.
     * Postcondition: the decision has an empty live hook history.
     */
    public Decision(String project, ScanEvent.Source source, String timestamp, String status,
                    List<String> matchedRules, List<String> actions, List<String> suppressed,
                    List<FindingPath> paths, String activeRelease) {
        this(project, source, timestamp, status, matchedRules, actions, suppressed, paths, activeRelease, List.of());
    }

    /**
     * Captures a decision with deployment hooks only.
     * @param project watched project path
     * @param source triggering source
     * @param timestamp decision time
     * @param status outcome
     * @param matchedRules matching rules
     * @param actions executed actions
     * @param suppressed skipped actions and diagnostics
     * @param paths finding and path pairs
     * @param activeRelease confirmed active release, or null
     * @param deployHooks live command outcomes
     * Precondition: every list and list element is nonnull.
     * Postcondition: the decision has no source fix outcome.
     */
    public Decision(String project, ScanEvent.Source source, String timestamp, String status,
                    List<String> matchedRules, List<String> actions, List<String> suppressed,
                    List<FindingPath> paths, String activeRelease, List<HookResult> deployHooks) {
        this(project, source, timestamp, status, matchedRules, actions, suppressed, paths, activeRelease,
            deployHooks, null, null);
    }

    /**
     * Returns the names of the rules that matched.
     * @return immutable matched rules
     * Precondition: none. Postcondition: the decision is unchanged.
     */
    @Override public List<String> matchedRules() { return List.copyOf(matchedRules); }
    /**
     * Returns the executed actions.
     * @return immutable actions in execution order
     * Precondition: none. Postcondition: the decision is unchanged.
     */
    @Override public List<String> actions() { return List.copyOf(actions); }
    /**
     * Returns skipped actions and diagnostics.
     * @return immutable suppressions
     * Precondition: none. Postcondition: the decision is unchanged.
     */
    @Override public List<String> suppressed() { return List.copyOf(suppressed); }
    /**
     * Returns the dependency path evidence.
     * @return immutable finding paths
     * Precondition: none. Postcondition: the decision is unchanged.
     */
    @Override public List<FindingPath> paths() { return List.copyOf(paths); }

    /**
     * Captured result of one live deployment command.
     * @param step configured step name
     * @param status passed, failed, or timed_out
     * @param output bounded combined stdout and stderr
     */
    public record HookResult(String step, String status, String output) { }

    /**
     * Bounded evidence from one model request.
     * @param model configured model identifier
     * @param outcome request or validation outcome
     * @param elapsedSeconds elapsed request and validation time in seconds
     * @param reason diagnostic for a rejected response, or null
     */
    public record LlmAttempt(String model, String outcome, @SerializedName("elapsed_seconds") double elapsedSeconds,
                             String reason) { }

    /**
     * Source fix result at decision time.
     * @param status publishing outcome or merge state
     * @param number pull request number, or null before a pull request exists
     * @param url pull request URL, or null before a pull request exists
     * @param message summary of the outcome
     */
    public record SourceFix(String status, Long number, String url, String message) { }

    /**
     * Evidence for one dependency and advisory pair. Thread safety argument: the path is
     * an immutable copy and each element is immutable.
     * @param dependency affected package
     * @param advisoryId identifier
     * @param path resolved dependencies along the chain
     */
    public record FindingPath(Dependency dependency, String advisoryId, List<Dependency> path) {
        /**
         * Captures a path snapshot.
         * @param dependency affected package
         * @param advisoryId advisory identifier
         * @param path nonnull chain, empty if unavailable
         * @throws NullPointerException if the path or one of its elements is null
         * Precondition: path and its elements are nonnull.
         * Postcondition: input edits cannot change captured evidence.
         */
        public FindingPath { path = List.copyOf(path); }
        /**
         * Returns the dependency chain.
         * @return immutable chain, empty if unavailable
         * Precondition: none. Postcondition: the path is unchanged.
         */
        @Override public List<Dependency> path() { return List.copyOf(path); }
    }
}
