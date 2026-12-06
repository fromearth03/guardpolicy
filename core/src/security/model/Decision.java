package security.model;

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
 */
public record Decision(String project, ScanEvent.Source source, String timestamp, String status,
                       List<String> matchedRules, List<String> actions, List<String> suppressed,
                       List<FindingPath> paths, String activeRelease, List<HookResult> deployHooks) {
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
     * @throws NullPointerException if any list or its element is null
     * Postcondition: later input edits cannot change the decision.
     */
    public Decision {
        matchedRules = List.copyOf(matchedRules);
        actions = List.copyOf(actions);
        suppressed = List.copyOf(suppressed);
        paths = List.copyOf(paths);
        deployHooks = List.copyOf(deployHooks);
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
     * Postcondition: the decision has an empty live hook history.
     */
    public Decision(String project, ScanEvent.Source source, String timestamp, String status,
                    List<String> matchedRules, List<String> actions, List<String> suppressed,
                    List<FindingPath> paths, String activeRelease) {
        this(project, source, timestamp, status, matchedRules, actions, suppressed, paths, activeRelease, List.of());
    }

    /**
     * Returns the names of the rules that matched.
     * @return immutable matched rules
     * Postcondition: the decision is unchanged.
     */
    @Override public List<String> matchedRules() { return List.copyOf(matchedRules); }
    /**
     * Returns the executed actions.
     * @return immutable actions in execution order
     * Postcondition: the decision is unchanged.
     */
    @Override public List<String> actions() { return List.copyOf(actions); }
    /**
     * Returns skipped actions and diagnostics.
     * @return immutable suppressions
     * Postcondition: the decision is unchanged.
     */
    @Override public List<String> suppressed() { return List.copyOf(suppressed); }
    /**
     * Returns the dependency path evidence.
     * @return immutable finding paths
     * Postcondition: the decision is unchanged.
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
         * Postcondition: input edits cannot change captured evidence.
         */
        public FindingPath { path = List.copyOf(path); }
        /**
         * Returns the dependency chain.
         * @return immutable chain, empty if unavailable
         * Postcondition: the path is unchanged.
         */
        @Override public List<Dependency> path() { return List.copyOf(path); }
    }
}
