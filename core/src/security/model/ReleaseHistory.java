package security.model;

import java.util.*;

/**
 * AF: releases are ordered by staging time. Active identifies the current release and rollback
 * target identifies the prior release of an uncommitted activation.
 * RI: release names are unique and nonblank, active is in history, and a rollback target
 * precedes and differs from active. Safety from rep exposure: only Strings and snapshot lists escape.
 * Thread safety argument: synchronizing each operation serializes representation reads and changes.
 */
public final class ReleaseHistory {
    private final List<String> releases = new ArrayList<>();
    private String active;
    private String rollbackTarget;

    /**
     * Starts a history from an observed active release.
     * @param baseline nonblank current release name
     * @throws IllegalArgumentException if baseline is null or blank
     * Precondition: baseline is nonnull and nonblank.
     * Postcondition: the baseline is active and history contains one release.
     */
    public ReleaseHistory(String baseline) {
        if (baseline == null || baseline.isBlank()) throw new IllegalArgumentException("Missing baseline release");
        releases.add(baseline);
        active = baseline;
        assert checkRep();
    }

    private boolean checkRep() {
        return releases.stream().noneMatch(String::isBlank) && new HashSet<>(releases).size() == releases.size()
            && releases.contains(active) && (rollbackTarget == null
                || (releases.contains(rollbackTarget) && releases.indexOf(rollbackTarget) < releases.indexOf(active)));
    }

    /**
     * Records a fresh candidate.
     * @param name nonblank release name absent from history
     * @throws IllegalArgumentException if name is blank, null or already present
     * Precondition: name is nonnull, nonblank and absent from history.
     * Postcondition: candidate is appended and active remains the same.
     */
    public synchronized void stage(String name) {
        assert checkRep();
        try {
            if (name == null || name.isBlank() || releases.contains(name))
                throw new IllegalArgumentException("Candidate name must be fresh");
            releases.add(name);
        } finally { assert checkRep(); }
    }

    /**
     * Records activation after the release tool changes the pointer.
     * @param candidate previously staged release after the current active release
     * @throws IllegalStateException if there is an uncommitted activation or the candidate is out of order
     * Precondition: no activation is in progress and candidate was staged after the active release.
     * Postcondition: candidate is active and the prior release is available for rollback.
     */
    public synchronized void activate(String candidate) {
        assert checkRep();
        try {
            if (rollbackTarget != null || releases.indexOf(candidate) <= releases.indexOf(active))
                throw new IllegalStateException("Expected a newer staged release");
            rollbackTarget = active;
            active = candidate;
        } finally { assert checkRep(); }
    }

    /**
     * Records successful post-activation verification.
     * @throws IllegalStateException if no activation is in progress
     * Precondition: an activation is in progress.
     * Postcondition: the active release is finalized.
     */
    public synchronized void commit() {
        assert checkRep();
        try {
            if (rollbackTarget == null) throw new IllegalStateException("No activation to finalize");
            rollbackTarget = null;
        } finally { assert checkRep(); }
    }

    /**
     * Records reactivation of the prior release.
     * @throws IllegalStateException if no activation is in progress
     * Precondition: an activation is in progress.
     * Postcondition: the prior release is active and staging order is preserved.
     */
    public synchronized void rollback() {
        assert checkRep();
        try {
            if (rollbackTarget == null) throw new IllegalStateException("No activation to roll back");
            active = rollbackTarget;
            rollbackTarget = null;
        } finally { assert checkRep(); }
    }

    /**
     * Returns the release that is currently active.
     * @return active release name
     * Precondition: none.
     * Postcondition: the history is unchanged.
     */
    public synchronized String active() {
        assert checkRep();
        String name = active;
        assert checkRep();
        return name;
    }

    /**
     * Returns all known releases in staging order.
     * @return immutable staging order
     * Precondition: none.
     * Postcondition: the history is unchanged.
     */
    public synchronized List<String> releases() {
        assert checkRep();
        var copy = List.copyOf(releases);
        assert checkRep();
        return copy;
    }
}
