package security.model;

import java.nio.file.Path;
import java.util.Objects;
import java.util.Optional;

/**
 * AF: the latest scan provides current findings, scan time and security health for one project.
 * When failed is set, the project is no longer being scanned and the latest scan is history.
 * RI: the project path is absolute and normalized, and any current scan belongs to that project.
 * Safety from rep exposure: the only exposed objects are immutable scan snapshots.
 * Thread safety argument: all accesses to the current observation and flag synchronize on this object.
 */
public final class ProjectSecurityState {
    private final Path project;
    private ScanEvent latest;
    private boolean failed;

    /** Security health of the latest known inventory. */
    public enum Health {
        /** Scanning stopped after a crash, so earlier results may be out of date. */
        FAILED,
        /** No scan has been recorded. */
        UNKNOWN,
        /** The latest scan did not cover the whole inventory or advisory lookup. */
        INCOMPLETE,
        /** The latest complete scan has at least one finding. */
        FINDINGS,
        /** The latest complete scan has no findings. */
        CLEAN
    }

    /**
     * Initializes a project with unknown health.
     * @param project nonnull absolute project path
     * @throws IllegalArgumentException if project is relative
     * @throws NullPointerException if project is null
     * Precondition: project is nonnull and absolute.
     * Postcondition: no scan has been observed.
     */
    public ProjectSecurityState(Path project) {
        this.project = project.normalize();
        if (!this.project.isAbsolute()) throw new IllegalArgumentException("Expected absolute project path");
        assert checkRep();
    }

    private boolean checkRep() {
        return project.isAbsolute() && project.equals(project.normalize())
            && (latest == null || latest.project().equals(project));
    }

    /**
     * Records a scan if it is at least as recent as the current observation.
     * @param event nonnull scan for this project
     * @return true if the snapshot became current
     * @throws IllegalArgumentException if the scan is for a different project
     * @throws NullPointerException if event is null
     * Postcondition: the latest scan timestamp never moves backward.
     */
    public synchronized boolean record(ScanEvent event) {
        assert checkRep();
        try {
            if (!project.equals(Objects.requireNonNull(event).project()))
                throw new IllegalArgumentException("Scan project does not match worker project");
            if (latest != null && event.timestamp().isBefore(latest.timestamp())) return false;
            latest = event;
            return true;
        } finally { assert checkRep(); }
    }

    /**
     * Marks the project as no longer being scanned.
     * Precondition: none.
     * Postcondition: health is FAILED for the rest of this object's lifetime.
     */
    public synchronized void fail() {
        assert checkRep();
        failed = true;
        assert checkRep();
    }

    /**
     * Returns the most recent accepted scan.
     * @return latest immutable observation if present
     * Precondition: none.
     * Postcondition: the project is unchanged.
     */
    public synchronized Optional<ScanEvent> latest() {
        assert checkRep();
        var snapshot = Optional.ofNullable(latest);
        assert checkRep();
        return snapshot;
    }

    /**
     * Derives health from the failure flag and the latest scan: FAILED after a crash, UNKNOWN without
     * a scan, INCOMPLETE for an incomplete scan, FINDINGS for a complete scan with findings, otherwise CLEAN.
     * @return current security health
     * Precondition: none.
     * Postcondition: the project is unchanged.
     */
    public synchronized Health health() {
        assert checkRep();
        Health result = failed ? Health.FAILED : latest == null ? Health.UNKNOWN : !latest.complete() ? Health.INCOMPLETE
            : latest.findings().isEmpty() ? Health.CLEAN : Health.FINDINGS;
        assert checkRep();
        return result;
    }
}
