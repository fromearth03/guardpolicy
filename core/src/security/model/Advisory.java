package security.model;

import java.util.List;

/**
 * Advisory evidence for a matched package. Null scores and flags represent unknown values.
 * Thread safety argument: all components are immutable, with immutable copies of input lists.
 * @param id advisory identifier
 * @param cve preferred CVE, or null
 * @param aliases alternate advisory identifiers
 * @param cvss CVSS score or null
 * @param epss EPSS probability or null
 * @param kev known exploitation flag or null
 * @param publicExploit public exploit flag or null
 * @param fixedVersions published fix versions reported by the feed
 */
public record Advisory(String id, String cve, List<String> aliases, Double cvss, Double epss,
                       Boolean kev, Boolean publicExploit, List<String> fixedVersions) {
    /**
     * Takes an immutable snapshot of advisory evidence.
     * @param id nonblank policy-compatible advisory identifier
     * @param cve a policy-compatible CVE, or null
     * @param aliases nonnull alternate IDs
     * @param cvss null or a finite score in [0, 10]
     * @param epss null or a finite probability in [0, 1]
     * @param kev known exploitation flag or null
     * @param publicExploit reported exploit availability or null
     * @param fixedVersions nonnull list of fix versions
     * @throws IllegalArgumentException for invalid IDs or scores
     * @throws NullPointerException if either list or an element is null
     * Precondition: id is valid, scores are null or in range, and both lists and their elements are nonnull.
     * Postcondition: later edits to the inputs cannot change the advisory.
     */
    public Advisory {
        if (!validId(id) || (cve != null && !validId(cve)) || !validScore(cvss, 10) || !validScore(epss, 1))
            throw new IllegalArgumentException("Invalid advisory identifier or score");
        aliases = List.copyOf(aliases);
        fixedVersions = List.copyOf(fixedVersions);
    }

    /**
     * Returns the alternate advisory identifiers.
     * @return immutable copy of alternate identifiers
     * Precondition: none. Postcondition: the advisory is unchanged.
     */
    @Override public List<String> aliases() { return List.copyOf(aliases); }
    /**
     * Returns the fix versions reported by the feed.
     * @return immutable copy of fix versions
     * Precondition: none. Postcondition: the advisory is unchanged.
     */
    @Override public List<String> fixedVersions() { return List.copyOf(fixedVersions); }

    private static boolean validId(String id) {
        return id != null && id.matches("[A-Za-z0-9][A-Za-z0-9._:-]{0,159}");
    }

    private static boolean validScore(Double value, double max) {
        return value == null || (Double.isFinite(value) && value >= 0 && value <= max);
    }
}
