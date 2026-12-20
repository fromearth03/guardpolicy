package security.model;

import java.util.*;
import java.util.concurrent.locks.ReentrantReadWriteLock;

/**
 * AF: a shared lookup of the most recently registered advisory evidence per ID.
 * RI: each map key equals the stored advisory's ID and there are no null entries.
 * Safety from rep exposure: records are immutable and snapshots copy the map.
 * Thread safety argument: every read and write holds the corresponding lock. A put replaces
 * evidence for only its own ID. A snapshot copies entries while holding the read lock.
 */
public final class AdvisoryRegistry {
    private final Map<String, Advisory> advisories = new HashMap<>();
    private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();

    /** Constructs an empty registry. Precondition: none. Postcondition: no IDs are registered. */
    public AdvisoryRegistry() { assert checkRep(); }

    private boolean checkRep() {
        return advisories.entrySet().stream().allMatch(entry ->
            entry.getValue() != null && entry.getValue().id().equals(entry.getKey()));
    }

    /**
     * Records all supplied evidence in one write transaction.
     * @param observations nonnull collection of nonnull advisories, stable during the call
     * @throws NullPointerException if the collection or an advisory is null
     * Precondition: observations and every element are nonnull, and the collection is stable during the call.
     * Postcondition: each ID has the last evidence for that ID in the batch.
     */
    public void registerAll(Collection<Advisory> observations) {
        lock.writeLock().lock();
        try {
            assert checkRep();
            for (Advisory advisory : List.copyOf(observations)) advisories.put(advisory.id(), advisory);
        } finally {
            try { assert checkRep(); } finally { lock.writeLock().unlock(); }
        }
    }

    /**
     * Copies the registry under the read lock.
     * @return immutable point-in-time snapshot keyed by advisory ID
     * Precondition: none.
     * Postcondition: the registry is unchanged.
     */
    public Map<String, Advisory> snapshot() {
        lock.readLock().lock();
        try {
            assert checkRep();
            var copy = Map.copyOf(advisories);
            assert checkRep();
            return copy;
        } finally {
            lock.readLock().unlock();
        }
    }
}
