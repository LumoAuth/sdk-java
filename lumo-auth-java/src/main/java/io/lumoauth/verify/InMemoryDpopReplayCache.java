package io.lumoauth.verify;

import java.time.Clock;
import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * A {@link DpopReplayCache} in the memory of one process. Thread-safe.
 *
 * <p>The cache is bounded: it holds at most {@link #DEFAULT_MAX_ENTRIES} values (or the number given
 * to the constructor) that have not expired. A full cache answers false for a new value, so the proof
 * is refused. It never forgets a value early to make room, because a forgotten value could be sent again.
 */
public final class InMemoryDpopReplayCache implements DpopReplayCache {

    /** The default bound of the cache. */
    public static final int DEFAULT_MAX_ENTRIES = 100_000;

    private final Map<String, Long> seen = new ConcurrentHashMap<>();
    private final Clock clock;
    private final int maxEntries;

    public InMemoryDpopReplayCache() {
        this(Clock.systemUTC());
    }

    public InMemoryDpopReplayCache(Clock clock) {
        this(clock, DEFAULT_MAX_ENTRIES);
    }

    /** @param maxEntries the most values that the cache holds at one time; at least 1 */
    public InMemoryDpopReplayCache(Clock clock, int maxEntries) {
        if (maxEntries < 1) {
            throw new IllegalArgumentException("maxEntries must be at least 1");
        }
        this.clock = clock;
        this.maxEntries = maxEntries;
    }

    @Override
    public boolean add(String key, long ttlSeconds) {
        long now = clock.millis();
        if (seen.size() > 0 && seen.size() % 256 == 0) {
            prune(now);
        }
        if (seen.size() >= maxEntries) {
            prune(now);
            if (seen.size() >= maxEntries && !seen.containsKey(key)) {
                // Full of values that are still valid: refuse, never forget one early.
                return false;
            }
        }
        long expiresAt = now + ttlSeconds * 1000;
        boolean[] fresh = {false};
        seen.compute(key, (k, existing) -> {
            if (existing != null && existing > now) {
                return existing;
            }
            fresh[0] = true;
            return expiresAt;
        });
        return fresh[0];
    }

    private void prune(long now) {
        for (Iterator<Map.Entry<String, Long>> it = seen.entrySet().iterator(); it.hasNext(); ) {
            if (it.next().getValue() <= now) {
                it.remove();
            }
        }
    }
}
