package io.lumoauth.verify;

import java.time.Clock;
import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** A {@link DpopReplayCache} in the memory of one process. Thread-safe. */
public final class InMemoryDpopReplayCache implements DpopReplayCache {

    private final Map<String, Long> seen = new ConcurrentHashMap<>();
    private final Clock clock;

    public InMemoryDpopReplayCache() {
        this(Clock.systemUTC());
    }

    public InMemoryDpopReplayCache(Clock clock) {
        this.clock = clock;
    }

    @Override
    public boolean add(String key, long ttlSeconds) {
        long now = clock.millis();
        if (seen.size() > 0 && seen.size() % 256 == 0) {
            prune(now);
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
