package io.lumoauth.internal;

import io.lumoauth.aauth.Jwk;
import io.lumoauth.aauth.Jwks;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Supplier;

/**
 * The one cache behind every key set that the SDK reads from a server. Thread-safe.
 *
 * <ul>
 *   <li>A key set is kept for ten minutes, so a key that was withdrawn stops working soon.</li>
 *   <li>When a refresh fails, the known keys stay in use until one hour after the last successful fetch.
 *       After that every call fails with the error of the fetch.</li>
 *   <li>A failed fetch is not repeated for 30 seconds.</li>
 *   <li>Concurrent callers share one fetch. While it runs, a caller with usable keys does not wait.</li>
 *   <li>A key ID that is not in the set causes one fetch, at most every 30 seconds.</li>
 * </ul>
 */
public final class KeySetCache {

    /** How long a key set is kept, at most. */
    public static final Duration TTL = Duration.ofMinutes(10);
    /** How long keys stay usable after the last successful fetch, when every later fetch fails. */
    public static final Duration MAX_AGE_ON_FAILURE = Duration.ofHours(1);
    /** The shortest time between two fetches after a failure, or for an unknown key ID. */
    public static final Duration RETRY_INTERVAL = Duration.ofSeconds(30);

    /** Everything that is known at one moment. A null time means "never". */
    private record State(Jwks keys, Instant fetchedAt, RuntimeException failure, Instant failedAt, Instant forcedAt,
                         boolean invalidated) {
        static final State EMPTY = new State(null, null, null, null, null, false);
    }

    private final Supplier<Jwks> source;
    private final Duration ttl;
    private final Clock clock;
    private final ReentrantLock fetching = new ReentrantLock();
    private volatile State state = State.EMPTY;

    /**
     * @param source reads the key set, and throws when it cannot or when the set is empty
     * @param ttl    null for {@link #TTL}; a longer value is cut to it
     */
    public KeySetCache(Supplier<Jwks> source, Duration ttl, Clock clock) {
        this.source = source;
        this.ttl = ttl == null || ttl.isZero() || ttl.isNegative() || ttl.compareTo(TTL) > 0 ? TTL : ttl;
        this.clock = clock == null ? Clock.systemUTC() : clock;
    }

    /** The current key set. */
    public Jwks get() {
        State seen = state;
        if (fresh(seen)) {
            return seen.keys();
        }
        if (usable(seen)) {
            if (!fetching.tryLock()) {
                return seen.keys();
            }
        } else {
            fetching.lock();
        }
        try {
            State current = state;
            if (fresh(current)) {
                return current.keys();
            }
            if (!within(current.failedAt(), RETRY_INTERVAL)) {
                fetch(current.invalidated());
            }
            return usableKeys();
        } finally {
            fetching.unlock();
        }
    }

    /**
     * The key with this ID. An unknown ID may be a new key, so the set is fetched again. When that fails,
     * the error of the fetch is thrown: nobody can say then whether the key exists.
     */
    public Optional<Jwk> find(String kid) {
        Optional<Jwk> known = get().find(kid);
        if (known.isPresent()) {
            return known;
        }
        fetching.lock();
        try {
            known = usableKeys().find(kid);
            if (known.isPresent()) {
                return known;
            }
            if (!within(state.forcedAt(), RETRY_INTERVAL) && !within(state.failedAt(), RETRY_INTERVAL)) {
                fetch(true);
            }
            if (within(state.failedAt(), RETRY_INTERVAL)) {
                throw state.failure();
            }
            return usableKeys().find(kid);
        } finally {
            fetching.unlock();
        }
    }

    /**
     * Makes the next {@link #get} fetch the set, at most once every 30 seconds. The known keys stay in use
     * when that fetch fails.
     */
    public void invalidate() {
        fetching.lock();
        try {
            State s = state;
            state = new State(s.keys(), s.fetchedAt(), s.failure(), s.failedAt(), s.forcedAt(), true);
        } finally {
            fetching.unlock();
        }
    }

    /** Drops everything, the known keys too. */
    public void clear() {
        fetching.lock();
        try {
            state = State.EMPTY;
        } finally {
            fetching.unlock();
        }
    }

    /** Fetches the set and records the result. The caller holds the lock. */
    private void fetch(boolean forced) {
        State before = state;
        Instant now = clock.instant();
        Instant forcedAt = forced ? now : before.forcedAt();
        try {
            state = new State(source.get(), now, null, null, forcedAt, false);
        } catch (RuntimeException e) {
            if (Thread.currentThread().isInterrupted()) {
                // This caller was stopped. That says nothing about the server.
                throw e;
            }
            state = new State(before.keys(), before.fetchedAt(), e, clock.instant(), forcedAt, before.invalidated());
        }
    }

    private Jwks usableKeys() {
        State s = state;
        if (usable(s)) {
            return s.keys();
        }
        throw s.failure() != null ? s.failure() : new IllegalStateException("the key set was not fetched");
    }

    private boolean fresh(State s) {
        return s.keys() != null && within(s.fetchedAt(), ttl) && !(s.invalidated() && !within(s.forcedAt(), RETRY_INTERVAL));
    }

    private boolean usable(State s) {
        return s.keys() != null && within(s.fetchedAt(), MAX_AGE_ON_FAILURE);
    }

    private boolean within(Instant start, Duration length) {
        return start != null && Duration.between(start, clock.instant()).compareTo(length) < 0;
    }
}
