package io.lumoauth.verify;

/**
 * Remembers the {@code jti} of DPoP proofs, so a proof is accepted once. One process can use
 * {@link InMemoryDpopReplayCache}; several replicas need a shared store (Redis, a database).
 */
@FunctionalInterface
public interface DpopReplayCache {

    /**
     * Records {@code key} for {@code ttlSeconds}.
     *
     * @return true when the key was not seen before, false for a replay
     */
    boolean add(String key, long ttlSeconds);
}
