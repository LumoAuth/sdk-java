package io.lumoauth.internal;

import io.lumoauth.aauth.Jwk;
import io.lumoauth.aauth.Jwks;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class KeySetCacheTest {

    private static final Jwks KEYS = Jwks.of(new Jwk("EC", "P-256", "x", "y", null, null, null, "k1", null));

    @Test
    void concurrentCallersShareOneFetch() throws Exception {
        AtomicInteger fetches = new AtomicInteger();
        CountDownLatch release = new CountDownLatch(1);
        KeySetCache cache = new KeySetCache(() -> {
            fetches.incrementAndGet();
            try {
                release.await(10, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                throw new IllegalStateException(e);
            }
            return KEYS;
        }, null, null);
        List<CompletableFuture<Jwks>> callers = new ArrayList<>();
        List<Thread> threads = new ArrayList<>();
        for (int i = 0; i < 8; i++) {
            CompletableFuture<Jwks> done = new CompletableFuture<>();
            callers.add(done);
            Thread thread = new Thread(() -> done.complete(cache.get()));
            threads.add(thread);
            thread.start();
        }
        for (Thread thread : threads) {
            while (thread.getState() != Thread.State.WAITING && thread.getState() != Thread.State.TIMED_WAITING) {
                Thread.onSpinWait();
            }
        }
        release.countDown();
        for (CompletableFuture<Jwks> caller : callers) {
            assertThat(caller.get(10, TimeUnit.SECONDS)).isSameAs(KEYS);
        }
        assertThat(fetches).hasValue(1);
    }

    @Test
    void invalidateFetchesOnceAndKeepsTheKeysWhenThatFails() {
        AtomicInteger fetches = new AtomicInteger();
        KeySetCache cache = new KeySetCache(() -> {
            if (fetches.incrementAndGet() > 1) {
                throw new IllegalStateException("down");
            }
            return KEYS;
        }, Duration.ofDays(1), Clock.systemUTC());
        cache.get();
        cache.invalidate();
        assertThat(cache.get()).isSameAs(KEYS);
        cache.invalidate();
        assertThat(cache.get()).isSameAs(KEYS);
        assertThat(fetches).hasValue(2);
        // Nobody can say now whether another key exists.
        assertThatThrownBy(() -> cache.find("k2")).hasMessage("down");
        assertThat(cache.find("k1")).isPresent();
        cache.clear();
        assertThatThrownBy(cache::get).hasMessage("down");
    }
}
