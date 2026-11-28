package io.lumoauth.model;

import io.lumoauth.errors.LumoAuthValidationException;

import java.time.Clock;
import java.time.Duration;

/**
 * How to poll the token endpoint for a device code or a CIBA {@code auth_req_id}.
 *
 * <p>The poller waits {@code interval} before each request (5 seconds when not set), keeps polling on
 * {@code authorization_pending}, adds 5 seconds to the interval on {@code slow_down} (RFC 8628 §3.5),
 * and stops at {@code expiresIn} after the start (30 minutes when not set). Interrupting the thread
 * stops it too.
 *
 * @param client    how the client authenticates, as when it started the flow
 * @param interval  the wait between polls; at least 1 second
 * @param expiresIn the longest total wait
 * @param clock     the clock that measures the deadline (tests)
 * @param sleeper   how the poller waits (tests)
 */
public record TokenPollOptions(ClientAuthentication client, Duration interval, Duration expiresIn, Clock clock, Sleeper sleeper) {

    /** The wait when the server names no interval (RFC 8628 §3.2). */
    public static final Duration DEFAULT_INTERVAL = Duration.ofSeconds(5);
    /** What {@code slow_down} adds to the interval. */
    public static final Duration SLOW_DOWN_STEP = Duration.ofSeconds(5);
    /** The deadline when none is given. */
    public static final Duration DEFAULT_EXPIRES_IN = Duration.ofMinutes(30);

    /** Waits for a duration; the real one is {@code Thread.sleep}. */
    @FunctionalInterface
    public interface Sleeper {
        void sleep(Duration duration) throws InterruptedException;
    }

    public TokenPollOptions {
        if (client == null) {
            throw new LumoAuthValidationException("client authentication is required to poll the token endpoint");
        }
        interval = interval == null || interval.isNegative() || interval.isZero() ? DEFAULT_INTERVAL
            : interval.compareTo(Duration.ofSeconds(1)) < 0 ? Duration.ofSeconds(1) : interval;
        expiresIn = expiresIn == null || expiresIn.isNegative() || expiresIn.isZero() ? DEFAULT_EXPIRES_IN : expiresIn;
        clock = clock == null ? Clock.systemUTC() : clock;
        sleeper = sleeper == null ? d -> Thread.sleep(d.toMillis()) : sleeper;
    }

    public static TokenPollOptions of(ClientAuthentication client) {
        return new TokenPollOptions(client, null, null, null, null);
    }

    public TokenPollOptions interval(Duration value) {
        return new TokenPollOptions(client, value, expiresIn, clock, sleeper);
    }

    public TokenPollOptions expiresIn(Duration value) {
        return new TokenPollOptions(client, interval, value, clock, sleeper);
    }

    public TokenPollOptions clock(Clock value) {
        return new TokenPollOptions(client, interval, expiresIn, value, sleeper);
    }

    public TokenPollOptions sleeper(Sleeper value) {
        return new TokenPollOptions(client, interval, expiresIn, clock, value);
    }

    @Override
    public String toString() {
        return "TokenPollOptions[client=" + client + ", interval=" + interval + ", expiresIn=" + expiresIn + "]";
    }
}
