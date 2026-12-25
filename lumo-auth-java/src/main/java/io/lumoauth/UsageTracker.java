package io.lumoauth;

import com.fasterxml.jackson.databind.JsonNode;
import io.lumoauth.errors.LumoAuthApiException;
import io.lumoauth.errors.LumoAuthException;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.model.UsageReportResult;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.BiFunction;

/**
 * Adds up the model usage of an agent and reports the total to LumoAuth with later calls
 * ({@code sdk-contract/vectors/usage-tracking.json}). LumoAuth does not see an agent's model calls,
 * so token and cost budgets count only what is reported. {@link LumoAgent#trackUsage} uses a tracker
 * when the developer switched usage tracking on; an agent reports nothing about model usage by default.
 *
 * <p>The tracker keeps whole numbers of tokens and a cost. It never keeps a prompt, an answer or a
 * reference to a model answer.
 */
public final class UsageTracker {

    /** The pending total is reported when its first usage is this old. */
    public static final Duration REPORT_AFTER = Duration.ofSeconds(60);
    /** The pending total is reported when it reaches this many tokens. */
    public static final long REPORT_AT_TOKENS = 100_000;
    /** After a failed report the tracker does not try again by itself for this long. */
    public static final Duration RETRY_AFTER = Duration.ofSeconds(60);

    private final BiFunction<Long, Double, UsageReportResult> report;
    private final Clock clock;
    private final ReentrantLock lock = new ReentrantLock();
    private long pendingTokens;
    private double pendingCost;
    private Instant firstPendingAt;
    private Instant lastFailureAt;

    UsageTracker(BiFunction<Long, Double, UsageReportResult> report, Clock clock) {
        this.report = report;
        this.clock = clock == null ? Clock.systemUTC() : clock;
    }

    /**
     * The total token count of a model answer of a common shape, or 0 when the answer has none. It
     * reads, in this order: {@code usage.total_tokens}; {@code usage.input_tokens} plus
     * {@code usage.output_tokens}; {@code usage.prompt_tokens} plus {@code usage.completion_tokens};
     * {@code usageMetadata.totalTokenCount}; {@code usage_metadata.total_tokens};
     * {@code usage_metadata.input_tokens} plus {@code usage_metadata.output_tokens}. It takes the
     * first form whose members are whole numbers that are not negative.
     *
     * <p>The answer may be a {@code Map}, a Jackson {@code JsonNode}, or an object of a model SDK: a
     * member {@code total_tokens} is then read through the method {@code totalTokens()} or
     * {@code getTotalTokens()}.
     */
    public static long tokensFrom(Object answer) {
        if (answer == null) {
            return 0;
        }
        Object usage = member(answer, "usage");
        Long found = whole(member(usage, "total_tokens"));
        if (found == null) {
            found = sum(member(usage, "input_tokens"), member(usage, "output_tokens"));
        }
        if (found == null) {
            found = sum(member(usage, "prompt_tokens"), member(usage, "completion_tokens"));
        }
        if (found == null) {
            found = whole(member(member(answer, "usageMetadata"), "totalTokenCount"));
        }
        Object metadata = member(answer, "usage_metadata");
        if (found == null) {
            found = whole(member(metadata, "total_tokens"));
        }
        if (found == null) {
            found = sum(member(metadata, "input_tokens"), member(metadata, "output_tokens"));
        }
        return found == null ? 0 : found;
    }

    /** Checks a count and a cost: a negative value is a mistake of the caller, also when tracking is off. */
    static void validate(long tokens, double costUsd) {
        if (tokens < 0) {
            throw new LumoAuthValidationException("tokens must not be negative");
        }
        if (costUsd < 0 || !Double.isFinite(costUsd)) {
            throw new LumoAuthValidationException("costUsd must be a non-negative number");
        }
    }

    /**
     * Adds usage to the pending total, and reports the total when it is due. A failed report is kept
     * for the next one and is never thrown: reporting must not stop the agent's work.
     */
    void track(long tokens, double costUsd) {
        validate(tokens, costUsd);
        if (tokens == 0 && costUsd == 0) {
            return;
        }
        lock.lock();
        try {
            Instant now = clock.instant();
            if (firstPendingAt == null) {
                firstPendingAt = now;
            }
            pendingTokens = Math.addExact(pendingTokens, tokens);
            pendingCost += costUsd;
            boolean due = pendingTokens >= REPORT_AT_TOKENS || !now.isBefore(firstPendingAt.plus(REPORT_AFTER));
            boolean waiting = lastFailureAt != null && now.isBefore(lastFailureAt.plus(RETRY_AFTER));
            if (due && !waiting) {
                try {
                    send(now);
                } catch (RuntimeException e) {
                    // Kept for the next report.
                }
            }
        } finally {
            lock.unlock();
        }
    }

    /**
     * Reports the pending total now. Returns the server's answer, or nothing when the total is zero.
     *
     * @throws LumoAuthException the report failed; the total is kept, except after a 400 answer
     */
    Optional<UsageReportResult> flush() {
        lock.lock();
        try {
            if (pendingTokens == 0 && pendingCost == 0) {
                return Optional.empty();
            }
            return Optional.ofNullable(send(clock.instant()));
        } finally {
            lock.unlock();
        }
    }

    /** The tokens that are not reported yet. */
    long pendingTokens() {
        lock.lock();
        try {
            return pendingTokens;
        } finally {
            lock.unlock();
        }
    }

    /** The cost that is not reported yet. */
    double pendingCost() {
        lock.lock();
        try {
            return pendingCost;
        } finally {
            lock.unlock();
        }
    }

    private UsageReportResult send(Instant now) {
        try {
            UsageReportResult result = report.apply(pendingTokens, pendingCost);
            clear();
            lastFailureAt = null;
            return result;
        } catch (LumoAuthApiException e) {
            lastFailureAt = now;
            if (e.statusCode() == 400) {
                // The same body would be refused again.
                clear();
            }
            throw e;
        } catch (RuntimeException e) {
            lastFailureAt = now;
            throw e;
        }
    }

    private void clear() {
        pendingTokens = 0;
        pendingCost = 0;
        firstPendingAt = null;
    }

    private static Long sum(Object first, Object second) {
        Long a = whole(first);
        Long b = whole(second);
        return a == null || b == null ? null : Long.valueOf(a + b);
    }

    /** A whole number that is not negative, or null. */
    private static Long whole(Object value) {
        if (value instanceof Integer || value instanceof Long || value instanceof Short || value instanceof Byte) {
            long v = ((Number) value).longValue();
            return v < 0 ? null : Long.valueOf(v);
        }
        if (value instanceof BigInteger big) {
            return big.signum() < 0 || big.bitLength() > 62 ? null : Long.valueOf(big.longValue());
        }
        if (value instanceof Double || value instanceof Float || value instanceof BigDecimal) {
            double d = ((Number) value).doubleValue();
            return d < 0 || d > 9.0e15 || d != Math.rint(d) ? null : Long.valueOf((long) d);
        }
        return null;
    }

    /** A member of a map, a JSON node or an object; null when there is none. */
    private static Object member(Object holder, String name) {
        Object value = holder;
        if (value instanceof Optional<?> optional) {
            value = optional.orElse(null);
        }
        if (value == null) {
            return null;
        }
        if (value instanceof Map<?, ?> map) {
            return unwrap(map.get(name));
        }
        if (value instanceof JsonNode node) {
            JsonNode child = node.get(name);
            if (child == null || child.isNull()) {
                return null;
            }
            return child.isNumber() ? child.numberValue() : child.isContainerNode() ? child : null;
        }
        if (value instanceof CharSequence || value instanceof Number || value instanceof Boolean) {
            return null;
        }
        String camel = camel(name);
        for (String method : new String[] {camel, "get" + Character.toUpperCase(camel.charAt(0)) + camel.substring(1), name}) {
            try {
                Method accessor = value.getClass().getMethod(method);
                if (accessor.getParameterCount() != 0 || Modifier.isStatic(accessor.getModifiers())
                    || accessor.getReturnType() == void.class) {
                    continue;
                }
                accessor.setAccessible(true);
                return unwrap(accessor.invoke(value));
            } catch (ReflectiveOperationException | RuntimeException e) {
                // No such member on this object: the next spelling is tried.
            }
        }
        return null;
    }

    private static Object unwrap(Object value) {
        if (value instanceof Optional<?> optional) {
            return optional.orElse(null);
        }
        if (value instanceof OptionalLong optional) {
            return optional.isPresent() ? Long.valueOf(optional.getAsLong()) : null;
        }
        if (value instanceof OptionalInt optional) {
            return optional.isPresent() ? Integer.valueOf(optional.getAsInt()) : null;
        }
        return value;
    }

    private static String camel(String name) {
        StringBuilder out = new StringBuilder();
        boolean upper = false;
        for (char c : name.toCharArray()) {
            if (c == '_') {
                upper = true;
            } else {
                out.append(upper ? Character.toUpperCase(c) : c);
                upper = false;
            }
        }
        return out.toString();
    }
}
