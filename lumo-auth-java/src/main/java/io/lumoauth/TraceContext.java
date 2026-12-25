package io.lumoauth;

import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * W3C Trace Context for the requests of the SDK.
 *
 * <p>Every request that a {@link LumoAuth} or {@link LumoAgent} client sends to LumoAuth carries a
 * {@code traceparent} header, so that LumoAuth's audit entries carry the trace id of the work that
 * caused the request. The SDK takes the value from the first of these sources that gives a valid one:
 *
 * <ol>
 *   <li>the {@code traceparent} argument of the call, where the call has one
 *       ({@code agent.ask(action, context, traceparent)});</li>
 *   <li>the function set with {@code traceparentProvider} on the client's builder, called for each request;</li>
 *   <li>the current span of the OpenTelemetry API, when {@code io.opentelemetry:opentelemetry-api} is on
 *       the class path and a span is active;</li>
 *   <li>a new trace that the SDK starts.</li>
 * </ol>
 *
 * <p>A value that is not valid is never sent: the SDK asks the next source. All requests of one call of
 * the SDK, such as {@code approvals().require} with its polls, carry the same trace id.
 *
 * <p>Use this class to start one trace for several SDK calls and to read the trace id of a value:
 *
 * <pre>{@code
 * String traceparent = TraceContext.newTraceparent();
 * agent.ask("invoices:send", context, traceparent);
 * log.info("trace {}", TraceContext.traceIdOf(traceparent).orElseThrow());
 * }</pre>
 */
public final class TraceContext {

    /** The name of the header. */
    public static final String HEADER = "traceparent";

    private static final Pattern FORMAT = Pattern.compile("^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$");
    private static final String ZERO_TRACE_ID = "0".repeat(32);
    private static final String ZERO_PARENT_ID = "0".repeat(16);
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final HexFormat HEX = HexFormat.of();

    private TraceContext() {
    }

    /**
     * A {@code traceparent} for a new trace: version {@code 00}, a random trace id, a random parent id
     * and the flags {@code 00}. The SDK records no span, so it does not mark the trace as sampled.
     */
    public static String newTraceparent() {
        return withNewParent(newTraceId(), "00");
    }

    /**
     * The trace id of a {@code traceparent} value, or empty when the value is not valid. A value is
     * valid when, after trimming and lower-casing, it has the form
     * {@code <2 hex>-<32 hex>-<16 hex>-<2 hex>}, its version is not {@code ff}, and neither its trace id
     * nor its parent id is all zeros.
     */
    public static Optional<String> traceIdOf(String traceparent) {
        Matcher m = match(traceparent);
        return m == null ? Optional.empty() : Optional.of(m.group(2));
    }

    /** Whether {@link #traceIdOf} finds a trace id: the value is one that the SDK sends. */
    public static boolean isValid(String traceparent) {
        return match(traceparent) != null;
    }

    /** The value as the SDK sends it (trimmed, lower case), or null when it is not valid. */
    public static String normalize(String traceparent) {
        Matcher m = match(traceparent);
        return m == null ? null : m.group(0);
    }

    /**
     * The header for a span context: version {@code 00}, the span's trace id, the span id as parent id,
     * and the flags {@code 01} for a sampled span, else {@code 00}. Null when the ids are not valid.
     */
    public static String fromSpan(String traceId, String spanId, boolean sampled) {
        if (traceId == null || spanId == null) {
            return null;
        }
        return normalize("00-" + traceId + "-" + spanId + (sampled ? "-01" : "-00"));
    }

    /** A value in the same trace with a new random parent id. */
    static String withNewParent(String traceId, String flags) {
        byte[] parent = new byte[8];
        String parentId;
        do {
            RANDOM.nextBytes(parent);
            parentId = HEX.formatHex(parent);
        } while (parentId.equals(ZERO_PARENT_ID));
        return "00-" + traceId + "-" + parentId + "-" + flags;
    }

    static String newTraceId() {
        byte[] trace = new byte[16];
        String traceId;
        do {
            RANDOM.nextBytes(trace);
            traceId = HEX.formatHex(trace);
        } while (traceId.equals(ZERO_TRACE_ID));
        return traceId;
    }

    private static Matcher match(String value) {
        if (value == null) {
            return null;
        }
        // The length check comes first: a long value is refused without a regex run.
        String text = value.strip().toLowerCase(Locale.ROOT);
        if (text.length() != 55) {
            return null;
        }
        Matcher m = FORMAT.matcher(text);
        if (!m.matches() || m.group(1).equals("ff") || m.group(2).equals(ZERO_TRACE_ID) || m.group(3).equals(ZERO_PARENT_ID)) {
            return null;
        }
        return m;
    }

    /**
     * One call of the SDK that sends several requests: all of them carry one trace id. The scope is
     * bound to the calling thread. A scope that is opened inside another one joins it. SDK-internal.
     */
    public static final class Scope implements AutoCloseable {
        private static final ThreadLocal<Scope> CURRENT = new ThreadLocal<>();

        private final boolean outermost;
        private String traceId;
        private String flags;

        private Scope(boolean outermost) {
            this.outermost = outermost;
        }

        /** Opens a scope, or joins the scope that is already open on this thread. */
        public static Scope open() {
            if (CURRENT.get() != null) {
                return new Scope(false);
            }
            Scope scope = new Scope(true);
            CURRENT.set(scope);
            return scope;
        }

        /**
         * The value to send for one request: {@code candidate} (from the provider function or the
         * current span) when it belongs to the trace of the open scope or starts it, else a value in
         * the scope's trace with a new parent id. Without an open scope: the candidate, or a new trace.
         */
        public static String valueFor(String candidate) {
            Scope scope = CURRENT.get();
            String valid = normalize(candidate);
            if (scope == null) {
                return valid != null ? valid : newTraceparent();
            }
            if (scope.traceId == null) {
                if (valid != null) {
                    scope.traceId = valid.substring(3, 35);
                    scope.flags = valid.substring(53);
                    return valid;
                }
                scope.traceId = newTraceId();
                scope.flags = "00";
            } else if (valid != null && valid.startsWith(scope.traceId, 3)) {
                return valid;
            }
            return withNewParent(scope.traceId, scope.flags);
        }

        /**
         * Makes the trace of {@code traceparent} the trace of the open scope: for the value that the
         * caller passed for one call, which wins over every other source. Returns the value.
         */
        public static String adopt(String traceparent) {
            Scope scope = CURRENT.get();
            String valid = normalize(traceparent);
            if (scope != null && valid != null) {
                scope.traceId = valid.substring(3, 35);
                scope.flags = valid.substring(53);
            }
            return valid;
        }

        @Override
        public void close() {
            if (outermost) {
                CURRENT.remove();
            }
        }
    }
}
