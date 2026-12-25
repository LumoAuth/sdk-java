package io.lumoauth.spring;

import java.time.Duration;
import java.util.OptionalLong;

/**
 * A guard asked LumoAuth, and LumoAuth gave no decision. The request must not pass, and the caller is not
 * at fault, so the answer is neither 401 nor 403:
 *
 * <ul>
 *   <li>503 {@code temporarily_unavailable}: LumoAuth could not answer (no connection, a timeout, a
 *       status 5xx or 429);</li>
 *   <li>502 {@code server_error}: LumoAuth refused the application's own credential or request, or sent
 *       an answer that the SDK could not read.</li>
 * </ul>
 *
 * <p>{@link LumoAuthorization} throws it from {@code @RequirePermission}, the {@code @lumo} checks and the
 * {@code PermissionEvaluator}. In a servlet application the starter answers it with the
 * {@link LumoAuthNoDecisionHandler} bean, before the handler method runs. The message of this exception
 * is a fixed text. LumoAuth's own message is in the application's log and in {@link #getCause()}; do not
 * send either to the caller.
 */
public class LumoAuthNoDecisionException extends RuntimeException {

    /** The error code of a 503 answer. */
    public static final String TEMPORARILY_UNAVAILABLE = "temporarily_unavailable";
    /** The error code of a 502 answer. */
    public static final String SERVER_ERROR = "server_error";

    private static final long serialVersionUID = 1L;
    /** How far {@link #find} follows the causes of an exception. */
    private static final int MAX_CAUSES = 25;

    private final int status;
    private final long retryAfterSeconds;

    private LumoAuthNoDecisionException(int status, String message, long retryAfterSeconds, Throwable cause) {
        super(message, cause);
        this.status = status;
        this.retryAfterSeconds = retryAfterSeconds;
    }

    /**
     * LumoAuth could not answer: the caller gets 503.
     *
     * @param retryAfter the time that LumoAuth named in {@code Retry-After}, or null
     */
    public static LumoAuthNoDecisionException unavailable(Duration retryAfter, Throwable cause) {
        long seconds = retryAfter == null || retryAfter.isNegative() ? 0 : retryAfter.getSeconds();
        return new LumoAuthNoDecisionException(503,
            "LumoAuth could not answer the authorization check; the request is refused", seconds, cause);
    }

    /** LumoAuth refused the application's credential or request, or its answer was not readable: the caller gets 502. */
    public static LumoAuthNoDecisionException refused(Throwable cause) {
        return new LumoAuthNoDecisionException(502,
            "LumoAuth did not accept the authorization check of this application; the request is refused", 0, cause);
    }

    /** The status for the caller: 503 or 502. */
    public int status() {
        return status;
    }

    /** The error code for the caller: {@code temporarily_unavailable} for 503, {@code server_error} for 502. */
    public String error() {
        return status == 503 ? TEMPORARILY_UNAVAILABLE : SERVER_ERROR;
    }

    /** The whole seconds of LumoAuth's {@code Retry-After}, when its answer had one. */
    public OptionalLong retryAfterSeconds() {
        return retryAfterSeconds > 0 ? OptionalLong.of(retryAfterSeconds) : OptionalLong.empty();
    }

    /** This exception in an exception or in its causes, or null. A servlet container wraps what a handler throws. */
    public static LumoAuthNoDecisionException find(Throwable thrown) {
        Throwable current = thrown;
        for (int depth = 0; current != null && depth < MAX_CAUSES; depth++) {
            if (current instanceof LumoAuthNoDecisionException found) {
                return found;
            }
            Throwable next = current.getCause();
            if (next == current) {
                return null;
            }
            current = next;
        }
        return null;
    }
}
