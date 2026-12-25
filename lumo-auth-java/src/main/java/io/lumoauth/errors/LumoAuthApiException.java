package io.lumoauth.errors;

import java.time.Duration;
import java.util.Collections;
import java.util.Map;
import java.util.Optional;

/**
 * Thrown when the server answers with a non-2xx status. {@link #statusCode()} is
 * the HTTP status, {@link #body()} the decoded response body (a {@code Map} for JSON
 * objects, a {@code String} otherwise, {@code null} when empty).
 *
 * <p>The four common statuses have their own subclasses, and so has a spent agent
 * budget; use {@link #of} to build the right one from a response.
 */
public class LumoAuthApiException extends LumoAuthException {

    private final int statusCode;
    private final transient Object body;
    private Duration unavailableFor;

    public LumoAuthApiException(int statusCode, String code, String message, Object body) {
        this(statusCode, code, message, body, null);
    }

    protected LumoAuthApiException(int statusCode, String code, String message, Object body, Throwable cause) {
        super(code == null || code.isEmpty() ? ErrorCodes.forStatus(statusCode) : code, message, cause);
        this.statusCode = statusCode;
        this.body = body;
    }

    /** OAuth error code (RFC 6749 §5.2): the client failed to authenticate (401; earlier releases 400). */
    public static final String INVALID_CLIENT = "invalid_client";
    /** OAuth error code (RFC 6749 §5.2): the client may not use this grant or endpoint (400; earlier 403). */
    public static final String UNAUTHORIZED_CLIENT = "unauthorized_client";
    /** OAuth error code: the resource owner or the server refused the request (400; earlier 403). */
    public static final String ACCESS_DENIED = "access_denied";

    /**
     * Builds the subclass matching the status (401, 403, 404, 429) or a plain API exception. A body code
     * of the contract's {@code body_code_map} wins over the status, whatever the status:
     * {@code budget_exceeded} gives a {@link LumoAuthBudgetExceededException} (a
     * {@link LumoAuthRateLimitException}), {@code invalid_client} a {@link LumoAuthAuthenticationException},
     * {@code unauthorized_client} and {@code access_denied} a {@link LumoAuthPermissionDeniedException},
     * {@code limit_exceeded} a {@link LumoAuthLimitExceededException} and
     * {@code too_many_pending_approvals} a {@link LumoAuthTooManyPendingApprovalsException}.
     * So a catch keeps working when the server moves a status. The device and CIBA polling loops turn
     * {@code access_denied} into {@link LumoAuthApprovalDeniedException} instead.
     */
    public static LumoAuthApiException of(int statusCode, String code, String message, Object body, Duration retryAfter) {
        if (LumoAuthBudgetExceededException.BODY_CODE.equals(code)) {
            return new LumoAuthBudgetExceededException(statusCode, code, message, body, retryAfter);
        }
        if (LumoAuthLimitExceededException.BODY_CODE.equals(code)) {
            return new LumoAuthLimitExceededException(statusCode, code, message, body, bodyRetryAfter(body, retryAfter));
        }
        if (LumoAuthTooManyPendingApprovalsException.BODY_CODE.equals(code)) {
            return new LumoAuthTooManyPendingApprovalsException(statusCode, code, message, body, bodyRetryAfter(body, retryAfter));
        }
        if (INVALID_CLIENT.equals(code)) {
            return new LumoAuthAuthenticationException(statusCode, code, message, body);
        }
        if (UNAUTHORIZED_CLIENT.equals(code) || ACCESS_DENIED.equals(code)) {
            return new LumoAuthPermissionDeniedException(statusCode, code, message, body);
        }
        return switch (statusCode) {
            case 401 -> new LumoAuthAuthenticationException(statusCode, code, message, body);
            case 403 -> new LumoAuthPermissionDeniedException(statusCode, code, message, body);
            case 404 -> new LumoAuthNotFoundException(statusCode, code, message, body);
            case 429 -> new LumoAuthRateLimitException(statusCode, code, message, body, retryAfter);
            default -> {
                LumoAuthApiException other = new LumoAuthApiException(statusCode, code, message, body);
                other.unavailableFor = statusCode >= 500 ? retryAfter : null;
                yield other;
            }
        };
    }

    /**
     * How long LumoAuth asked the client to wait, from the {@code Retry-After} header of a 429 or 5xx
     * answer. Empty when it sent none.
     */
    public Optional<Duration> retryAfter() {
        return Optional.ofNullable(unavailableFor);
    }

    /** The body's {@code retry_after} in whole seconds, else the value of the Retry-After header. */
    private static Duration bodyRetryAfter(Object body, Duration fromHeader) {
        Object value = body instanceof Map<?, ?> map ? map.get("retry_after") : null;
        if (value instanceof Number seconds && seconds.longValue() > 0) {
            return Duration.ofSeconds(seconds.longValue());
        }
        return fromHeader;
    }

    /** The HTTP status of the response, or 0 when the exception was raised locally. */
    public int statusCode() {
        return statusCode;
    }

    /** The decoded response body: a Map for JSON objects, a String otherwise, null when empty. */
    public Object body() {
        return body;
    }

    /** The response body as a map when it was a JSON object; empty otherwise. */
    @SuppressWarnings("unchecked")
    public Optional<Map<String, Object>> bodyAsMap() {
        if (body instanceof Map<?, ?> map) {
            return Optional.of(Collections.unmodifiableMap((Map<String, Object>) map));
        }
        return Optional.empty();
    }

    /** One string field of a JSON error body, when present. */
    public Optional<String> bodyField(String key) {
        return bodyAsMap().map(m -> m.get(key)).filter(String.class::isInstance).map(String.class::cast);
    }
}
