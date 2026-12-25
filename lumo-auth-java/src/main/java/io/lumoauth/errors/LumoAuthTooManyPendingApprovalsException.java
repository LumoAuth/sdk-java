package io.lumoauth.errors;

import java.time.Duration;
import java.util.Map;

/**
 * Too many requests already wait for a person: a 429 answer with the body code
 * {@code too_many_pending_approvals}. The new request was not created. The message is the
 * explanation that LumoAuth wrote. It is a {@link LumoAuthRateLimitException}, so code that catches
 * the rate-limit error keeps working. The SDK never repeats the request by itself.
 */
public class LumoAuthTooManyPendingApprovalsException extends LumoAuthRateLimitException {

    /** The body code of LumoAuth's refusal. */
    public static final String BODY_CODE = "too_many_pending_approvals";

    private static final long serialVersionUID = 1L;

    private final String scope;
    private final Integer maxPending;
    private final Integer pending;

    public LumoAuthTooManyPendingApprovalsException(int statusCode, String code, String message, Object body,
                                                    Duration retryAfter) {
        super(statusCode, code, message, body, retryAfter);
        Map<?, ?> members = body instanceof Map<?, ?> map ? map : Map.of();
        this.scope = members.get("scope") instanceof String text ? text : null;
        this.maxPending = whole(members.get("max_pending"));
        this.pending = whole(members.get("pending"));
    }

    private static Integer whole(Object value) {
        return value instanceof Number number ? Integer.valueOf(number.intValue()) : null;
    }

    /** What the count is for, such as {@code agent}; null when the answer does not say. */
    public String scope() {
        return scope;
    }

    /** The most requests that may wait at one time; null when the answer does not say. */
    public Integer maxPending() {
        return maxPending;
    }

    /** How many requests wait now; null when the answer does not say. */
    public Integer pending() {
        return pending;
    }
}
