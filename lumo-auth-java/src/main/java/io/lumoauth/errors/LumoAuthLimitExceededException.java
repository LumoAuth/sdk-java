package io.lumoauth.errors;

import java.time.Duration;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * A limit rule of the organization refused the use: a 429 answer with the body code
 * {@code limit_exceeded}. The action must not run. The message is the explanation that LumoAuth
 * wrote. It is a {@link LumoAuthRateLimitException}, so code that catches the rate-limit error keeps
 * working. The SDK never repeats the request by itself.
 */
public class LumoAuthLimitExceededException extends LumoAuthRateLimitException {

    /** The body code of LumoAuth's refusal for a limit rule. */
    public static final String BODY_CODE = "limit_exceeded";

    private static final long serialVersionUID = 1L;

    private final transient Map<String, Object> limit;

    public LumoAuthLimitExceededException(int statusCode, String code, String message, Object body, Duration retryAfter) {
        super(statusCode, code, message, body, retryAfter);
        Object value = body instanceof Map<?, ?> map ? map.get("limit") : null;
        Map<String, Object> copy = new LinkedHashMap<>();
        if (value instanceof Map<?, ?> members) {
            members.forEach((name, member) -> copy.put(String.valueOf(name), member));
        }
        this.limit = Collections.unmodifiableMap(copy);
    }

    /**
     * The limit object of the answer, unchanged: for example {@code limit_id}, {@code reason},
     * {@code window}, {@code max_amount}, {@code used_amount} and {@code currency}. Empty when the
     * answer has none.
     */
    public Map<String, Object> limit() {
        return limit == null ? Map.of() : limit;
    }
}
