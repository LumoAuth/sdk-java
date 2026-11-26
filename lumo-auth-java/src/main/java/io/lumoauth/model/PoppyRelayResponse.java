package io.lumoauth.model;

import io.lumoauth.internal.Json;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The HTTP response that the personal agent must get when LumoAuth refused its request.
 *
 * <p>Return it unchanged: {@link #status}, every header of {@link #headers} and the body. When
 * {@link #body} is not null, send {@link #bodyJson()} with {@code Content-Type: application/json}.
 * When it is null, send no body and no {@code Content-Type}.
 *
 * @param status  the HTTP status, from 400 to 599
 * @param headers the response headers by name, such as {@code Cache-Control} and {@code WWW-Authenticate}
 * @param body    the JSON object to send as the body, or null for a response without a body
 */
public record PoppyRelayResponse(int status, Map<String, String> headers, Map<String, Object> body) {

    public PoppyRelayResponse {
        headers = Models.map(headers);
        body = body == null ? null : Collections.unmodifiableMap(new LinkedHashMap<>(body));
    }

    /** Whether the response has a body. */
    public boolean hasBody() {
        return body != null;
    }

    /** The body as JSON text, or null for a response without a body. */
    public String bodyJson() {
        return body == null ? null : Json.encodeVerbatimToString(body);
    }
}
