package io.lumoauth.spring;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * Writes the answer for a request that a guard stopped because LumoAuth gave no decision
 * ({@link LumoAuthNoDecisionException}). The starter's bean is {@link #json()}. An application that wants
 * its own page defines a bean of this type; it must keep the status of the exception, and it must not
 * send the message of the exception's cause.
 */
@FunctionalInterface
public interface LumoAuthNoDecisionHandler {

    /** Writes the status, the headers and the body. The response is not committed when this is called. */
    void handle(HttpServletRequest request, HttpServletResponse response, LumoAuthNoDecisionException failure) throws IOException;

    /**
     * The default answer: the status (503 or 502), {@code Cache-Control: no-store}, the {@code Retry-After}
     * of LumoAuth when it sent one, and the JSON body {@code {"error":"temporarily_unavailable"}} or
     * {@code {"error":"server_error"}}. Nothing of LumoAuth's own answer is in it.
     */
    static LumoAuthNoDecisionHandler json() {
        return (request, response, failure) -> {
            response.resetBuffer();
            response.setStatus(failure.status());
            response.setHeader("Cache-Control", "no-store");
            if (failure.retryAfterSeconds().isPresent()) {
                response.setHeader("Retry-After", Long.toString(failure.retryAfterSeconds().getAsLong()));
            }
            response.setContentType("application/json");
            response.setCharacterEncoding(StandardCharsets.UTF_8.name());
            response.getWriter().write("{\"error\":\"" + failure.error() + "\"}");
        };
    }
}
