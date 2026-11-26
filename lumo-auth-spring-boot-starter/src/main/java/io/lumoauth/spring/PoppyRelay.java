package io.lumoauth.spring;

import io.lumoauth.model.PoppyRelayResponse;
import io.lumoauth.model.PoppyVerification;
import jakarta.servlet.http.HttpServletResponse;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * Writes LumoAuth's refusal of a personal agent's request to the servlet response, unchanged.
 * {@link RequirePoppySession} does this by itself. Use it when you call
 * {@code lumo.poppy().verifyRequest} in your own code:
 *
 * <pre>{@code
 * PoppyVerification who = lumo.poppy().verifyRequest(
 *     ServletRequests.toPoppyRequest(publicOrigin, request), PoppyVerifyOptions.of("orders:read"));
 * if (!who.active()) {
 *     PoppyRelay.relay(who, response);
 *     return;
 * }
 * }</pre>
 */
public final class PoppyRelay {

    private PoppyRelay() {
    }

    /**
     * Answers the personal agent with the refusal's status, every one of its headers and its body.
     * A body is sent as JSON with {@code Content-Type: application/json}. A refusal without a body
     * gets no body and no {@code Content-Type}. Next to those the method sets only
     * {@code Content-Length}, and it commits the response.
     *
     * @throws IllegalArgumentException when the verification is not a refusal
     */
    public static void relay(PoppyVerification refusal, HttpServletResponse response) throws IOException {
        if (refusal == null || refusal.active() || refusal.response() == null) {
            throw new IllegalArgumentException("only a refusal (active == false) can be relayed");
        }
        PoppyRelayResponse relayed = refusal.response();
        response.setStatus(relayed.status());
        relayed.headers().forEach(response::setHeader);
        if (relayed.hasBody()) {
            byte[] body = relayed.bodyJson().getBytes(StandardCharsets.UTF_8);
            response.setContentType("application/json");
            response.setContentLength(body.length);
            response.getOutputStream().write(body);
        } else {
            response.setContentLength(0);
        }
        response.flushBuffer();
    }
}
