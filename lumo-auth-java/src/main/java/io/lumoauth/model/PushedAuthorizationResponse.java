package io.lumoauth.model;

import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * The answer to a pushed authorization request (RFC 9126 §2.2): a reference to the stored request.
 * Send the browser to {@code lumo.auth().authorizationUrl(clientId, requestUri())}.
 *
 * @param requestUri {@code urn:ietf:params:oauth:request_uri:...}, usable once
 * @param expiresIn  seconds until the reference expires
 */
public record PushedAuthorizationResponse(
    @JsonProperty("request_uri") String requestUri,
    @JsonProperty("expires_in") int expiresIn
) {
}
