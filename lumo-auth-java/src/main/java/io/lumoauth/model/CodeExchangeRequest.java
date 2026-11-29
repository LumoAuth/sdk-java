package io.lumoauth.model;

import java.util.List;
import java.util.Map;

/**
 * An authorization-code exchange.
 *
 * @param code         the authorization code from the callback. Required.
 * @param redirectUri  must match the one used to obtain the code. Required.
 * @param clientId     the OAuth client. Required.
 * @param clientSecret required for confidential clients.
 * @param codeVerifier the PKCE verifier matching the challenge sent to the authorization endpoint.
 * @param authorizationDetails optionally narrows the RFC 9396 authorization details of the token to a subset
 *                     of what the person approved; an empty list asks for none; null (the default) for all of it
 */
public record CodeExchangeRequest(String code, String redirectUri, String clientId, String clientSecret, String codeVerifier,
                                  List<Map<String, Object>> authorizationDetails) {

    public CodeExchangeRequest {
        authorizationDetails = authorizationDetails == null ? null : Models.authorizationDetails(authorizationDetails);
    }

    /** An exchange without authorization details (the whole grant). */
    public CodeExchangeRequest(String code, String redirectUri, String clientId, String clientSecret, String codeVerifier) {
        this(code, redirectUri, clientId, clientSecret, codeVerifier, null);
    }

    public static CodeExchangeRequest of(String code, String redirectUri, String clientId) {
        return new CodeExchangeRequest(code, redirectUri, clientId, null, null, null);
    }

    public CodeExchangeRequest clientSecret(String value) {
        return new CodeExchangeRequest(code, redirectUri, clientId, value, codeVerifier, authorizationDetails);
    }

    public CodeExchangeRequest codeVerifier(String value) {
        return new CodeExchangeRequest(code, redirectUri, clientId, clientSecret, value, authorizationDetails);
    }

    /**
     * Asks for a subset of the RFC 9396 authorization details that the person approved (each entry with a
     * non-empty {@code type}); an empty list asks for none. A wider request is refused with {@code invalid_authorization_details}.
     */
    public CodeExchangeRequest authorizationDetails(List<? extends Map<String, ?>> value) {
        return new CodeExchangeRequest(code, redirectUri, clientId, clientSecret, codeVerifier,
            Models.authorizationDetails(value == null ? List.of() : value));
    }

    /** The record without its secrets: each one shows only as present or absent. */
    @Override
    public String toString() {
        return "CodeExchangeRequest[code=" + Models.secret(code) + ", redirectUri=" + redirectUri + ", clientId=" + clientId
            + ", clientSecret=" + Models.secret(clientSecret) + ", codeVerifier=" + Models.secret(codeVerifier)
            + ", authorizationDetails=" + (authorizationDetails == null ? null : Models.detailTypes(authorizationDetails)) + "]";
    }
}
