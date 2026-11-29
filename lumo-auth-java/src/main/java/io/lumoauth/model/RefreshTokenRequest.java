package io.lumoauth.model;

import java.util.List;
import java.util.Map;

/**
 * A refresh-token grant.
 *
 * @param refreshToken the token to redeem. Required.
 * @param clientId     the OAuth client. Required.
 * @param clientSecret required for confidential clients.
 * @param scopes       optionally narrows the refreshed token; must be a subset of the original grant.
 * @param authorizationDetails optionally narrows the RFC 9396 authorization details of the refreshed token
 *                     to a subset of the grant; an empty list asks for none; null (the default) keeps the whole grant
 */
public record RefreshTokenRequest(String refreshToken, String clientId, String clientSecret, List<String> scopes,
                                  List<Map<String, Object>> authorizationDetails) {

    public RefreshTokenRequest {
        scopes = Models.list(scopes);
        authorizationDetails = authorizationDetails == null ? null : Models.authorizationDetails(authorizationDetails);
    }

    /** A refresh without authorization details (the whole grant). */
    public RefreshTokenRequest(String refreshToken, String clientId, String clientSecret, List<String> scopes) {
        this(refreshToken, clientId, clientSecret, scopes, null);
    }

    public static RefreshTokenRequest of(String refreshToken, String clientId, String clientSecret) {
        return new RefreshTokenRequest(refreshToken, clientId, clientSecret, null, null);
    }

    public RefreshTokenRequest scopes(List<String> value) {
        return new RefreshTokenRequest(refreshToken, clientId, clientSecret, value, authorizationDetails);
    }

    /**
     * Asks for a subset of the granted RFC 9396 authorization details (each entry with a non-empty
     * {@code type}); an empty list asks for none. A wider request is refused with {@code invalid_authorization_details}.
     */
    public RefreshTokenRequest authorizationDetails(List<? extends Map<String, ?>> value) {
        return new RefreshTokenRequest(refreshToken, clientId, clientSecret, scopes,
            Models.authorizationDetails(value == null ? List.of() : value));
    }

    /** The record without its secrets: each one shows only as present or absent. */
    @Override
    public String toString() {
        return "RefreshTokenRequest[refreshToken=" + Models.secret(refreshToken) + ", clientId=" + clientId
            + ", clientSecret=" + Models.secret(clientSecret) + ", scopes=" + scopes
            + ", authorizationDetails=" + (authorizationDetails == null ? null : Models.detailTypes(authorizationDetails)) + "]";
    }
}
