package io.lumoauth.model;

import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * An OAuth 2.1 token endpoint response.
 *
 * @param authorizationDetails the RFC 9396 authorization details that the token carries, as LumoAuth sent
 *                             them (every member kept); empty when the answer has none
 */
public record TokenResponse(
    @JsonProperty("access_token") String accessToken,
    @JsonProperty("refresh_token") String refreshToken,
    @JsonProperty("id_token") String idToken,
    @JsonProperty("token_type") String tokenType,
    @JsonProperty("expires_in") int expiresIn,
    @JsonProperty("scope") String scope,
    @JsonProperty("issued_token_type") String issuedTokenType,
    @JsonProperty("authorization_details") List<Map<String, Object>> authorizationDetails
) {
    public TokenResponse {
        authorizationDetails = Models.receivedAuthorizationDetails(authorizationDetails);
    }

    /** A token response without authorization details. */
    public TokenResponse(String accessToken, String refreshToken, String idToken, String tokenType, int expiresIn,
                         String scope, String issuedTokenType) {
        this(accessToken, refreshToken, idToken, tokenType, expiresIn, scope, issuedTokenType, null);
    }

    /** The granted scopes, split on whitespace. */
    public List<String> scopes() {
        return Models.splitScopes(scope);
    }

    public Optional<String> refreshTokenOpt() {
        return Optional.ofNullable(Models.blankToNull(refreshToken));
    }

    public Optional<String> idTokenOpt() {
        return Optional.ofNullable(Models.blankToNull(idToken));
    }

    /** The record without its secrets: each one shows only as present or absent. */
    @Override
    public String toString() {
        return "TokenResponse[accessToken=" + Models.secret(accessToken) + ", refreshToken=" + Models.secret(refreshToken)
            + ", idToken=" + Models.secret(idToken) + ", tokenType=" + tokenType + ", expiresIn=" + expiresIn
            + ", scope=" + scope + ", issuedTokenType=" + issuedTokenType
            + ", authorizationDetails=" + Models.detailTypes(authorizationDetails) + "]";
    }
}
