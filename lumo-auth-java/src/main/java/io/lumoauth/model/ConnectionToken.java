package io.lumoauth.model;

import com.fasterxml.jackson.annotation.JsonProperty;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * A live access token of an outside API from the Token Vault. Use it at once and do not store or log
 * it: ask again for the next call (LumoAuth renews it when needed). Refresh tokens never leave LumoAuth.
 *
 * @param accessToken the provider's access token
 * @param tokenType   {@code Bearer}
 * @param expiresAt   RFC 3339 expiry, or null when the provider token does not expire
 * @param scopes      the scopes of the token
 */
public record ConnectionToken(
    @JsonProperty("access_token") String accessToken,
    @JsonProperty("token_type") String tokenType,
    @JsonProperty("expires_at") String expiresAt,
    @JsonProperty("scopes") List<String> scopes
) {
    public ConnectionToken {
        scopes = Models.list(scopes);
    }

    /** {@link #expiresAt} as an instant, when there is one. */
    public Optional<Instant> expiresAtInstant() {
        return Models.parseInstant(expiresAt);
    }

    /** Without the token. */
    @Override
    public String toString() {
        return "ConnectionToken[accessToken=" + Models.secret(accessToken) + ", tokenType=" + tokenType + ", expiresAt="
            + expiresAt + ", scopes=" + scopes + "]";
    }
}
