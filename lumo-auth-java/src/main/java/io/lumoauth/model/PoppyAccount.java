package io.lumoauth.model;

import com.fasterxml.jackson.annotation.JsonProperty;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * The account of a signed-in request: whose access token the personal agent sent.
 *
 * @param sub       the id of the user in your LumoAuth organization. Use it to find the account's data.
 * @param scope     the scopes of the access token, separated by spaces
 * @param aud       the audience of the access token
 * @param exp       when the access token expires, in seconds since the epoch. 0 when LumoAuth sent none.
 * @param tokenType {@code Bearer} or {@code DPoP}
 */
public record PoppyAccount(
    @JsonProperty("sub") String sub,
    @JsonProperty("scope") String scope,
    @JsonProperty("aud") List<String> aud,
    @JsonProperty("exp") long exp,
    @JsonProperty("token_type") String tokenType
) {
    public PoppyAccount {
        scope = scope == null ? "" : scope;
        aud = Models.list(aud);
    }

    /** The scopes of the access token as a list, split at spaces. */
    public List<String> scopes() {
        return Models.splitScopes(scope);
    }

    /** {@link #exp} as an instant; empty when LumoAuth sent none. */
    public Optional<Instant> expiresAt() {
        return exp > 0 ? Optional.of(Instant.ofEpochSecond(exp)) : Optional.empty();
    }
}
