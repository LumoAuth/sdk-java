package io.lumoauth.model;

import com.fasterxml.jackson.annotation.JsonProperty;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * An RFC 7662 introspection answer. An inactive, expired, revoked or unknown token is
 * {@code active == false} with no other member: a result, never an exception. Only the client that the
 * token was issued to, or a resource in its {@code aud}, learns that a token is active.
 *
 * @param active    whether the token is live
 * @param scope     space-separated scopes
 * @param clientId  the client that the token was issued to
 * @param sub       a user ID, or {@code client_...} / {@code agent_...} for other subjects
 * @param username  the user's e-mail address (user tokens only)
 * @param tokenType {@code Bearer} for access tokens, {@code refresh_token} for refresh tokens
 * @param exp       expiry, seconds since the epoch (0 when not sent)
 * @param iat       issued at, seconds since the epoch (0 when not sent)
 * @param nbf       not before, seconds since the epoch (0 when not sent)
 * @param iss       the issuer
 * @param aud       a resource URI or client ID, or a list of them
 * @param jti       the JWT ID (JWT tokens only)
 * @param act       the RFC 8693 actor of a delegated token, earlier actors nested under {@code act}
 * @param raw       the whole answer
 */
public record IntrospectionResult(
    @JsonProperty("active") boolean active,
    @JsonProperty("scope") String scope,
    @JsonProperty("client_id") String clientId,
    @JsonProperty("sub") String sub,
    @JsonProperty("username") String username,
    @JsonProperty("token_type") String tokenType,
    @JsonProperty("exp") long exp,
    @JsonProperty("iat") long iat,
    @JsonProperty("nbf") long nbf,
    @JsonProperty("iss") String iss,
    @JsonProperty("aud") Object aud,
    @JsonProperty("jti") String jti,
    @JsonProperty("act") Map<String, Object> act,
    Map<String, Object> raw
) implements RawPayload<IntrospectionResult> {

    /** The answer for a token that is not live. */
    public static final IntrospectionResult INACTIVE = new IntrospectionResult(false, null, null, null, null, null, 0, 0, 0,
        null, null, null, null, Map.of("active", false));

    public IntrospectionResult {
        act = act == null ? null : Models.map(act);
        raw = Models.map(raw);
    }

    @Override
    public IntrospectionResult withRaw(Map<String, Object> value) {
        return new IntrospectionResult(active, scope, clientId, sub, username, tokenType, exp, iat, nbf, iss, aud, jti, act, value);
    }

    /** The scopes, split on whitespace. */
    public List<String> scopes() {
        return Models.splitScopes(scope);
    }

    /** The audiences as a list: one value or several. */
    public List<String> audiences() {
        if (aud instanceof String s) {
            return List.of(s);
        }
        if (aud instanceof List<?> list) {
            return list.stream().filter(String.class::isInstance).map(String.class::cast).toList();
        }
        return List.of();
    }

    /** The RFC 9396 {@code authorization_details} of the token, every member kept; empty when it has none. */
    public List<Map<String, Object>> authorizationDetails() {
        return Models.receivedAuthorizationDetails(raw.get("authorization_details"));
    }

    /** {@link #exp} as an instant, when sent. */
    public Optional<Instant> expiresAt() {
        return exp > 0 ? Optional.of(Instant.ofEpochSecond(exp)) : Optional.empty();
    }
}
