package io.lumoauth.verify;

import io.lumoauth.model.Models;

import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * The claims of a verified LumoAuth access token ({@code at+jwt}, RFC 9068).
 *
 * @param issuer       {@code iss}
 * @param subject      {@code sub}: {@code agent_agt_...} for an agent, the user ID for a user or a delegated token
 * @param audiences    {@code aud}, as a list
 * @param expiresAt    {@code exp}, seconds since the epoch
 * @param issuedAt     {@code iat}, or 0
 * @param jti          {@code jti}, or null
 * @param scope        {@code scope}, space-separated, or null
 * @param clientId     {@code client_id}, or null
 * @param agent        {@code is_agent}
 * @param act          the RFC 8693 actor ({@code act}), earlier actors nested under {@code act}; null without one
 * @param jkt          {@code cnf.jkt} of a DPoP-bound token, or null
 * @param claims       every claim
 */
public record AccessTokenClaims(String issuer, String subject, List<String> audiences, long expiresAt, long issuedAt,
                                String jti, String scope, String clientId, boolean agent, Map<String, Object> act,
                                String jkt, Map<String, Object> claims) {

    public AccessTokenClaims {
        audiences = Models.list(audiences);
        act = act == null ? null : Models.map(act);
        claims = Models.map(claims);
    }

    /** The scopes, split on spaces. */
    public List<String> scopes() {
        return Models.splitScopes(scope);
    }

    /** Whether the token carries {@code scope} exactly (scopes compare as the server issued them). */
    public boolean hasScope(String value) {
        return scopes().contains(value);
    }

    /**
     * The agent that makes the call: {@code act.sub} of a delegated token, else {@code sub}
     * ({@code agent_agt_...} for an agent's own token, a user ID for a user's token).
     */
    public String callerAgent() {
        if (act != null && act.get("sub") instanceof String s && !s.isEmpty()) {
            return s;
        }
        return subject;
    }

    /** Whether the token is bound to a DPoP key. */
    public boolean dpopBound() {
        return jkt != null;
    }

    /** The RFC 9396 {@code authorization_details} claim, every member kept; empty when the token has none. */
    public List<Map<String, Object>> authorizationDetails() {
        return Models.receivedAuthorizationDetails(claims.get("authorization_details"));
    }

    /** A string claim. */
    public Optional<String> claim(String name) {
        return claims.get(name) instanceof String s ? Optional.of(s) : Optional.empty();
    }
}
