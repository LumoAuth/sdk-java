package io.lumoauth.model;

import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.List;
import java.util.Map;

/**
 * The answer to workload attestation: a short-lived LumoAuth access token of the agent, issued for the
 * workload's own OIDC token, with no client secret involved.
 *
 * @param accessToken the agent's access token
 * @param tokenType   {@code DPoP} when it is bound to the DPoP key that the request used, else {@code Bearer}
 * @param expiresIn   lifetime in seconds (15 minutes)
 * @param scope       the issued scope values, space-separated (the agent's capabilities, or the asked subset)
 * @param identity    the verified workload identity: {@code provider}, {@code subject}, {@code issuer}, ...
 */
public record WorkloadToken(
    @JsonProperty("access_token") String accessToken,
    @JsonProperty("token_type") String tokenType,
    @JsonProperty("expires_in") int expiresIn,
    @JsonProperty("scope") String scope,
    @JsonProperty("identity") Map<String, Object> identity
) {
    public WorkloadToken {
        identity = Models.map(identity);
    }

    public List<String> scopes() {
        return Models.splitScopes(scope);
    }

    /** Without the token. */
    @Override
    public String toString() {
        return "WorkloadToken[accessToken=" + Models.secret(accessToken) + ", tokenType=" + tokenType + ", expiresIn="
            + expiresIn + ", scope=" + scope + ", identity=" + identity + "]";
    }
}
