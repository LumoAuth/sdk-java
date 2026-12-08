package io.lumoauth.model;

import java.util.List;

/**
 * The answer of {@code lumo.auth().requestWorkloadGrant(...)}: a Workload Authorization Grant.
 *
 * <p>The grant is a signed statement (a JWT with {@code typ} {@code oauth-wag+jwt}) that names one agent
 * at one other authorization server. It is not an access token: present it at that server's token
 * endpoint with {@code lumo.auth().redeemWorkloadGrant(...)}. It is valid for a few minutes and works
 * once, so do not store it.
 *
 * @param grant     the grant itself; a credential, never log it
 * @param expiresIn the lifetime in seconds, or null when the answer names none
 * @param scope     the scope values that LumoAuth put in the grant, space-separated, or null when the
 *                  answer names none
 * @param audience  the authorization server that the grant was requested for, exactly as it was asked
 */
public record WorkloadGrant(String grant, Integer expiresIn, String scope, String audience) {

    /** The scope values of the grant, split on whitespace; empty when the answer names none. */
    public List<String> scopes() {
        return Models.splitScopes(scope);
    }

    /** The record without the grant, which shows only as present or absent. */
    @Override
    public String toString() {
        return "WorkloadGrant[grant=" + Models.secret(grant) + ", expiresIn=" + expiresIn + ", scope=" + scope
            + ", audience=" + audience + "]";
    }
}
