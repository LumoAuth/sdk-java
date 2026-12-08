package io.lumoauth.model;

import java.util.Arrays;
import java.util.List;

/**
 * A request for a Workload Authorization Grant: {@code lumo.auth().requestWorkloadGrant(request)}.
 *
 * <pre>{@code
 * WorkloadGrant grant = lumo.auth().requestWorkloadGrant(
 *     WorkloadGrantRequest.of(agentAccessToken, "https://auth.tickets.example").scopes("tickets:read"));
 * }</pre>
 *
 * @param subjectToken     the agent's own access token: the credential of the request. Required.
 * @param audience         the issuer identifier of the other authorization server, exactly as the organization
 *                         lists it (a trailing slash counts). The SDK sends it unchanged. Required.
 * @param scopes           some of the scopes that the organization lists for that server; empty for all of them
 * @param subjectTokenType what {@code subjectToken} is; null for an access token
 * @param dpopProof        whether the request carries a DPoP proof when the client has a DPoP signer (the
 *                         default). An agent whose token is DPoP-bound needs the proof.
 */
public record WorkloadGrantRequest(String subjectToken, String audience, List<String> scopes, String subjectTokenType,
                                   boolean dpopProof) {

    public WorkloadGrantRequest {
        scopes = Models.list(scopes);
    }

    /** A request for a grant with every scope that is listed for the authorization server. */
    public static WorkloadGrantRequest of(String subjectToken, String audience) {
        return new WorkloadGrantRequest(subjectToken, audience, null, null, true);
    }

    /** Asks for some of the scopes that are listed for the authorization server, in this order. */
    public WorkloadGrantRequest scopes(List<String> value) {
        return new WorkloadGrantRequest(subjectToken, audience, value, subjectTokenType, dpopProof);
    }

    /** {@link #scopes(List)} for a few values. */
    public WorkloadGrantRequest scopes(String... value) {
        return scopes(value == null ? null : Arrays.asList(value));
    }

    /** Declares what {@code subjectToken} is; the default is {@code AuthResource.TOKEN_TYPE_ACCESS_TOKEN}. */
    public WorkloadGrantRequest subjectTokenType(String value) {
        return new WorkloadGrantRequest(subjectToken, audience, scopes, value, dpopProof);
    }

    /**
     * Sends the request without a DPoP proof, also when the client has a DPoP signer: for a subject token
     * that is not bound to the signer's key.
     */
    public WorkloadGrantRequest withoutDpopProof() {
        return new WorkloadGrantRequest(subjectToken, audience, scopes, subjectTokenType, false);
    }

    /** The record without the subject token, which shows only as present or absent. */
    @Override
    public String toString() {
        return "WorkloadGrantRequest[subjectToken=" + Models.secret(subjectToken) + ", audience=" + audience
            + ", scopes=" + scopes + ", subjectTokenType=" + subjectTokenType + ", dpopProof=" + dpopProof + "]";
    }
}
