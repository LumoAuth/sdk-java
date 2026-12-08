package io.lumoauth.model;

import java.util.Arrays;
import java.util.List;

/**
 * The presentation of a Workload Authorization Grant at a token endpoint:
 * {@code lumo.auth().redeemWorkloadGrant(request)}.
 *
 * <pre>{@code
 * TokenResponse token = lumo.auth().redeemWorkloadGrant(
 *     RedeemWorkloadGrantRequest.of(grant, "https://tickets.example/mcp")
 *         .tokenEndpoint("https://auth.tickets.example/oauth/token"));
 * }</pre>
 *
 * @param assertion     the grant: the only credential of the request. Required.
 * @param resource      the one API or MCP server that the access token is for (RFC 8707). Required.
 * @param scopes        narrows what the authorization server would give; empty for no {@code scope} parameter
 * @param tokenEndpoint the token endpoint of the authorization server that the grant is for: an absolute
 *                      {@code https://} URL (the scheme in lower case) without a fragment, user information
 *                      or white space ({@code http://} only for localhost, 127.0.0.1 and [::1]). Null for the token endpoint of the
 *                      organization that the client is configured for.
 */
public record RedeemWorkloadGrantRequest(String assertion, String resource, List<String> scopes, String tokenEndpoint) {

    public RedeemWorkloadGrantRequest {
        scopes = Models.list(scopes);
    }

    /** A grant, as a string, for one resource. */
    public static RedeemWorkloadGrantRequest of(String assertion, String resource) {
        return new RedeemWorkloadGrantRequest(assertion, resource, null, null);
    }

    /** The answer of {@code requestWorkloadGrant} for one resource. */
    public static RedeemWorkloadGrantRequest of(WorkloadGrant grant, String resource) {
        return of(grant == null ? null : grant.grant(), resource);
    }

    /** Narrows what the authorization server would give, in this order. */
    public RedeemWorkloadGrantRequest scopes(List<String> value) {
        return new RedeemWorkloadGrantRequest(assertion, resource, value, tokenEndpoint);
    }

    /** {@link #scopes(List)} for a few values. */
    public RedeemWorkloadGrantRequest scopes(String... value) {
        return scopes(value == null ? null : Arrays.asList(value));
    }

    /**
     * Sends the grant to this token endpoint, and to no other address: the token endpoint of the
     * authorization server that the grant was requested for.
     */
    public RedeemWorkloadGrantRequest tokenEndpoint(String value) {
        return new RedeemWorkloadGrantRequest(assertion, resource, scopes, value);
    }

    /**
     * The record without the grant, which shows only as present or absent. A token endpoint that might
     * carry user information ({@code user:password@}) shows the same way: the SDK refuses such a URL, and
     * it does not print it either.
     */
    @Override
    public String toString() {
        return "RedeemWorkloadGrantRequest[assertion=" + Models.secret(assertion) + ", resource=" + resource
            + ", scopes=" + scopes + ", tokenEndpoint="
            + (tokenEndpoint != null && tokenEndpoint.indexOf('@') >= 0 ? Models.secret(tokenEndpoint) : tokenEndpoint) + "]";
    }
}
