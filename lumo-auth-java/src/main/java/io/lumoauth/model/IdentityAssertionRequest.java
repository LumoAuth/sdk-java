package io.lumoauth.model;

import java.util.Arrays;
import java.util.List;

/**
 * A request for an identity assertion (ID-JAG): {@code lumo.auth().requestIdentityAssertion(request)}.
 * The application exchanges the user's ID token for an assertion that names the authorization
 * server of another application.
 *
 * @param idToken  the user's ID token. Required.
 * @param audience the issuer of the other authorization server, exactly as its discovery document
 *                 publishes it (a trailing slash counts). The SDK sends it unchanged. Required.
 * @param scopes   the scopes to ask for at the other application, in this order; empty for none
 * @param resource the one API or MCP server that the token is for; null for none
 * @param client   how the application authenticates; null for the client ID and secret of the
 *                 {@code LumoAuth} client
 */
public record IdentityAssertionRequest(String idToken, String audience, List<String> scopes, String resource,
                                       ClientAuthentication client) {

    public IdentityAssertionRequest {
        scopes = Models.list(scopes);
    }

    public static IdentityAssertionRequest of(String idToken, String audience) {
        return new IdentityAssertionRequest(idToken, audience, null, null, null);
    }

    public IdentityAssertionRequest scopes(List<String> value) {
        return new IdentityAssertionRequest(idToken, audience, value, resource, client);
    }

    public IdentityAssertionRequest scopes(String... value) {
        return scopes(value == null ? null : Arrays.asList(value));
    }

    public IdentityAssertionRequest resource(String value) {
        return new IdentityAssertionRequest(idToken, audience, scopes, value, client);
    }

    public IdentityAssertionRequest client(ClientAuthentication value) {
        return new IdentityAssertionRequest(idToken, audience, scopes, resource, value);
    }

    /** The record without the ID token, which shows only as present or absent. */
    @Override
    public String toString() {
        return "IdentityAssertionRequest[idToken=" + Models.secret(idToken) + ", audience=" + audience + ", scopes=" + scopes
            + ", resource=" + resource + "]";
    }
}
