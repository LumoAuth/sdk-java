package io.lumoauth.model;

import java.util.Arrays;
import java.util.List;

/**
 * Presents an identity assertion (ID-JAG) at the token endpoint of the organization that the client
 * is configured for: {@code lumo.auth().redeemIdentityAssertion(request)}.
 *
 * @param assertion the assertion. Required.
 * @param scopes    a narrower scope; empty for the scope of the assertion
 * @param client    how the application authenticates at this organization; null for the client ID
 *                  and secret of the {@code LumoAuth} client
 */
public record RedeemIdentityAssertionRequest(String assertion, List<String> scopes, ClientAuthentication client) {

    public RedeemIdentityAssertionRequest {
        scopes = Models.list(scopes);
    }

    public static RedeemIdentityAssertionRequest of(String assertion) {
        return new RedeemIdentityAssertionRequest(assertion, null, null);
    }

    public static RedeemIdentityAssertionRequest of(IdentityAssertion assertion) {
        return new RedeemIdentityAssertionRequest(assertion == null ? null : assertion.assertion(), null, null);
    }

    public RedeemIdentityAssertionRequest scopes(List<String> value) {
        return new RedeemIdentityAssertionRequest(assertion, value, client);
    }

    public RedeemIdentityAssertionRequest scopes(String... value) {
        return scopes(value == null ? null : Arrays.asList(value));
    }

    public RedeemIdentityAssertionRequest client(ClientAuthentication value) {
        return new RedeemIdentityAssertionRequest(assertion, scopes, value);
    }

    /** The record without the assertion, which shows only as present or absent. */
    @Override
    public String toString() {
        return "RedeemIdentityAssertionRequest[assertion=" + Models.secret(assertion) + ", scopes=" + scopes + "]";
    }
}
