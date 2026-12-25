package io.lumoauth.model;

import java.util.List;

/**
 * An identity assertion (ID-JAG): a grant that an application presents at the authorization server
 * of another application to get an access token there, with no second consent screen. It works once
 * and lasts a few minutes. It is not an access token, and the SDK never sends it as a bearer token.
 *
 * @param assertion the assertion
 * @param expiresIn the lifetime in seconds; null when the answer has none
 * @param scope     the scope of the assertion; null when the answer names none
 * @param audience  the audience that the request named
 */
public record IdentityAssertion(String assertion, Integer expiresIn, String scope, String audience) {

    /** The scope values, split on white space; empty when the answer names none. */
    public List<String> scopes() {
        return Models.splitScopes(scope);
    }

    /** The record without the assertion, which shows only as present or absent. */
    @Override
    public String toString() {
        return "IdentityAssertion[assertion=" + Models.secret(assertion) + ", expiresIn=" + expiresIn + ", scope=" + scope
            + ", audience=" + audience + "]";
    }
}
