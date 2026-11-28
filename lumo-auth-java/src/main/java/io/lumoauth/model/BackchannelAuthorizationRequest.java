package io.lumoauth.model;

import io.lumoauth.errors.LumoAuthValidationException;

import java.util.Arrays;
import java.util.List;

/**
 * An OpenID CIBA authentication request of an application (poll mode): LumoAuth asks the person by push
 * or by e-mail, and the application polls the token endpoint for the result.
 *
 * <pre>{@code
 * BackchannelAuthorizationRequest.loginHint(ClientAuthentication.secretBasic(clientId, secret), "maya@acme.com")
 *     .scopes("openid", "profile").bindingMessage("Refund INV-1001: 42.00 EUR")
 * }</pre>
 *
 * Exactly one hint names the person: {@code login_hint} (an e-mail address or a user ID),
 * {@code id_token_hint} (an ID token that LumoAuth issued to this client) or {@code login_hint_token}.
 *
 * @param client           how the application authenticates (CIBA is for confidential applications)
 * @param loginHint        the person's e-mail address or user ID
 * @param idTokenHint      an ID token of the person
 * @param loginHintToken   a login hint token
 * @param scopes           the scopes to ask for; LumoAuth refuses an empty scope
 * @param bindingMessage   a short text shown on the person's device and in the application, or null
 * @param requestedExpiry  seconds the request may wait for the person (0: the application's setting)
 * @param acrValues        requested authentication context classes, space-separated, or null
 */
public record BackchannelAuthorizationRequest(ClientAuthentication client, String loginHint, String idTokenHint,
                                              String loginHintToken, List<String> scopes, String bindingMessage,
                                              int requestedExpiry, String acrValues) {

    public BackchannelAuthorizationRequest {
        if (client == null) {
            throw new LumoAuthValidationException("client authentication is required for a CIBA request");
        }
        scopes = Models.list(scopes);
    }

    /** A request that names the person by e-mail address or user ID. */
    public static BackchannelAuthorizationRequest loginHint(ClientAuthentication client, String value) {
        return new BackchannelAuthorizationRequest(client, value, null, null, null, null, 0, null);
    }

    /** A request that names the person with an ID token that LumoAuth issued to this client. */
    public static BackchannelAuthorizationRequest idTokenHint(ClientAuthentication client, String value) {
        return new BackchannelAuthorizationRequest(client, null, value, null, null, null, 0, null);
    }

    /** A request that names the person with a login hint token. */
    public static BackchannelAuthorizationRequest loginHintToken(ClientAuthentication client, String value) {
        return new BackchannelAuthorizationRequest(client, null, null, value, null, null, 0, null);
    }

    public BackchannelAuthorizationRequest scopes(String... value) {
        return scopes(value == null ? null : Arrays.asList(value));
    }

    public BackchannelAuthorizationRequest scopes(List<String> value) {
        return new BackchannelAuthorizationRequest(client, loginHint, idTokenHint, loginHintToken, value, bindingMessage,
            requestedExpiry, acrValues);
    }

    public BackchannelAuthorizationRequest bindingMessage(String value) {
        return new BackchannelAuthorizationRequest(client, loginHint, idTokenHint, loginHintToken, scopes, value,
            requestedExpiry, acrValues);
    }

    public BackchannelAuthorizationRequest requestedExpiry(int seconds) {
        return new BackchannelAuthorizationRequest(client, loginHint, idTokenHint, loginHintToken, scopes, bindingMessage,
            seconds, acrValues);
    }

    public BackchannelAuthorizationRequest acrValues(String value) {
        return new BackchannelAuthorizationRequest(client, loginHint, idTokenHint, loginHintToken, scopes, bindingMessage,
            requestedExpiry, value);
    }

    /** The record without the hints that identify the person or carry a token. */
    @Override
    public String toString() {
        return "BackchannelAuthorizationRequest[client=" + client + ", loginHint=" + Models.secret(loginHint)
            + ", idTokenHint=" + Models.secret(idTokenHint) + ", loginHintToken=" + Models.secret(loginHintToken)
            + ", scopes=" + scopes + ", requestedExpiry=" + requestedExpiry + "]";
    }
}
