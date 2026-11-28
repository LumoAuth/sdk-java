package io.lumoauth.model;

import io.lumoauth.errors.LumoAuthConfigException;

/**
 * The application whose sign-in a person uses to let an agent act for them. An agent never starts a
 * sign-in: the person consents to an application of the organization, the application redeems the code
 * and holds the person's tokens, and the agent exchanges the person's access token (RFC 8693).
 *
 * @param clientId      the application's client ID (not the agent's {@code agt_…} ID). Required.
 * @param redirectUri   one of the application's registered redirect URIs. Required.
 * @param clientSecret  the application's secret when it is confidential; null for a public application,
 *                      which relies on PKCE alone
 * @param offlineAccess whether to ask for {@code offline_access}: the application then gets a refresh token,
 *                      which renews the person's token and lets {@code DelegationChain.revoke} end the grant
 */
public record ConsentApplication(String clientId, String redirectUri, String clientSecret, boolean offlineAccess) {

    public ConsentApplication {
        if (clientId == null || clientId.isBlank()) {
            throw new LumoAuthConfigException("the application's client ID is required for the consent flow");
        }
        if (redirectUri == null || redirectUri.isBlank()) {
            throw new LumoAuthConfigException("a registered redirect URI of the application is required for the consent flow");
        }
        if (clientSecret != null && clientSecret.isBlank()) {
            clientSecret = null;
        }
    }

    /** A public application (PKCE only), with {@code offline_access}. */
    public static ConsentApplication publicApplication(String clientId, String redirectUri) {
        return new ConsentApplication(clientId, redirectUri, null, true);
    }

    /** A confidential application, with {@code offline_access}. */
    public static ConsentApplication confidentialApplication(String clientId, String redirectUri, String clientSecret) {
        if (clientSecret == null || clientSecret.isBlank()) {
            throw new LumoAuthConfigException("a confidential application needs its client secret");
        }
        return new ConsentApplication(clientId, redirectUri, clientSecret, true);
    }

    /** This application without {@code offline_access}: no refresh token, so no renewal and no revocation at the server. */
    public ConsentApplication withoutOfflineAccess() {
        return new ConsentApplication(clientId, redirectUri, clientSecret, false);
    }

    /** Without the secret: it shows only as present or absent. */
    @Override
    public String toString() {
        return "ConsentApplication[clientId=" + clientId + ", redirectUri=" + redirectUri + ", clientSecret="
            + Models.secret(clientSecret) + ", offlineAccess=" + offlineAccess + "]";
    }
}
