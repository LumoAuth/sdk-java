package io.lumoauth.spring;

import io.lumoauth.LumoAuth;
import io.lumoauth.jose.Jws;
import io.lumoauth.model.ClientAuthentication;
import io.lumoauth.model.RevokeRequest;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.web.authentication.logout.LogoutHandler;

import java.time.Duration;
import java.time.Instant;

/**
 * Revokes the tokens of the LumoAuth sign-in (RFC 7009) when a person signs out, and removes them from the app.
 * Without this, a refresh token that nobody uses any more stays valid until it expires. The starter's
 * {@code SecurityFilterChain} uses it. In a chain of your own, add the bean:
 * <pre>{@code http.logout(logout -> logout.addLogoutHandler(revocation));}</pre>
 *
 * <p>Spring Security keeps one set of tokens for each person by default, not one for each browser: the last
 * sign-in wins. A sign-out in one browser must not take the tokens of another one. So with such a store the
 * tokens are revoked only when they come from the sign-in that ends: the {@code auth_time} of the access token
 * is the one of the session's ID token. When this cannot be told, the tokens stay. An app that declares a
 * {@link HttpSessionOAuth2AuthorizedClientRepository} bean keeps the tokens of each browser apart, and every
 * sign-out revokes its own.
 *
 * <p>A failure is logged and never stops the sign-out. It waits 5 seconds at most.
 */
public final class LumoAuthTokenRevocationLogoutHandler implements LogoutHandler {

    /** The longest time that a sign-out waits for LumoAuth. */
    static final Duration TIMEOUT = Duration.ofSeconds(5);

    private static final Log log = LogFactory.getLog(LumoAuthTokenRevocationLogoutHandler.class);

    private final ObjectProvider<LumoAuth> lumo;
    private final ObjectProvider<OAuth2AuthorizedClientRepository> repositories;
    private final LumoAuthLoginKeys keys;
    private final String registrationId;

    /**
     * @param keys           the keys of the sign-in; its private key authenticates a {@code private_key_jwt} client
     * @param registrationId the client registration of the LumoAuth sign-in; the tokens of any other one are left alone
     */
    public LumoAuthTokenRevocationLogoutHandler(ObjectProvider<LumoAuth> lumo, ObjectProvider<OAuth2AuthorizedClientRepository> repositories,
                                                LumoAuthLoginKeys keys, String registrationId) {
        this.lumo = lumo;
        this.repositories = repositories;
        this.keys = keys;
        this.registrationId = registrationId;
    }

    @Override
    public void logout(HttpServletRequest request, HttpServletResponse response, Authentication authentication) {
        // Only the LumoAuth sign-in: another provider's token must never be sent to LumoAuth.
        if (!(authentication instanceof OAuth2AuthenticationToken login)
            || !registrationId.equals(login.getAuthorizedClientRegistrationId())) {
            return;
        }
        try {
            OAuth2AuthorizedClientRepository repository = repositories.getIfAvailable();
            OAuth2AuthorizedClient client = repository == null ? null
                : repository.loadAuthorizedClient(registrationId, login, request);
            if (client == null) {
                return;
            }
            if (!(repository instanceof HttpSessionOAuth2AuthorizedClientRepository) && !ofThisSignIn(login, client)) {
                log.debug("The stored tokens are not known to come from the sign-in that ends: they are not revoked");
                return;
            }
            repository.removeAuthorizedClient(registrationId, login, request, response);
            boolean refresh = client.getRefreshToken() != null;
            RevokeRequest revocation = RevokeRequest
                .of(refresh ? client.getRefreshToken().getTokenValue() : client.getAccessToken().getTokenValue())
                .hint(refresh ? RevokeRequest.HINT_REFRESH_TOKEN : RevokeRequest.HINT_ACCESS_TOKEN);
            lumo.getObject().auth().revoke(revocation, clientAuthentication(client.getClientRegistration()), TIMEOUT);
        } catch (RuntimeException e) {
            log.info("The tokens of the session could not be revoked at sign-out: " + e.getClass().getSimpleName() + ": " + e.getMessage());
        }
    }

    /** Whether the stored access token and the session's ID token name the same sign-in (a refresh keeps {@code auth_time}). */
    private static boolean ofThisSignIn(OAuth2AuthenticationToken login, OAuth2AuthorizedClient client) {
        if (!(login.getPrincipal() instanceof OidcUser user)) {
            return false;
        }
        Instant signedInAt = user.getIdToken().getAuthenticatedAt();
        Object tokenOf;
        try {
            tokenOf = Jws.decode(client.getAccessToken().getTokenValue()).claims().get("auth_time");
        } catch (RuntimeException e) {
            return false;
        }
        return signedInAt != null && tokenOf instanceof Number seconds && seconds.longValue() == signedInAt.getEpochSecond();
    }

    /** The authentication that the registration uses at the token endpoint. */
    private ClientAuthentication clientAuthentication(ClientRegistration registration) {
        ClientAuthenticationMethod method = registration.getClientAuthenticationMethod();
        if (ClientAuthenticationMethod.PRIVATE_KEY_JWT.equals(method)) {
            if (keys == null || keys.assertionSigner() == null) {
                throw new IllegalStateException("the registration uses private_key_jwt and lumoauth.login.private-key is not set");
            }
            return ClientAuthentication.privateKeyJwt(registration.getClientId(), keys.assertionSigner());
        }
        if (ClientAuthenticationMethod.NONE.equals(method)) {
            return ClientAuthentication.none(registration.getClientId());
        }
        return ClientAuthenticationMethod.CLIENT_SECRET_POST.equals(method)
            ? ClientAuthentication.secretPost(registration.getClientId(), registration.getClientSecret())
            : ClientAuthentication.secretBasic(registration.getClientId(), registration.getClientSecret());
    }
}
