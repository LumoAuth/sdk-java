package io.lumoauth.spring;

import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.security.authentication.InsufficientAuthenticationException;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.AuthorizedClientServiceOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizeRequest;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientProvider;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientProviderBuilder;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2AuthorizationException;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClientResponseException;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.time.Instant;
import java.util.Optional;

/**
 * Reads the access token of an OIDC browser login ({@link OAuth2AuthenticationToken}) from its
 * {@link OAuth2AuthorizedClient}. The token is refreshed with the refresh token when it has expired.
 *
 * <p>It uses the app's {@link OAuth2AuthorizedClientManager} bean when there is one. Otherwise it builds a
 * manager from the {@link OAuth2AuthorizedClientRepository} (inside a servlet request) or the
 * {@link OAuth2AuthorizedClientService} (outside one). Both managers refresh expired tokens.
 * When the login has no usable token, the result is empty, and the caller denies the check.
 *
 * <p>A failed refresh is not a denial. A refused refresh token throws an
 * {@code InsufficientAuthenticationException}, so the person signs in again. When LumoAuth could not
 * answer, or refused the application's own credential, the resolver throws a
 * {@link LumoAuthNoDecisionException} (503 or 502).
 */
public class OAuth2AuthorizedClientAccessTokenResolver implements UserAccessTokenResolver {

    private static final Log log = LogFactory.getLog(OAuth2AuthorizedClientAccessTokenResolver.class);

    private final ObjectProvider<OAuth2AuthorizedClientManager> managers;
    private final ObjectProvider<ClientRegistrationRepository> registrations;
    private final ObjectProvider<OAuth2AuthorizedClientRepository> repositories;
    private final ObjectProvider<OAuth2AuthorizedClientService> services;
    private final ObjectProvider<org.springframework.security.oauth2.client.endpoint.OAuth2AccessTokenResponseClient<
        org.springframework.security.oauth2.client.endpoint.OAuth2RefreshTokenGrantRequest>> refreshClients;

    public OAuth2AuthorizedClientAccessTokenResolver(ObjectProvider<OAuth2AuthorizedClientManager> managers,
                                                     ObjectProvider<ClientRegistrationRepository> registrations,
                                                     ObjectProvider<OAuth2AuthorizedClientRepository> repositories,
                                                     ObjectProvider<OAuth2AuthorizedClientService> services) {
        this(managers, registrations, repositories, services, null);
    }

    /**
     * @param refreshClients the refresh token response client of the app (the starter publishes one for
     *                       private_key_jwt and DPoP); the manager that this resolver builds uses it
     */
    public OAuth2AuthorizedClientAccessTokenResolver(ObjectProvider<OAuth2AuthorizedClientManager> managers,
                                                     ObjectProvider<ClientRegistrationRepository> registrations,
                                                     ObjectProvider<OAuth2AuthorizedClientRepository> repositories,
                                                     ObjectProvider<OAuth2AuthorizedClientService> services,
                                                     ObjectProvider<org.springframework.security.oauth2.client.endpoint.OAuth2AccessTokenResponseClient<
                                                         org.springframework.security.oauth2.client.endpoint.OAuth2RefreshTokenGrantRequest>> refreshClients) {
        this.managers = managers;
        this.registrations = registrations;
        this.repositories = repositories;
        this.services = services;
        this.refreshClients = refreshClients;
    }

    @Override
    public Optional<String> resolve(Authentication authentication) {
        if (!(authentication instanceof OAuth2AuthenticationToken login)) {
            return Optional.empty();
        }
        OAuth2AuthorizedClientManager manager = manager();
        if (manager == null) {
            log.debug("No OAuth2AuthorizedClientManager could be built (no ClientRegistrationRepository, "
                + "OAuth2AuthorizedClientRepository or OAuth2AuthorizedClientService bean)");
            return Optional.empty();
        }
        OAuth2AuthorizedClient client;
        try {
            client = manager.authorize(OAuth2AuthorizeRequest
                .withClientRegistrationId(login.getAuthorizedClientRegistrationId())
                .principal(login)
                .build());
        } catch (OAuth2AuthorizationException e) {
            return renewalFailed(login.getAuthorizedClientRegistrationId(), e);
        } catch (IllegalArgumentException e) {
            log.debug("Could not obtain the access token of the OIDC login '"
                + login.getAuthorizedClientRegistrationId() + "': " + e.getMessage());
            return Optional.empty();
        }
        if (client == null || client.getAccessToken() == null) {
            log.debug("The OIDC login '" + login.getAuthorizedClientRegistrationId() + "' has no authorized client");
            return Optional.empty();
        }
        OAuth2AccessToken token = client.getAccessToken();
        if (token.getExpiresAt() != null && token.getExpiresAt().isBefore(Instant.now())) {
            log.debug("The access token of the OIDC login '" + login.getAuthorizedClientRegistrationId()
                + "' has expired and could not be refreshed");
            return Optional.empty();
        }
        return Optional.ofNullable(token.getTokenValue()).filter(v -> !v.isBlank());
    }

    /**
     * The renewal of the session's access token failed. A refused refresh token ({@code invalid_grant})
     * ends the use of the session's tokens: the caller signs in again (401 for a request without a
     * browser). When LumoAuth could not answer, the request gets 503 and the session stays. When LumoAuth
     * refused the application's own credential or request, the request gets 502. The reason is logged as
     * a warning and never goes to the caller.
     */
    private static Optional<String> renewalFailed(String registrationId, OAuth2AuthorizationException e) {
        String code = e.getError() == null ? "" : e.getError().getErrorCode();
        if ("client_authorization_required".equals(code)) {
            log.debug("The OIDC login '" + registrationId + "' has no authorized client");
            return Optional.empty();
        }
        if ("invalid_grant".equals(code)) {
            log.debug("LumoAuth refused the refresh token of the OIDC login '" + registrationId + "'");
            throw new InsufficientAuthenticationException("The session's access token could not be renewed", e);
        }
        int status = 0;
        boolean noConnection = false;
        Throwable cause = e;
        for (int depth = 0; cause != null && depth < 10; depth++) {
            if (cause instanceof RestClientResponseException answer) {
                status = answer.getStatusCode().value();
                break;
            }
            if (cause instanceof ResourceAccessException) {
                noConnection = true;
                break;
            }
            cause = cause.getCause() == cause ? null : cause.getCause();
        }
        boolean unavailable = noConnection || status == 429 || status >= 500
            || "server_error".equals(code) || "temporarily_unavailable".equals(code);
        if (unavailable) {
            log.warn("LumoAuth could not renew the access token of the OIDC login '" + registrationId
                + "'; the request is refused with 503: " + e.getMessage());
            throw LumoAuthNoDecisionException.unavailable(null, e);
        }
        log.warn("LumoAuth refused the token request of this application for the OIDC login '" + registrationId
            + "'; the request is refused with 502: " + e.getMessage());
        throw LumoAuthNoDecisionException.refused(e);
    }

    private OAuth2AuthorizedClientManager manager() {
        OAuth2AuthorizedClientManager own = managers.getIfAvailable();
        if (own != null) {
            return own;
        }
        ClientRegistrationRepository clientRegistrations = registrations.getIfAvailable();
        if (clientRegistrations == null) {
            return null;
        }
        var refreshClient = refreshClients == null ? null : refreshClients.getIfAvailable();
        OAuth2AuthorizedClientProvider provider = refreshClient == null
            ? OAuth2AuthorizedClientProviderBuilder.builder().refreshToken().build()
            : OAuth2AuthorizedClientProviderBuilder.builder().refreshToken(refresh -> refresh.accessTokenResponseClient(refreshClient)).build();
        OAuth2AuthorizedClientRepository repository = repositories.getIfAvailable();
        if (repository != null && RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attrs
            && attrs.getResponse() != null) {
            DefaultOAuth2AuthorizedClientManager manager = new DefaultOAuth2AuthorizedClientManager(clientRegistrations, repository);
            manager.setAuthorizedClientProvider(provider);
            return manager;
        }
        OAuth2AuthorizedClientService service = services.getIfAvailable();
        if (service != null) {
            AuthorizedClientServiceOAuth2AuthorizedClientManager manager =
                new AuthorizedClientServiceOAuth2AuthorizedClientManager(clientRegistrations, service);
            manager.setAuthorizedClientProvider(provider);
            return manager;
        }
        return null;
    }
}
