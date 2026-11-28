package io.lumoauth.spring;

import io.lumoauth.LumoAuth;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Condition;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.context.annotation.Conditional;
import org.springframework.core.env.Environment;
import org.springframework.core.type.AnnotatedTypeMetadata;
import org.springframework.security.oauth2.client.endpoint.OAuth2AccessTokenResponseClient;
import org.springframework.security.oauth2.client.endpoint.OAuth2AuthorizationCodeGrantRequest;
import org.springframework.security.oauth2.client.endpoint.OAuth2RefreshTokenGrantRequest;
import org.springframework.security.oauth2.client.web.OAuth2LoginAuthenticationFilter;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.LogoutConfigurer;
import org.springframework.security.oauth2.client.oidc.web.logout.OidcClientInitiatedLogoutSuccessHandler;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.oidc.IdTokenClaimNames;
import org.springframework.security.oauth2.server.resource.introspection.OpaqueTokenIntrospector;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.AnyRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;

import java.util.Map;

/**
 * Browser sign-in through Spring Security's OIDC login, enabled by
 * {@code lumoauth.login.client-id}:
 * <ul>
 *   <li>a {@link ClientRegistration} named {@code lumoauth} (login at
 *       {@code /oauth2/authorization/lumoauth}, callback at
 *       {@code /login/oauth2/code/lumoauth}) built from the known LumoAuth
 *       endpoints, so no discovery request is made at startup;</li>
 *   <li>a default {@link SecurityFilterChain} that requires sign-in everywhere
 *       except {@code lumoauth.login.permit-all} and accepts LumoAuth bearer
 *       tokens when the introspector is present. Its sign-out ({@code POST /logout})
 *       also ends the LumoAuth session (OpenID Connect RP-initiated logout) unless
 *       {@code lumoauth.login.rp-initiated-logout=false}. It backs off when the app
 *       defines its own chain, or {@code lumoauth.login.default-filter-chain=false}.</li>
 *   <li>with {@code lumoauth.login.use-par=true}, a {@link LumoAuthPushedAuthorizationRequestResolver} bean
 *       that pushes each authorization request first (RFC 9126); the default chain uses it.</li>
 *   <li>a FAPI 2 sign-in with {@code private-key} (private_key_jwt on PAR, the code exchange and the refresh,
 *       through Spring Security's token response client beans), {@code sign-requests} (a request object),
 *       {@code response-mode: jwt} (JARM, verified by {@link LumoAuthJarmCallbackFilter} before the code is
 *       used) and {@code dpop} (proofs on PAR, the code exchange, the refresh and the session's calls).</li>
 * </ul>
 */
@AutoConfiguration(after = LumoAuthSecurityAutoConfiguration.class,
    beforeName = {
        "org.springframework.boot.security.autoconfigure.SecurityAutoConfiguration",
        "org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration",
        "org.springframework.boot.security.oauth2.client.autoconfigure.OAuth2ClientAutoConfiguration",
        "org.springframework.boot.security.oauth2.client.autoconfigure.servlet.OAuth2ClientWebSecurityAutoConfiguration",
        "org.springframework.boot.security.oauth2.server.resource.autoconfigure.OAuth2ResourceServerAutoConfiguration",
        "org.springframework.boot.security.oauth2.server.resource.autoconfigure.web.OAuth2ResourceServerWebSecurityAutoConfiguration"
    })
@ConditionalOnClass({ClientRegistrationRepository.class, SecurityFilterChain.class})
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnProperty(prefix = "lumoauth.login", name = "client-id")
public class LumoAuthLoginAutoConfiguration {

    /** The LumoAuth client registration for the configured organization. */
    public static ClientRegistration clientRegistration(LumoAuthProperties props) {
        String issuer = props.issuer();
        // On the platform host the endpoints hang off the issuer. With a custom domain the issuer is
        // the bare domain and the endpoints are under /api/v1.
        String api = props.apiBaseUrl();
        LumoAuthProperties.Login login = props.getLogin();
        boolean keyBased = login.getPrivateKey() != null && !login.getPrivateKey().isBlank();
        boolean confidential = !keyBased && login.getClientSecret() != null && !login.getClientSecret().isBlank();
        ClientRegistration.Builder builder = ClientRegistration.withRegistrationId(login.getRegistrationId())
            .clientId(login.getClientId())
            .clientSecret(confidential ? login.getClientSecret() : null)
            .clientAuthenticationMethod(keyBased ? ClientAuthenticationMethod.PRIVATE_KEY_JWT
                : confidential ? ClientAuthenticationMethod.CLIENT_SECRET_BASIC : ClientAuthenticationMethod.NONE)
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
            .scope(login.getScopes())
            .authorizationUri(api + "/oauth/authorize")
            .tokenUri(api + "/oauth/token")
            .userInfoUri(api + "/oauth/userinfo")
            .userNameAttributeName(IdTokenClaimNames.SUB)
            .jwkSetUri(api + "/.well-known/jwks.json")
            .issuerUri(issuer)
            .providerConfigurationMetadata(Map.of("end_session_endpoint", api + "/oauth/logout"))
            .clientName("LumoAuth");
        return builder.build();
    }

    @Bean
    @ConditionalOnMissingBean(ClientRegistrationRepository.class)
    public InMemoryClientRegistrationRepository lumoAuthClientRegistrationRepository(LumoAuthProperties props) {
        return new InMemoryClientRegistrationRepository(clientRegistration(props));
    }

    /** The keys of the sign-in: the application's private key and the DPoP key, when they are configured. */
    @Bean
    @ConditionalOnMissingBean(LumoAuthLoginKeys.class)
    public LumoAuthLoginKeys lumoAuthLoginKeys(LumoAuthProperties props) {
        return LumoAuthLoginKeys.from(props.getLogin());
    }

    /**
     * Builds each authorization request: pushed first (RFC 9126) with {@code lumoauth.login.use-par}, signed with
     * {@code sign-requests}, with {@code response-mode} and PKCE. An app with its own filter chain sets it with
     * {@code oauth2Login(o -> o.authorizationEndpoint(e -> e.authorizationRequestResolver(resolver)))}.
     */
    @Bean
    @ConditionalOnMissingBean(LumoAuthPushedAuthorizationRequestResolver.class)
    @Conditional(OwnAuthorizationRequests.class)
    public LumoAuthPushedAuthorizationRequestResolver lumoAuthPushedAuthorizationRequestResolver(
        ClientRegistrationRepository registrations, LumoAuth lumo, LumoAuthLoginKeys keys, LumoAuthProperties props) {
        return LumoAuthPushedAuthorizationRequestResolver.forLogin(registrations, lumo, keys, props.getLogin().isUsePar());
    }

    /**
     * The code exchange of the login: Spring Security's {@code RestClientAuthorizationCodeTokenResponseClient} with a
     * private_key_jwt assertion and a DPoP proof per request. Spring Security's login uses this bean.
     */
    @Bean
    @ConditionalOnMissingBean(name = "lumoAuthAuthorizationCodeTokenResponseClient")
    @Conditional(KeyBasedTokenRequests.class)
    public OAuth2AccessTokenResponseClient<OAuth2AuthorizationCodeGrantRequest> lumoAuthAuthorizationCodeTokenResponseClient(
        LumoAuthProperties props, LumoAuthLoginKeys keys) {
        return LumoAuthTokenResponseClients.authorizationCode(props.issuer(), keys);
    }

    /** The refresh of the session: the same, for Spring Security's {@code OAuth2AuthorizedClientManager}. */
    @Bean
    @ConditionalOnMissingBean(name = "lumoAuthRefreshTokenResponseClient")
    @Conditional(KeyBasedTokenRequests.class)
    public OAuth2AccessTokenResponseClient<OAuth2RefreshTokenGrantRequest> lumoAuthRefreshTokenResponseClient(
        LumoAuthProperties props, LumoAuthLoginKeys keys) {
        return LumoAuthTokenResponseClients.refreshToken(props.issuer(), keys);
    }

    /**
     * DPoP for the app's own calls with the session's token, for {@code lumoauth.login.dpop=true}: add it to a
     * {@code RestClient} after the interceptor that sets the token.
     */
    @Bean
    @ConditionalOnMissingBean(name = "lumoAuthDpopRequestInterceptor")
    @ConditionalOnProperty(prefix = "lumoauth.login", name = "dpop", havingValue = "true")
    public LumoAuthDpopRequestInterceptor lumoAuthDpopRequestInterceptor(LumoAuthLoginKeys keys) {
        return new LumoAuthDpopRequestInterceptor(keys.dpop());
    }

    /**
     * Spring Security's {@code OidcUserService} for a DPoP-bound sign-in: its UserInfo request presents the token
     * as {@code DPoP} with a proof (LumoAuth refuses a bound token sent as {@code Bearer}). Spring Security's login
     * uses this bean.
     */
    @Bean
    @ConditionalOnMissingBean(name = "lumoAuthOidcUserService")
    @ConditionalOnProperty(prefix = "lumoauth.login", name = "dpop", havingValue = "true")
    public org.springframework.security.oauth2.client.userinfo.OAuth2UserService<
        org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest,
        org.springframework.security.oauth2.core.oidc.user.OidcUser> lumoAuthOidcUserService(LumoAuthLoginKeys keys) {
        org.springframework.web.client.RestTemplate rest = new org.springframework.web.client.RestTemplate();
        rest.setErrorHandler(new org.springframework.security.oauth2.client.http.OAuth2ErrorResponseErrorHandler());
        rest.getInterceptors().add(new LumoAuthDpopRequestInterceptor(keys.dpop()));
        org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService users =
            new org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService();
        users.setRestOperations(rest);
        org.springframework.security.oauth2.client.oidc.userinfo.OidcUserService oidc =
            new org.springframework.security.oauth2.client.oidc.userinfo.OidcUserService();
        oidc.setOauth2UserService(users);
        return oidc;
    }

    /** The resolver is needed for PAR, signed requests or a response mode. */
    static final class OwnAuthorizationRequests implements Condition {
        @Override
        public boolean matches(ConditionContext context, AnnotatedTypeMetadata metadata) {
            Environment env = context.getEnvironment();
            return env.getProperty("lumoauth.login.use-par", Boolean.class, false)
                || env.getProperty("lumoauth.login.sign-requests", Boolean.class, false)
                || !env.getProperty("lumoauth.login.response-mode", "").isBlank();
        }
    }

    /** Token requests need their own client for a private key or DPoP. */
    static final class KeyBasedTokenRequests implements Condition {
        @Override
        public boolean matches(ConditionContext context, AnnotatedTypeMetadata metadata) {
            Environment env = context.getEnvironment();
            return !env.getProperty("lumoauth.login.private-key", "").isBlank()
                || env.getProperty("lumoauth.login.dpop", Boolean.class, false);
        }
    }

    @Bean
    @ConditionalOnMissingBean(SecurityFilterChain.class)
    @ConditionalOnProperty(prefix = "lumoauth.login", name = "default-filter-chain", havingValue = "true", matchIfMissing = true)
    public SecurityFilterChain lumoAuthSecurityFilterChain(HttpSecurity http, LumoAuthProperties props,
                                                           ObjectProvider<OpaqueTokenIntrospector> introspector,
                                                           ObjectProvider<ClientRegistrationRepository> registrations,
                                                           ObjectProvider<LumoAuthPushedAuthorizationRequestResolver> parResolver,
                                                           ObjectProvider<LumoAuthLoginKeys> loginKeys,
                                                           ObjectProvider<LumoAuth> lumo) throws Exception {
        LumoAuthProperties.Login login = props.getLogin();
        RequestMatcher[] permitAll = login.getPermitAll().stream()
            .map(pattern -> PathPatternRequestMatcher.withDefaults().matcher(pattern))
            .toArray(RequestMatcher[]::new);
        http.authorizeHttpRequests(auth -> auth
                .requestMatchers(permitAll).permitAll()
                .anyRequest().authenticated())
            .oauth2Login(oauth2 -> {
                oauth2.defaultSuccessUrl(login.getSuccessUrl(), false);
                OAuth2AuthorizationRequestResolver resolver = parResolver.getIfAvailable();
                if (resolver != null) {
                    oauth2.authorizationEndpoint(endpoint -> endpoint.authorizationRequestResolver(resolver));
                }
            });
        LumoAuthLoginKeys keys = loginKeys.getIfAvailable();
        ClientRegistrationRepository callbackRegistrations = registrations.getIfAvailable();
        if (keys != null && keys.signedResponses() && callbackRegistrations != null) {
            http.addFilterBefore(new LumoAuthJarmCallbackFilter(lumo.getObject(), callbackRegistrations, true),
                OAuth2LoginAuthenticationFilter.class);
        }
        OpaqueTokenIntrospector tokenIntrospector = introspector.getIfAvailable();
        if (tokenIntrospector != null) {
            http.oauth2ResourceServer(oauth2 -> oauth2.opaqueToken(opaque -> opaque.introspector(tokenIntrospector)));
        }
        ClientRegistrationRepository repository = registrations.getIfAvailable();
        // A Customizer<HttpSecurity> bean of the app has already run here. It may have turned sign-out off:
        // calling http.logout() would turn it on again.
        if (login.isRpInitiatedLogout() && repository != null && signOutIsOn(http)) {
            http.logout(logout -> logout.defaultLogoutSuccessHandlerFor(endSessionHandler(repository, login), AnyRequestMatcher.INSTANCE));
        }
        return http.build();
    }

    @SuppressWarnings("unchecked")
    private static boolean signOutIsOn(HttpSecurity http) {
        return http.getConfigurer(LogoutConfigurer.class) != null;
    }

    /**
     * Sends a person who signs out of an OpenID Connect session to the end-session endpoint of its client
     * registration, with {@code id_token_hint} and {@code post_logout_redirect_uri}, so that the LumoAuth
     * session ends too. Any other session, or a registration without an end-session endpoint, ends locally
     * and goes to {@code /login?logout}, as with Spring Security's default. It is set as the default success
     * handler only: a logout success handler that the app sets (for example in a {@code Customizer<HttpSecurity>}
     * bean) is used instead.
     */
    static OidcClientInitiatedLogoutSuccessHandler endSessionHandler(ClientRegistrationRepository repository,
                                                                     LumoAuthProperties.Login login) {
        OidcClientInitiatedLogoutSuccessHandler handler = new OidcClientInitiatedLogoutSuccessHandler(repository);
        handler.setPostLogoutRedirectUri(login.getPostLogoutRedirectUri());
        handler.setDefaultTargetUrl("/login?logout");
        return handler;
    }
}
