package io.lumoauth.spring;

import io.lumoauth.aauth.Jwks;
import io.lumoauth.jose.Jws;
import io.lumoauth.jose.SigningKey;
import io.lumoauth.spring.support.FakeServer;
import io.lumoauth.spring.support.FakeServer.Reply;
import jakarta.servlet.Filter;
import jakarta.servlet.http.HttpServletRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.security.autoconfigure.SecurityAutoConfiguration;
import org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration;
import org.springframework.boot.security.oauth2.client.autoconfigure.OAuth2ClientAutoConfiguration;
import org.springframework.boot.security.oauth2.client.autoconfigure.servlet.OAuth2ClientWebSecurityAutoConfiguration;
import org.springframework.boot.test.context.assertj.AssertableWebApplicationContext;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.core.ResolvableType;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.oauth2.client.endpoint.OAuth2AccessTokenResponseClient;
import org.springframework.security.oauth2.client.endpoint.OAuth2AuthorizationCodeGrantRequest;
import org.springframework.security.oauth2.client.endpoint.OAuth2RefreshTokenGrantRequest;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestRedirectFilter;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.core.endpoint.OAuth2AccessTokenResponse;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationExchange;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationResponse;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.logout.LogoutFilter;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.http.client.ClientHttpRequestInterceptor;
import org.springframework.web.client.RestClient;
import org.springframework.web.util.UriComponentsBuilder;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * A FAPI 2 sign-in with the starter's properties: private_key_jwt on PAR, the code exchange and the
 * refresh; a signed request object pushed with PAR; JARM verified before the code is used; DPoP on PAR,
 * the code exchange and the refresh.
 */
class LumoAuthFapiLoginTest {

    private static final String API = "/orgs/acme/api/v1";

    private FakeServer server;
    private SigningKey appKey;
    private SigningKey orgKey;
    private WebApplicationContextRunner runner;

    @BeforeEach
    void start() {
        server = new FakeServer();
        appKey = SigningKey.generate("PS256", "fapi-app-1");
        orgKey = SigningKey.generate("RS256", "acme-rs256-1");
        server.on(API + "/.well-known/openid-configuration", Reply.json(Map.of("issuer", server.url() + API,
            "jwks_uri", server.url() + API + "/.well-known/jwks.json")));
        server.on(API + "/.well-known/jwks.json", Reply.json(Jwks.of(orgKey.publicJwk())));
        runner = new WebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(LumoAuthAutoConfiguration.class, LumoAuthSecurityAutoConfiguration.class,
                LumoAuthLoginAutoConfiguration.class, SecurityAutoConfiguration.class, ServletWebSecurityAutoConfiguration.class,
                OAuth2ClientAutoConfiguration.class, OAuth2ClientWebSecurityAutoConfiguration.class))
            .withPropertyValues("lumoauth.url=" + server.url(), "lumoauth.org-id=acme", "lumoauth.login.client-id=fapi_app",
                "lumoauth.login.private-key=" + appKey.privateKeyPem().replace("\n", "\\n"), "lumoauth.login.key-id=fapi-app-1",
                "lumoauth.login.key-algorithm=PS256", "lumoauth.login.use-par=true", "lumoauth.login.sign-requests=true",
                "lumoauth.login.response-mode=jwt", "lumoauth.login.dpop=true");
    }

    @AfterEach
    void stop() {
        server.close();
    }

    private static Filter filter(AssertableWebApplicationContext context, String simpleName) {
        return context.getBean(SecurityFilterChain.class).getFilters().stream()
            .filter(f -> f.getClass().getSimpleName().equals(simpleName)).findFirst().orElse(null);
    }

    @Test
    void signInPushesASignedRequestWithTheKeyAndAProof() {
        server.on(API + "/oauth/par", Reply.json(201, Map.of("request_uri", "urn:ietf:params:oauth:request_uri:f1", "expires_in", 60)));
        runner.run(context -> {
            ClientRegistration registration = context.getBean(ClientRegistrationRepository.class).findByRegistrationId("lumoauth");
            assertThat(registration.getClientAuthenticationMethod()).isEqualTo(ClientAuthenticationMethod.PRIVATE_KEY_JWT);
            MockHttpServletRequest request = new MockHttpServletRequest("GET", "/oauth2/authorization/lumoauth");
            request.setScheme("https");
            request.setServerName("app.example.com");
            request.setServerPort(443);
            MockHttpServletResponse response = new MockHttpServletResponse();
            filter(context, OAuth2AuthorizationRequestRedirectFilter.class.getSimpleName()).doFilter(request, response, new MockFilterChain());
            assertThat(response.getRedirectedUrl()).isEqualTo(server.url() + API
                + "/oauth/authorize?client_id=fapi_app&request_uri=urn%3Aietf%3Aparams%3Aoauth%3Arequest_uri%3Af1");

            FakeServer.Recorded par = server.requests().stream().filter(r -> r.path().endsWith("/oauth/par")).findFirst().orElseThrow();
            Map<String, String> form = par.form();
            assertThat(form.keySet()).containsExactlyInAnyOrder("request", "client_id", "client_assertion_type", "client_assertion");
            Jws.Decoded object = Jws.decode(form.get("request"));
            assertThat(object.header()).containsEntry("typ", "oauth-authz-req+jwt").containsEntry("alg", "PS256")
                .containsEntry("kid", "fapi-app-1");
            assertThat(object.claims()).containsEntry("response_mode", "jwt").containsEntry("client_id", "fapi_app")
                .containsEntry("redirect_uri", "https://app.example.com/login/oauth2/code/lumoauth")
                .containsEntry("code_challenge_method", "S256").containsKeys("state", "nonce", "code_challenge", "nbf", "exp", "jti");
            assertThat(Jws.verify(object, appKey.publicKey())).isTrue();
            Jws.Decoded assertion = Jws.decode(form.get("client_assertion"));
            assertThat(assertion.claims()).containsEntry("aud", server.url() + API).containsEntry("iss", "fapi_app");
            assertThat(Jws.decode(par.header("DPoP")).claims()).containsEntry("htu", server.url() + API + "/oauth/par");
        });
    }

    @Test
    @SuppressWarnings("unchecked")
    void theCodeExchangeAndTheRefreshUseTheKeyAndDpopAndRetryANonceWithANewAssertion() {
        Map<String, Object> tokens = Map.of("access_token", "at-1", "token_type", "DPoP", "expires_in", 3600,
            "refresh_token", "rt-1", "scope", "openid profile");
        server.queue(API + "/oauth/token",
            Reply.json(400, Map.of("error", "use_dpop_nonce", "error_description", "nonce")).header("DPoP-Nonce", "n-1"),
            Reply.json(tokens));
        runner.run(context -> {
            ClientRegistration registration = context.getBean(ClientRegistrationRepository.class).findByRegistrationId("lumoauth");
            OAuth2AccessTokenResponseClient<OAuth2AuthorizationCodeGrantRequest> codeClient =
                (OAuth2AccessTokenResponseClient<OAuth2AuthorizationCodeGrantRequest>) context.getBeanProvider(ResolvableType
                    .forClassWithGenerics(OAuth2AccessTokenResponseClient.class, OAuth2AuthorizationCodeGrantRequest.class)).getObject();
            OAuth2AuthorizationRequest authorization = OAuth2AuthorizationRequest.authorizationCode()
                .authorizationUri(registration.getProviderDetails().getAuthorizationUri()).clientId("fapi_app")
                .redirectUri("https://app.example.com/login/oauth2/code/lumoauth").state("st-1")
                .attributes(a -> a.put("code_verifier", "v".repeat(43))).build();
            OAuth2AuthorizationResponse answer = OAuth2AuthorizationResponse.success("code-1")
                .redirectUri("https://app.example.com/login/oauth2/code/lumoauth").state("st-1").build();
            OAuth2AccessTokenResponse response = codeClient.getTokenResponse(
                new OAuth2AuthorizationCodeGrantRequest(registration, new OAuth2AuthorizationExchange(authorization, answer)));
            assertThat(response.getAccessToken().getTokenType()).isEqualTo(OAuth2AccessToken.TokenType.DPOP);

            List<FakeServer.Recorded> calls = server.requests().stream().filter(r -> r.path().endsWith("/oauth/token")).toList();
            assertThat(calls).hasSize(2);
            Map<String, String> first = calls.get(0).form();
            Map<String, String> second = calls.get(1).form();
            assertThat(second).containsEntry("grant_type", "authorization_code").containsEntry("code", "code-1")
                .containsEntry("client_id", "fapi_app").containsKey("code_verifier").doesNotContainKey("client_secret");
            assertThat(calls.get(1).header("Authorization")).isNull();
            assertThat(Jws.decode(second.get("client_assertion")).claimString("jti"))
                .isNotEqualTo(Jws.decode(first.get("client_assertion")).claimString("jti"));
            assertThat(Jws.decode(second.get("client_assertion")).claims()).containsEntry("aud", server.url() + API);
            assertThat(Jws.decode(calls.get(1).header("DPoP")).claims()).containsEntry("nonce", "n-1")
                .containsEntry("htu", server.url() + API + "/oauth/token");

            server.reset();
            server.on(API + "/oauth/token", Reply.json(tokens));
            OAuth2AccessTokenResponseClient<OAuth2RefreshTokenGrantRequest> refreshClient =
                (OAuth2AccessTokenResponseClient<OAuth2RefreshTokenGrantRequest>) context.getBeanProvider(ResolvableType
                    .forClassWithGenerics(OAuth2AccessTokenResponseClient.class, OAuth2RefreshTokenGrantRequest.class)).getObject();
            refreshClient.getTokenResponse(new OAuth2RefreshTokenGrantRequest(registration,
                new OAuth2AccessToken(OAuth2AccessToken.TokenType.DPOP, "at-1", Instant.now().minusSeconds(60), Instant.now()),
                new OAuth2RefreshToken("rt-1", Instant.now().minusSeconds(60))));
            FakeServer.Recorded refresh = server.last();
            assertThat(refresh.form()).containsEntry("grant_type", "refresh_token").containsEntry("refresh_token", "rt-1")
                .containsKey("client_assertion");
            assertThat(refresh.header("DPoP")).isNotNull();
        });
    }

    private String responseJwt(Map<String, Object> extra) {
        long now = Instant.now().getEpochSecond();
        Map<String, Object> claims = new HashMap<>(Map.of("iss", server.url() + API, "aud", "fapi_app", "iat", now, "exp", now + 300,
            "code", "code-7", "state", "st-7"));
        claims.putAll(extra);
        return orgKey.sign(Map.of(), claims);
    }

    /** Runs the callback through the JARM filter and returns the parameters that the next filter sees. */
    private static Map<String, String> callback(Filter jarm, Map<String, String> params) throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/login/oauth2/code/lumoauth");
        params.forEach(request::addParameter);
        Map<String, String> seen = new HashMap<>();
        jarm.doFilter(request, new MockHttpServletResponse(), (req, res) -> {
            HttpServletRequest http = (HttpServletRequest) req;
            for (String name : List.of("code", "state", "error", "error_description", "response", "iss")) {
                if (http.getParameter(name) != null) {
                    seen.put(name, http.getParameter(name));
                }
            }
            assertThat(http.getParameterMap().keySet()).containsAll(seen.keySet());
        });
        return seen;
    }

    @Test
    void aSignedCallbackIsVerifiedBeforeTheCodeIsUsed() {
        runner.run(context -> {
            Filter jarm = filter(context, "LumoAuthJarmCallbackFilter");
            assertThat(jarm).as("the JARM callback filter is in the default chain").isNotNull();
            assertThat(callback(jarm, Map.of("response", responseJwt(Map.of()))))
                .containsEntry("code", "code-7").containsEntry("state", "st-7").doesNotContainKey("response");
            // Another client, a forged signature, an expired response: an error that Spring's login refuses.
            for (String bad : List.of(responseJwt(Map.of("aud", "other_app")),
                SigningKey.generate("RS256", "acme-rs256-1").sign(Map.of(), Map.of("iss", server.url() + API, "aud", "fapi_app",
                    "exp", Instant.now().getEpochSecond() + 60, "code", "x", "state", "st-7")),
                responseJwt(Map.of("exp", Instant.now().getEpochSecond() - 600)))) {
                assertThat(callback(jarm, Map.of("response", bad))).containsEntry("error", "invalid_request")
                    .doesNotContainKey("code");
            }
            // The request asked for a signed response: a plain code is refused (no downgrade).
            assertThat(callback(jarm, Map.of("code", "c", "state", "st-7"))).containsEntry("error", "invalid_request")
                .doesNotContainKey("code");
            // An error response comes through as an error.
            assertThat(callback(jarm, Map.of("response", responseJwt(Map.of("error", "access_denied", "code", "")))))
                .containsEntry("error", "access_denied");
        });
    }

    @Test
    void theSessionRefreshesWithTheKeyAndDpopCallsWithDpopAndKeepsItsIdTokenForSignOut() {
        server.on(API + "/oauth/token", Reply.json(Map.of("access_token", "at-2", "token_type", "DPoP", "expires_in", 3600,
            "refresh_token", "rt-2", "scope", "openid profile abac:read")));
        server.on(API + "/abac/check", Reply.json(Map.of("allowed", true, "reason", "ok")));
        runner.run(context -> {
            ClientRegistration registration = context.getBean(ClientRegistrationRepository.class).findByRegistrationId("lumoauth");
            OidcIdToken idToken = new OidcIdToken("ID-TOKEN-1", Instant.now().minusSeconds(4000), Instant.now().minusSeconds(400),
                Map.of("sub", "u1"));
            DefaultOidcUser user = new DefaultOidcUser(AuthorityUtils.createAuthorityList("OIDC_USER"), idToken);
            OAuth2AuthenticationToken login = new OAuth2AuthenticationToken(user, user.getAuthorities(), "lumoauth");
            // The session's access token has expired: the next check refreshes it.
            context.getBean(OAuth2AuthorizedClientService.class).saveAuthorizedClient(new OAuth2AuthorizedClient(registration, "u1",
                new OAuth2AccessToken(OAuth2AccessToken.TokenType.DPOP, "at-1", Instant.now().minusSeconds(4000), Instant.now().minusSeconds(400)),
                new OAuth2RefreshToken("rt-1", Instant.now().minusSeconds(4000))), login);
            SecurityContextHolder.getContext().setAuthentication(login);
            MockHttpServletRequest inRequest = new MockHttpServletRequest("GET", "/documents/doc-1");
            inRequest.setSession(new MockHttpSession());
            org.springframework.web.context.request.RequestContextHolder.setRequestAttributes(
                new org.springframework.web.context.request.ServletRequestAttributes(inRequest, new MockHttpServletResponse()));
            try {
                assertThat(context.getBean(LumoAuthorization.class).abac("document", "read", "doc-1")).isTrue();
            } finally {
                SecurityContextHolder.clearContext();
                org.springframework.web.context.request.RequestContextHolder.resetRequestAttributes();
            }
            FakeServer.Recorded refresh = server.requests().stream().filter(r -> r.path().endsWith("/oauth/token")).findFirst().orElseThrow();
            assertThat(refresh.form()).containsEntry("grant_type", "refresh_token").containsKey("client_assertion");
            assertThat(refresh.header("DPoP")).isNotNull();
            FakeServer.Recorded check = server.last();
            assertThat(check.path()).isEqualTo(API + "/abac/check");
            assertThat(check.header("Authorization")).isEqualTo("DPoP at-2");
            assertThat(Jws.decode(check.header("DPoP")).claims()).containsEntry("ath", io.lumoauth.jose.DpopProofSigner.ath("at-2"));

            // The refresh answer had no ID token: sign-out still sends the session's one.
            LogoutFilter logout = context.getBean(SecurityFilterChain.class).getFilters().stream()
                .filter(LogoutFilter.class::isInstance).map(LogoutFilter.class::cast).findFirst().orElseThrow();
            MockHttpServletRequest request = new MockHttpServletRequest("POST", "/logout");
            request.setSession(new MockHttpSession());
            MockHttpServletResponse response = new MockHttpServletResponse();
            SecurityContextHolder.getContext().setAuthentication(login);
            try {
                logout.doFilter(request, response, new MockFilterChain());
            } finally {
                SecurityContextHolder.clearContext();
            }
            assertThat(UriComponentsBuilder.fromUriString(response.getRedirectedUrl()).build().getQueryParams().getFirst("id_token_hint"))
                .isEqualTo("ID-TOKEN-1");
        });
    }

    @Test
    void theAppsOwnCallsGetADpopInterceptor() {
        server.queue("/api/orders", Reply.json(401, Map.of("error", "use_dpop_nonce"))
                .header("WWW-Authenticate", "DPoP error=\"use_dpop_nonce\"").header("DPoP-Nonce", "api-nonce"),
            Reply.json(Map.of("orders", List.of())));
        runner.run(context -> {
            ClientHttpRequestInterceptor dpop = (ClientHttpRequestInterceptor) context.getBean("lumoAuthDpopRequestInterceptor");
            RestClient rest = RestClient.builder().requestInterceptor((req, body, execution) -> {
                req.getHeaders().setBearerAuth("session-at");
                return execution.execute(req, body);
            }).requestInterceptor(dpop).build();
            String body = rest.get().uri(server.url() + "/api/orders").retrieve().body(String.class);
            assertThat(body).contains("orders");
            List<FakeServer.Recorded> calls = server.requests().stream().filter(r -> r.path().equals("/api/orders")).toList();
            assertThat(calls).hasSize(2);
            assertThat(calls.get(1).header("Authorization")).isEqualTo("DPoP session-at");
            assertThat(Jws.decode(calls.get(1).header("DPoP")).claims()).containsEntry("nonce", "api-nonce")
                .containsEntry("ath", io.lumoauth.jose.DpopProofSigner.ath("session-at")).containsEntry("htm", "GET");
        });
    }

    @Test
    @SuppressWarnings("unchecked")
    void theUserInfoOfTheSignInIsReadWithTheDpopBoundToken() {
        server.on(API + "/oauth/userinfo", Reply.json(Map.of("sub", "u1", "email", "maya@acme.com")));
        runner.run(context -> {
            ClientRegistration registration = context.getBean(ClientRegistrationRepository.class).findByRegistrationId("lumoauth");
            var service = (org.springframework.security.oauth2.client.userinfo.OAuth2UserService<
                org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest,
                org.springframework.security.oauth2.core.oidc.user.OidcUser>) context.getBeanProvider(ResolvableType.forClassWithGenerics(
                org.springframework.security.oauth2.client.userinfo.OAuth2UserService.class,
                org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest.class,
                org.springframework.security.oauth2.core.oidc.user.OidcUser.class)).getObject();
            OidcIdToken idToken = new OidcIdToken("ID-1", Instant.now(), Instant.now().plusSeconds(300), Map.of("sub", "u1"));
            var user = service.loadUser(new org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest(registration,
                new OAuth2AccessToken(OAuth2AccessToken.TokenType.DPOP, "at-9", Instant.now(), Instant.now().plusSeconds(300),
                    java.util.Set.of("openid", "profile", "email")), idToken));
            assertThat(user.getEmail()).isEqualTo("maya@acme.com");
            FakeServer.Recorded userinfo = server.last();
            assertThat(userinfo.header("Authorization")).isEqualTo("DPoP at-9");
            assertThat(Jws.decode(userinfo.header("DPoP")).claims()).containsEntry("ath", io.lumoauth.jose.DpopProofSigner.ath("at-9"))
                .containsEntry("htu", server.url() + API + "/oauth/userinfo");
        });
    }
}
