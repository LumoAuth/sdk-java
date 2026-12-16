package io.lumoauth.spring;

import io.lumoauth.jose.Jws;
import io.lumoauth.jose.SigningKey;
import io.lumoauth.spring.support.FakeServer;
import io.lumoauth.spring.support.FakeServer.Reply;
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
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.logout.LogoutFilter;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** A sign-out revokes the tokens of the sign-in that ends, and no others. */
class LumoAuthSignOutRevocationTest {

    private static final String API = "/orgs/acme/api/v1";
    private static final long SIGNED_IN_AT = 1_790_000_000L;

    private final SigningKey orgKey = SigningKey.generate("RS256", "acme-rs256-1");
    private FakeServer server;
    private WebApplicationContextRunner runner;

    @BeforeEach
    void start() {
        server = new FakeServer();
        server.on(API + "/oauth/revoke", Reply.json(Map.of()));
        runner = new WebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(LumoAuthAutoConfiguration.class, LumoAuthSecurityAutoConfiguration.class,
                LumoAuthLoginAutoConfiguration.class, SecurityAutoConfiguration.class, ServletWebSecurityAutoConfiguration.class,
                OAuth2ClientAutoConfiguration.class, OAuth2ClientWebSecurityAutoConfiguration.class))
            .withPropertyValues("lumoauth.url=" + server.url(), "lumoauth.org-id=acme", "lumoauth.login.client-id=web_app",
                "lumoauth.login.client-secret=s3cr3t");
    }

    @AfterEach
    void stop() {
        server.close();
    }

    private String accessToken(Long authTime) {
        Map<String, Object> claims = new HashMap<>(Map.of("sub", "u1", "exp", Instant.now().getEpochSecond() + 600));
        if (authTime != null) {
            claims.put("auth_time", authTime);
        }
        return orgKey.sign(Map.of("typ", "at+jwt"), claims);
    }

    private static OAuth2AuthenticationToken signedIn(String registrationId, long authTime) {
        OidcIdToken idToken = new OidcIdToken("ID-TOKEN", Instant.now(), Instant.now().plusSeconds(300),
            Map.of("sub", "u1", "auth_time", Instant.ofEpochSecond(authTime)));
        DefaultOidcUser user = new DefaultOidcUser(AuthorityUtils.createAuthorityList("OIDC_USER"), idToken);
        return new OAuth2AuthenticationToken(user, user.getAuthorities(), registrationId);
    }

    /** Stores the tokens, then signs out in a browser whose sign-in was at {@code authTime}. */
    private MockHttpServletResponse signOut(AssertableWebApplicationContext context, OAuth2AuthenticationToken login,
                                            String accessToken, String refreshToken) throws Exception {
        ClientRegistration registration = context.getBean(ClientRegistrationRepository.class).findByRegistrationId("lumoauth");
        if (!login.getAuthorizedClientRegistrationId().equals("lumoauth")) {
            registration = ClientRegistration.withClientRegistration(registration).registrationId(login.getAuthorizedClientRegistrationId()).build();
        }
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/logout");
        request.setSession(new MockHttpSession());
        MockHttpServletResponse response = new MockHttpServletResponse();
        OAuth2AuthorizedClientRepository repository = context.getBean(OAuth2AuthorizedClientRepository.class);
        repository.saveAuthorizedClient(new OAuth2AuthorizedClient(registration, "u1",
            new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, accessToken, Instant.now(), Instant.now().plusSeconds(600)),
            refreshToken == null ? null : new OAuth2RefreshToken(refreshToken, Instant.now())), login, request, response);
        LogoutFilter logout = context.getBean(SecurityFilterChain.class).getFilters().stream()
            .filter(LogoutFilter.class::isInstance).map(LogoutFilter.class::cast).findFirst().orElseThrow();
        SecurityContextHolder.getContext().setAuthentication(login);
        try {
            logout.doFilter(request, response, new MockFilterChain());
        } finally {
            SecurityContextHolder.clearContext();
        }
        return response;
    }

    private List<FakeServer.Recorded> revocations() {
        return server.requests().stream().filter(r -> r.path().equals(API + "/oauth/revoke")).toList();
    }

    private static boolean stored(AssertableWebApplicationContext context, OAuth2AuthenticationToken login) {
        return context.getBean(OAuth2AuthorizedClientRepository.class)
            .loadAuthorizedClient("lumoauth", login, new MockHttpServletRequest()) != null;
    }

    @Test
    void aSignOutRevokesTheRefreshTokenAndRemovesTheTokens() {
        runner.run(context -> {
            OAuth2AuthenticationToken login = signedIn("lumoauth", SIGNED_IN_AT);
            MockHttpServletResponse response = signOut(context, login, accessToken(SIGNED_IN_AT), "rt-1");
            assertThat(response.getRedirectedUrl()).startsWith(server.url() + API + "/oauth/logout?");
            assertThat(revocations()).hasSize(1);
            assertThat(revocations().get(0).form()).containsEntry("token", "rt-1").containsEntry("token_type_hint", "refresh_token");
            assertThat(revocations().get(0).header("Authorization")).isEqualTo("Basic "
                + Base64.getEncoder().encodeToString("web_app:s3cr3t".getBytes(StandardCharsets.UTF_8)));
            assertThat(stored(context, login)).isFalse();
        });
    }

    @Test
    void itDoesSoWithoutRpInitiatedLogoutAndWithoutARefreshToken() {
        runner.withPropertyValues("lumoauth.login.rp-initiated-logout=false").run(context -> {
            String token = accessToken(SIGNED_IN_AT);
            assertThat(signOut(context, signedIn("lumoauth", SIGNED_IN_AT), token, null).getRedirectedUrl()).isEqualTo("/login?logout");
            assertThat(revocations()).hasSize(1);
            assertThat(revocations().get(0).form()).containsEntry("token", token).containsEntry("token_type_hint", "access_token");
        });
    }

    /** Spring Security keeps the tokens of the last sign-in only: here, those of the person's other browser. */
    @Test
    void theTokensOfAnotherBrowserStay() {
        runner.run(context -> {
            OAuth2AuthenticationToken login = signedIn("lumoauth", SIGNED_IN_AT);
            signOut(context, login, accessToken(SIGNED_IN_AT + 60), "rt-of-the-other-browser");
            signOut(context, login, accessToken(null), "rt-unknown");
            signOut(context, login, "opaque", "rt-unknown");
            assertThat(revocations()).isEmpty();
            assertThat(stored(context, login)).isTrue();
        });
    }

    @Test
    void tokensInTheHttpSessionAreAlwaysTheirOwn() {
        runner.withUserConfiguration(SessionStore.class).run(context -> {
            signOut(context, signedIn("lumoauth", SIGNED_IN_AT), "opaque", "rt-1");
            assertThat(revocations()).hasSize(1);
        });
    }

    @Test
    void theTokenOfAnotherProviderIsNeverSentToLumoAuth() {
        runner.run(context -> {
            signOut(context, signedIn("google", SIGNED_IN_AT), accessToken(SIGNED_IN_AT), "google-rt");
            assertThat(revocations()).isEmpty();
        });
    }

    @Test
    void aSignOutCompletesWhenTheRevocationFails() {
        server.on(API + "/oauth/revoke", Reply.json(503, Map.of("error", "temporarily_unavailable")));
        runner.run(context -> {
            MockHttpServletResponse response = signOut(context, signedIn("lumoauth", SIGNED_IN_AT), accessToken(SIGNED_IN_AT), "rt-1");
            assertThat(revocations()).hasSize(1);
            assertThat(response.getRedirectedUrl()).startsWith(server.url() + API + "/oauth/logout?");
        });
    }

    @Test
    void aKeyBasedClientSendsAnAssertion() {
        SigningKey appKey = SigningKey.generate("PS256", "app-1");
        runner.withPropertyValues("lumoauth.login.client-secret=", "lumoauth.login.key-id=app-1", "lumoauth.login.key-algorithm=PS256",
            "lumoauth.login.private-key=" + appKey.privateKeyPem().replace("\n", "\\n")).run(context -> {
                signOut(context, signedIn("lumoauth", SIGNED_IN_AT), accessToken(SIGNED_IN_AT), "rt-1");
                assertThat(revocations()).hasSize(1);
                Map<String, String> form = revocations().get(0).form();
                assertThat(Jws.decode(form.get("client_assertion")).claims()).containsEntry("aud", server.url() + API).containsEntry("iss", "web_app");
                assertThat(form).doesNotContainKey("client_secret");
            });
    }

    @Configuration(proxyBeanMethods = false)
    static class SessionStore {
        @Bean
        OAuth2AuthorizedClientRepository sessionStore() {
            return new HttpSessionOAuth2AuthorizedClientRepository();
        }
    }
}
