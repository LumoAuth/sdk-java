package io.lumoauth.spring;

import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.security.autoconfigure.SecurityAutoConfiguration;
import org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration;
import org.springframework.boot.security.oauth2.client.autoconfigure.OAuth2ClientAutoConfiguration;
import org.springframework.boot.security.oauth2.client.autoconfigure.servlet.OAuth2ClientWebSecurityAutoConfiguration;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.boot.test.context.assertj.AssertableWebApplicationContext;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;
import org.springframework.security.web.authentication.logout.LogoutFilter;
import org.springframework.web.util.UriComponents;
import org.springframework.web.util.UriComponentsBuilder;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.web.SecurityFilterChain;

import java.time.Instant;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.entry;

class LumoAuthLoginAutoConfigurationTest {

    private final WebApplicationContextRunner runner = new WebApplicationContextRunner()
        .withConfiguration(AutoConfigurations.of(LumoAuthAutoConfiguration.class, LumoAuthSecurityAutoConfiguration.class,
            LumoAuthLoginAutoConfiguration.class, SecurityAutoConfiguration.class, ServletWebSecurityAutoConfiguration.class,
            OAuth2ClientAutoConfiguration.class, OAuth2ClientWebSecurityAutoConfiguration.class))
        .withPropertyValues("lumoauth.url=https://lumo.test", "lumoauth.org-id=acme");

    @Test
    void registersLumoAuthAsAnOidcClient() {
        runner.withPropertyValues("lumoauth.login.client-id=cid", "lumoauth.login.client-secret=sec").run(context -> {
            assertThat(context).hasSingleBean(ClientRegistrationRepository.class).hasSingleBean(SecurityFilterChain.class).hasBean("lumoAuthSecurityFilterChain");
            ClientRegistration registration = context.getBean(ClientRegistrationRepository.class).findByRegistrationId("lumoauth");
            assertThat(registration.getClientId()).isEqualTo("cid");
            assertThat(registration.getClientAuthenticationMethod()).isEqualTo(ClientAuthenticationMethod.CLIENT_SECRET_BASIC);
            assertThat(registration.getScopes()).containsExactly("openid", "profile", "email");
            assertThat(registration.getProviderDetails().getAuthorizationUri()).isEqualTo("https://lumo.test/orgs/acme/api/v1/oauth/authorize");
            assertThat(registration.getProviderDetails().getTokenUri()).isEqualTo("https://lumo.test/orgs/acme/api/v1/oauth/token");
            assertThat(registration.getProviderDetails().getUserInfoEndpoint().getUri()).isEqualTo("https://lumo.test/orgs/acme/api/v1/oauth/userinfo");
            assertThat(registration.getProviderDetails().getJwkSetUri()).isEqualTo("https://lumo.test/orgs/acme/api/v1/.well-known/jwks.json");
            assertThat(registration.getProviderDetails().getIssuerUri()).isEqualTo("https://lumo.test/orgs/acme/api/v1");
            assertThat(registration.getRedirectUri()).isEqualTo("{baseUrl}/login/oauth2/code/{registrationId}");
        });
    }

    @Test
    void publicClientsUsePkceOnly() {
        runner.withPropertyValues("lumoauth.login.client-id=cid", "lumoauth.login.registration-id=lumo").run(context -> {
            ClientRegistration registration = context.getBean(ClientRegistrationRepository.class).findByRegistrationId("lumo");
            assertThat(registration.getClientAuthenticationMethod()).isEqualTo(ClientAuthenticationMethod.NONE);
            assertThat(registration.getClientSecret()).isNullOrEmpty();
        });
    }

    @Test
    void nothingWithoutAClientId() {
        runner.run(context -> assertThat(context).doesNotHaveBean(ClientRegistrationRepository.class).doesNotHaveBean("lumoAuthSecurityFilterChain"));
    }

    @Test
    void backsOffForUserDefinedChainsAndWhenDisabled() {
        runner.withPropertyValues("lumoauth.login.client-id=cid").withUserConfiguration(OwnChain.class).run(context -> {
            assertThat(context).hasSingleBean(SecurityFilterChain.class).doesNotHaveBean("lumoAuthSecurityFilterChain").hasSingleBean(ClientRegistrationRepository.class);
        });
        runner.withPropertyValues("lumoauth.login.client-id=cid", "lumoauth.login.default-filter-chain=false").run(context ->
            assertThat(context).doesNotHaveBean("lumoAuthSecurityFilterChain").hasSingleBean(ClientRegistrationRepository.class));
    }

    @Test
    void signOutAlsoEndsTheLumoAuthSession() {
        runner.withPropertyValues("lumoauth.login.client-id=cid").run(context -> {
            assertThat(context.getBean(ClientRegistrationRepository.class).findByRegistrationId("lumoauth")
                .getProviderDetails().getConfigurationMetadata())
                .containsEntry("end_session_endpoint", "https://lumo.test/orgs/acme/api/v1/oauth/logout");
            UriComponents target = UriComponentsBuilder.fromUriString(signOut(context, signedIn()).getRedirectedUrl()).build();
            assertThat(target.getScheme() + "://" + target.getHost() + target.getPath()).isEqualTo("https://lumo.test/orgs/acme/api/v1/oauth/logout");
            assertThat(target.getQueryParams().toSingleValueMap())
                .containsOnly(entry("id_token_hint", "ID-TOKEN"), entry("post_logout_redirect_uri", "http://localhost/"));

            // A session that did not come from the OpenID Connect sign-in ends locally, as before.
            assertThat(signOut(context, new TestingAuthenticationToken("u1", null, "ROLE_USER")).getRedirectedUrl())
                .isEqualTo("/login?logout");
        });
    }

    @Test
    void thePostLogoutAddressCanBeSet() {
        runner.withPropertyValues("lumoauth.login.client-id=cid", "lumoauth.login.post-logout-redirect-uri={baseUrl}/goodbye")
            .run(context -> assertThat(UriComponentsBuilder.fromUriString(signOut(context, signedIn()).getRedirectedUrl()).build()
                .getQueryParams().getFirst("post_logout_redirect_uri")).isEqualTo("http://localhost/goodbye"));
    }

    @Test
    void rpInitiatedLogoutCanBeTurnedOff() {
        runner.withPropertyValues("lumoauth.login.client-id=cid", "lumoauth.login.rp-initiated-logout=false")
            .run(context -> assertThat(signOut(context, signedIn()).getRedirectedUrl()).isEqualTo("/login?logout"));
    }

    @Test
    void aLogoutHandlerOfTheAppWins() {
        runner.withPropertyValues("lumoauth.login.client-id=cid").withUserConfiguration(OwnLogout.class)
            .run(context -> assertThat(signOut(context, signedIn()).getRedirectedUrl()).isEqualTo("/signed-out"));
        runner.withPropertyValues("lumoauth.login.client-id=cid").withUserConfiguration(NoLogout.class)
            .run(context -> assertThat(context.getBean(SecurityFilterChain.class).getFilters()).noneMatch(LogoutFilter.class::isInstance));
    }

    private static Authentication signedIn() {
        OidcIdToken idToken = new OidcIdToken("ID-TOKEN", Instant.now(), Instant.now().plusSeconds(300), Map.of("sub", "u1"));
        DefaultOidcUser user = new DefaultOidcUser(AuthorityUtils.createAuthorityList("OIDC_USER"), idToken);
        return new OAuth2AuthenticationToken(user, user.getAuthorities(), "lumoauth");
    }

    /** Runs the chain's logout filter for POST /logout and returns the response. */
    private static MockHttpServletResponse signOut(AssertableWebApplicationContext context, Authentication authentication) throws Exception {
        LogoutFilter logout = context.getBean(SecurityFilterChain.class).getFilters().stream()
            .filter(LogoutFilter.class::isInstance).map(LogoutFilter.class::cast).findFirst().orElseThrow();
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/logout");
        request.setSession(new MockHttpSession());
        MockHttpServletResponse response = new MockHttpServletResponse();
        SecurityContextHolder.getContext().setAuthentication(authentication);
        try {
            logout.doFilter(request, response, new MockFilterChain());
        } finally {
            SecurityContextHolder.clearContext();
        }
        return response;
    }

    @Configuration(proxyBeanMethods = false)
    static class OwnLogout {
        @Bean
        Customizer<HttpSecurity> ownLogout() {
            return http -> http.logout(logout -> logout.logoutSuccessHandler((request, response, authentication) ->
                response.sendRedirect("/signed-out")));
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class NoLogout {
        @Bean
        Customizer<HttpSecurity> noLogout() {
            return http -> http.logout(logout -> logout.disable());
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class OwnChain {
        @Bean
        SecurityFilterChain own(HttpSecurity http) throws Exception {
            return http.build();
        }
    }
}
