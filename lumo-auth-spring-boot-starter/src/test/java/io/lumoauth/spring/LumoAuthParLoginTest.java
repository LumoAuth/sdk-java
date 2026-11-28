package io.lumoauth.spring;

import io.lumoauth.spring.support.FakeServer;
import io.lumoauth.spring.support.FakeServer.Reply;
import jakarta.servlet.Filter;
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
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestRedirectFilter;
import org.springframework.security.web.SecurityFilterChain;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** {@code lumoauth.login.use-par}: the browser goes to LumoAuth with only the client ID and a request reference. */
class LumoAuthParLoginTest {

    private FakeServer server;
    private WebApplicationContextRunner runner;

    @BeforeEach
    void start() {
        server = new FakeServer();
        runner = new WebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(LumoAuthAutoConfiguration.class, LumoAuthSecurityAutoConfiguration.class,
                LumoAuthLoginAutoConfiguration.class, SecurityAutoConfiguration.class, ServletWebSecurityAutoConfiguration.class,
                OAuth2ClientAutoConfiguration.class, OAuth2ClientWebSecurityAutoConfiguration.class))
            .withPropertyValues("lumoauth.url=" + server.url(), "lumoauth.org-id=acme", "lumoauth.api-key=lmk_admin",
                "lumoauth.login.client-id=web_app");
    }

    @AfterEach
    void stop() {
        server.close();
    }

    private static MockHttpServletResponse signIn(AssertableWebApplicationContext context) throws Exception {
        SecurityFilterChain chain = context.getBean(SecurityFilterChain.class);
        Filter redirect = chain.getFilters().stream().filter(OAuth2AuthorizationRequestRedirectFilter.class::isInstance)
            .findFirst().orElseThrow();
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/oauth2/authorization/lumoauth");
        request.setServerName("app.example.com");
        request.setScheme("https");
        request.setServerPort(443);
        MockHttpServletResponse response = new MockHttpServletResponse();
        redirect.doFilter(request, response, new MockFilterChain());
        return response;
    }

    @Test
    void theRequestIsPushedWithTheClientSecretAndTheBrowserGetsOnlyTheReference() {
        server.on("/orgs/acme/api/v1/oauth/par", Reply.json(201, Map.of("request_uri", "urn:ietf:params:oauth:request_uri:r-1",
            "expires_in", 600)));
        runner.withPropertyValues("lumoauth.login.client-secret=s3cret", "lumoauth.login.use-par=true").run(context -> {
            assertThat(context).hasSingleBean(LumoAuthPushedAuthorizationRequestResolver.class);
            MockHttpServletResponse response = signIn(context);
            assertThat(response.getRedirectedUrl()).isEqualTo(server.url()
                + "/orgs/acme/api/v1/oauth/authorize?client_id=web_app&request_uri=urn%3Aietf%3Aparams%3Aoauth%3Arequest_uri%3Ar-1");
            FakeServer.Recorded pushed = server.only();
            assertThat(pushed.header("Authorization")).isEqualTo("Basic "
                + Base64.getEncoder().encodeToString("web_app:s3cret".getBytes(StandardCharsets.UTF_8)));
            assertThat(pushed.header("X-API-Key")).isNull();
            Map<String, String> form = pushed.form();
            assertThat(form).containsEntry("response_type", "code")
                .containsEntry("redirect_uri", "https://app.example.com/login/oauth2/code/lumoauth")
                .containsEntry("scope", "openid profile email").containsKeys("state", "nonce")
                .doesNotContainKeys("client_id", "client_secret");
        });
    }

    @Test
    void aPublicClientPushesWithItsClientIdAndPkce() {
        server.on("/orgs/acme/api/v1/oauth/par", Reply.json(201, Map.of("request_uri", "urn:r", "expires_in", 600)));
        runner.withPropertyValues("lumoauth.login.use-par=true").run(context -> {
            signIn(context);
            Map<String, String> form = server.only().form();
            assertThat(form).containsEntry("client_id", "web_app").containsEntry("code_challenge_method", "S256")
                .containsKey("code_challenge").doesNotContainKey("code_verifier");
        });
    }

    @Test
    void withoutTheSwitchNothingIsPushed() {
        runner.withPropertyValues("lumoauth.login.client-secret=s3cret").run(context -> {
            assertThat(context).doesNotHaveBean(LumoAuthPushedAuthorizationRequestResolver.class);
            MockHttpServletResponse response = signIn(context);
            assertThat(response.getRedirectedUrl()).startsWith(server.url() + "/orgs/acme/api/v1/oauth/authorize?response_type=code&client_id=web_app");
            assertThat(server.requests()).isEmpty();
        });
    }
}
