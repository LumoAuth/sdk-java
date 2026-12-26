package io.lumoauth.spring;

import io.lumoauth.spring.support.FakeServer;
import io.lumoauth.spring.support.FakeServer.Reply;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.security.autoconfigure.SecurityAutoConfiguration;
import org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration;
import org.springframework.boot.security.oauth2.client.autoconfigure.OAuth2ClientAutoConfiguration;
import org.springframework.boot.security.oauth2.client.autoconfigure.servlet.OAuth2ClientWebSecurityAutoConfiguration;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.security.web.SecurityFilterChain;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** An unsigned code is refused under every spelling of the callback path, when the sign-in asked for a signed response. */
class JarmCallbackPathTest {

    @Test
    void anUnsignedCodeNeverReachesTheTokenEndpoint() {
        try (FakeServer server = new FakeServer()) {
            server.on("/orgs/acme/api/v1/oauth/token", Reply.json(400, Map.of("error", "invalid_grant")));
            new WebApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(LumoAuthAutoConfiguration.class, LumoAuthSecurityAutoConfiguration.class,
                    LumoAuthLoginAutoConfiguration.class, SecurityAutoConfiguration.class, ServletWebSecurityAutoConfiguration.class,
                    OAuth2ClientAutoConfiguration.class, OAuth2ClientWebSecurityAutoConfiguration.class))
                .withPropertyValues("lumoauth.url=" + server.url(), "lumoauth.org-id=acme", "lumoauth.login.client-id=app",
                    "lumoauth.login.client-secret=S", "lumoauth.login.response-mode=jwt")
                .run(context -> {
                    FilterChainProxy chain = new FilterChainProxy(
                        List.copyOf(context.getBeansOfType(SecurityFilterChain.class).values()));
                    for (String callback : List.of("/login/oauth2/code/lumoauth", "/login/oauth2/%63ode/lumoauth",
                        "/login/oauth2/code/%6cumoauth", "/login/oauth2/code/unknown")) {
                        MockHttpSession session = new MockHttpSession();
                        MockHttpServletResponse start = new MockHttpServletResponse();
                        chain.doFilter(request("/oauth2/authorization/lumoauth", session), start, new MockFilterChain());
                        String state = URLDecoder.decode(start.getRedirectedUrl().replaceAll(".*[?&]state=([^&]*).*", "$1"),
                            StandardCharsets.UTF_8);
                        MockHttpServletRequest back = request(callback, session);
                        back.setParameter("code", "PLAIN");
                        back.setParameter("state", state);
                        chain.doFilter(back, new MockHttpServletResponse(), new MockFilterChain());
                        assertThat(server.requests()).as(callback).noneMatch(r -> r.path().endsWith("/oauth/token"));
                    }
                });
        }
    }

    private static MockHttpServletRequest request(String uri, MockHttpSession session) {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", uri);
        request.setServletPath(URLDecoder.decode(uri, StandardCharsets.UTF_8));
        request.setSession(session);
        return request;
    }
}
