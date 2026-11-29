package io.lumoauth.spring;

import io.lumoauth.internal.Json;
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
import org.springframework.core.ResolvableType;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserService;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestRedirectFilter;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.web.SecurityFilterChain;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/** RFC 9396 {@code authorization_details} in the starter's sign-in ({@code lumoauth.login.authorization-details}). */
class LumoAuthAuthorizationDetailsLoginTest {

    private static final String API = "/orgs/acme/api/v1";
    private static final List<Map<String, Object>> DETAILS = List.of(Map.of("type", "payment_initiation",
        "actions", List.of("initiate"), "instructedAmount", Map.of("currency", "EUR", "amount", "42.00")));
    private static final String DETAILS_JSON = Json.encodeToString(DETAILS);

    private FakeServer server;
    private WebApplicationContextRunner runner;

    @BeforeEach
    void start() {
        server = new FakeServer();
        runner = new WebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(LumoAuthAutoConfiguration.class, LumoAuthSecurityAutoConfiguration.class,
                LumoAuthLoginAutoConfiguration.class, SecurityAutoConfiguration.class, ServletWebSecurityAutoConfiguration.class,
                OAuth2ClientAutoConfiguration.class, OAuth2ClientWebSecurityAutoConfiguration.class))
            .withPropertyValues("lumoauth.url=" + server.url(), "lumoauth.org-id=acme", "lumoauth.login.client-id=pay_app",
                "lumoauth.login.client-secret=pay-secret", "lumoauth.login.authorization-details=" + DETAILS_JSON);
    }

    @AfterEach
    void stop() {
        server.close();
    }

    private static Object parsed(String json) {
        return Json.toValue(Json.parse(json.getBytes(StandardCharsets.UTF_8), "test"));
    }

    private static String signIn(AssertableWebApplicationContext context) throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/oauth2/authorization/lumoauth");
        request.setScheme("https");
        request.setServerName("app.example.com");
        request.setServerPort(443);
        MockHttpServletResponse response = new MockHttpServletResponse();
        context.getBean(SecurityFilterChain.class).getFilters().stream()
            .filter(OAuth2AuthorizationRequestRedirectFilter.class::isInstance).findFirst().orElseThrow()
            .doFilter(request, response, new MockFilterChain());
        return response.getRedirectedUrl();
    }

    private static String queryParam(String url, String name) {
        for (String pair : URI.create(url).getRawQuery().split("&")) {
            int eq = pair.indexOf('=');
            if (pair.substring(0, eq).equals(name)) {
                return URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8);
            }
        }
        return null;
    }

    @Test
    void theAuthorizationUrlAsksForTheDetails() {
        runner.run(context -> {
            String url = signIn(context);
            assertThat(url).startsWith(server.url() + API + "/oauth/authorize?");
            assertThat(parsed(queryParam(url, "authorization_details"))).isEqualTo(DETAILS);
        });
    }

    @Test
    void aPushedRequestCarriesTheDetailsAsAFormField() {
        server.on(API + "/oauth/par", Reply.json(201, Map.of("request_uri", "urn:r:1", "expires_in", 60)));
        runner.withPropertyValues("lumoauth.login.use-par=true").run(context -> {
            assertThat(signIn(context)).doesNotContain("authorization_details");
            assertThat(parsed(server.only().form().get("authorization_details"))).isEqualTo(DETAILS);
        });
    }

    @Test
    @org.junit.jupiter.api.extension.ExtendWith(org.springframework.boot.test.system.OutputCaptureExtension.class)
    void aRefusedPushEndsOnTheLoginFailurePageNotOnAnError500(org.springframework.boot.test.system.CapturedOutput output) {
        server.on(API + "/oauth/par", Reply.json(400, Map.of("error", "invalid_authorization_details",
            "error_description", "authorization_details[0].actions holds an action that this type does not allow")));
        runner.withPropertyValues("lumoauth.login.use-par=true").run(context -> {
            MockHttpServletRequest request = new MockHttpServletRequest("GET", "/oauth2/authorization/lumoauth");
            MockHttpServletResponse response = new MockHttpServletResponse();
            context.getBean(SecurityFilterChain.class).getFilters().stream()
                .filter(OAuth2AuthorizationRequestRedirectFilter.class::isInstance).findFirst().orElseThrow()
                .doFilter(request, response, new MockFilterChain());
            assertThat(response.getStatus()).isEqualTo(302);
            assertThat(response.getRedirectedUrl()).isEqualTo("/login?error");
            // The reason stays in the log for the developer (Spring Security logs nothing once a handler is set).
            assertThat(output.getAll()).contains("authorization_details[0].actions holds an action that this type does not allow");
        });
    }

    @Test
    void aSignedRequestCarriesTheDetailsAsAnArrayClaim() {
        SigningKey key = SigningKey.generate("PS256", "pay-1");
        server.on(API + "/oauth/par", Reply.json(201, Map.of("request_uri", "urn:r:2", "expires_in", 60)));
        runner.withPropertyValues("lumoauth.login.use-par=true", "lumoauth.login.sign-requests=true",
                "lumoauth.login.private-key=" + key.privateKeyPem().replace("\n", "\\n"), "lumoauth.login.key-id=pay-1",
                "lumoauth.login.key-algorithm=PS256")
            .run(context -> {
                signIn(context);
                Jws.Decoded object = Jws.decode(server.only().form().get("request"));
                assertThat(object.claims().get("authorization_details")).isEqualTo(DETAILS);
            });
    }

    @Test
    void aPropertyThatIsNotAListOfTypedObjectsStopsTheStart() {
        for (String bad : Set.of("{\"type\":\"payment_initiation\"}", "[{\"actions\":[\"read\"]}]", "not json")) {
            runner.withPropertyValues("lumoauth.login.authorization-details=" + bad).run(context -> {
                assertThat(context).hasFailed();
                assertThat(context.getStartupFailure()).rootCause().hasMessageContaining("lumoauth.login.authorization-details");
            });
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void theSignedInUserCarriesTheGrantedDetails() {
        server.on(API + "/oauth/userinfo", Reply.json(Map.of("sub", "u1", "email", "maya@acme.com")));
        runner.run(context -> {
            ClientRegistration registration = context.getBean(ClientRegistrationRepository.class).findByRegistrationId("lumoauth");
            OAuth2UserService<OidcUserRequest, OidcUser> users = (OAuth2UserService<OidcUserRequest, OidcUser>) context
                .getBeanProvider(ResolvableType.forClassWithGenerics(OAuth2UserService.class, OidcUserRequest.class, OidcUser.class))
                .getObject();
            OAuth2AccessToken token = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "at-1", Instant.now(),
                Instant.now().plusSeconds(60), Set.of("openid", "email"));
            OidcIdToken idToken = new OidcIdToken("id-1", Instant.now(), Instant.now().plusSeconds(60), Map.of("sub", "u1"));
            OidcUser user = users.loadUser(new OidcUserRequest(registration, token, idToken, Map.of("authorization_details", DETAILS)));
            assertThat(user).isInstanceOf(LumoAuthOidcUser.class);
            assertThat(((LumoAuthOidcUser) user).authorizationDetails()).isEqualTo(DETAILS);
            assertThat(user.getEmail()).isEqualTo("maya@acme.com");
            assertThat(user.getName()).isEqualTo("u1");
            // Without granted details the user is Spring Security's own.
            OidcUser plain = users.loadUser(new OidcUserRequest(registration, token, idToken, Map.of()));
            assertThat(plain).isNotInstanceOf(LumoAuthOidcUser.class);
        });
    }

    @org.springframework.context.annotation.Configuration(proxyBeanMethods = false)
    static class OwnUsers {
        @org.springframework.context.annotation.Bean
        OAuth2UserService<OidcUserRequest, OidcUser> appUsers() {
            return request -> null;
        }
    }

    @Test
    void theStarterUserServiceBacksOffForTheAppsOwn() {
        ResolvableType type = ResolvableType.forClassWithGenerics(OAuth2UserService.class, OidcUserRequest.class, OidcUser.class);
        runner.withUserConfiguration(OwnUsers.class)
            .run(context -> assertThat(context.getBeanNamesForType(type)).containsExactly("appUsers"));
        runner.run(context -> assertThat(context.getBeanNamesForType(type)).containsExactly("lumoAuthOidcUserService"));
    }
}
