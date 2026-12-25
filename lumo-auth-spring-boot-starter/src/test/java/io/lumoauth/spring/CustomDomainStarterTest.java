package io.lumoauth.spring;

import com.fasterxml.jackson.databind.JsonNode;
import io.lumoauth.LumoAgent;
import io.lumoauth.LumoAuth;
import io.lumoauth.aauth.AAuthClient;
import io.lumoauth.aauth.AAuthKeys;
import io.lumoauth.errors.LumoAuthConfigException;
import io.lumoauth.model.PoppyVerification;
import io.lumoauth.spring.support.ContractFiles;
import io.lumoauth.spring.support.FakeServer;
import io.lumoauth.spring.support.FakeServer.Reply;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.HealthIndicator;
import org.springframework.boot.health.contributor.Status;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthentication;
import org.springframework.security.oauth2.server.resource.introspection.OAuth2IntrospectionAuthenticatedPrincipal;
import org.springframework.security.oauth2.server.resource.introspection.OpaqueTokenIntrospector;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * {@code lumoauth.custom-domain}: every bean that the auto-configurations build sends its requests
 * to the organization's custom domain, without {@code /orgs/{orgId}} in any path and without an
 * org ID. A local server stands in for the domain.
 */
class CustomDomainStarterTest {

    private final FakeServer server = new FakeServer();
    private final String domain = server.url();

    /** Only the custom domain is configured: no org ID, and a URL that answers nothing. */
    private final ApplicationContextRunner runner = new ApplicationContextRunner()
        .withConfiguration(AutoConfigurations.of(LumoAuthAutoConfiguration.class, LumoAuthSecurityAutoConfiguration.class,
            LumoAuthResourceServerAutoConfiguration.class, LumoAuthHealthAutoConfiguration.class))
        .withPropertyValues("lumoauth.url=http://127.0.0.1:1", "lumoauth.custom-domain=" + domain, "lumoauth.api-key=k");

    @AfterEach
    void cleanUp() {
        SecurityContextHolder.clearContext();
        server.close();
    }

    private void assertNoOrganizationInAnyPath() {
        assertThat(server.requests()).isNotEmpty();
        assertThat(server.requests()).extracting(FakeServer.Recorded::path).allSatisfy(path -> assertThat(path).doesNotContain("/orgs"));
    }

    // ── The contract vector ───────────────────────────────────────────

    @Test
    void theLoginRegistrationUsesTheDerivedAddressesOfTheVector() {
        assumeTrue(ContractFiles.dir().isPresent(), "sdk-contract not found (set LUMO_SDK_CONTRACT)");
        JsonNode vector = ContractFiles.load("vectors/custom-domain.json");
        JsonNode derived = vector.get("derived");

        LumoAuthProperties platform = new LumoAuthProperties();
        platform.setUrl(vector.get("platform").get("base_url").asText());
        platform.setOrgId(vector.get("platform").get("org_id").asText());
        platform.getLogin().setClientId("web-client");

        // A custom domain, with the URL and the org ID given too: neither may show in an address.
        LumoAuthProperties custom = new LumoAuthProperties();
        custom.setUrl(vector.get("platform").get("base_url").asText());
        custom.setOrgId(vector.get("platform").get("org_id").asText());
        custom.setCustomDomain(vector.get("custom_domain").get("custom_domain").asText());
        custom.getLogin().setClientId("web-client");

        LumoAuthProperties onlyDomain = new LumoAuthProperties();
        onlyDomain.setCustomDomain("  Auth.Acme.com ");
        onlyDomain.getLogin().setClientId("web-client");
        assertThat(onlyDomain.issuer()).isEqualTo("https://auth.acme.com");

        for (String form : List.of("platform", "custom_domain")) {
            LumoAuthProperties props = form.equals("platform") ? platform : custom;
            ClientRegistration registration = LumoAuthLoginAutoConfiguration.clientRegistration(props);
            ClientRegistration.ProviderDetails provider = registration.getProviderDetails();
            assertThat(props.issuer()).as("issuer, %s", form).isEqualTo(derived.get("issuer").get(form).asText());
            assertThat(provider.getIssuerUri()).as("issuer of the registration, %s", form)
                .isEqualTo(derived.get("issuer").get(form).asText());
            assertThat(provider.getAuthorizationUri()).as("authorization endpoint, %s", form)
                .isEqualTo(derived.get("authorization_endpoint").get(form).asText());
            assertThat(provider.getJwkSetUri()).as("key set, %s", form).isEqualTo(derived.get("jwks").get(form).asText());
            assertThat(provider.getConfigurationMetadata().get("end_session_endpoint")).as("end session endpoint, %s", form)
                .isEqualTo(derived.get("end_session_endpoint").get(form).asText());
            // The token and UserInfo endpoints are routes of the vector.
            assertThat(provider.getTokenUri()).as("token endpoint, %s", form).isEqualTo(routeUrl(vector, "oauth.token", form));
            assertThat(provider.getUserInfoEndpoint().getUri()).as("userinfo endpoint, %s", form)
                .isEqualTo(routeUrl(vector, "oauth.userinfo", form));
        }
    }

    private static String routeUrl(JsonNode vector, String route, String form) {
        for (JsonNode entry : vector.get("routes")) {
            if (entry.get("route").asText().equals(route)) {
                return entry.get(form.equals("platform") ? "platform_url" : "custom_domain_url").asText();
            }
        }
        throw new AssertionError("the vector has no route " + route);
    }

    // ── The beans ─────────────────────────────────────────────────────

    @Test
    void theClientsGetTheCustomDomain() {
        String pem = AAuthKeys.generateKeypair().privateKeyPem();
        runner.withPropertyValues("lumoauth.agent.client-id=cid", "lumoauth.agent.client-secret=sec",
                "lumoauth.aauth.agent-identifier=https://agent.test", "lumoauth.aauth.private-key-pem=" + pem.replace("\n", "\\n"))
            .run(context -> {
                assertThat(context).hasNotFailed();
                LumoAuth lumo = context.getBean(LumoAuth.class);
                assertThat(lumo.customDomain()).contains(domain);
                assertThat(lumo.baseUrl()).isEqualTo(domain);
                assertThat(lumo.issuer()).isEqualTo(domain);
                assertThat(lumo.orgId()).isEmpty();
                assertThat(context.getBean(LumoAgent.class).customDomain()).isEqualTo(domain);
                assertThat(context.getBean(AAuthClient.class).customDomain()).contains(domain);
                // The AAuth issuer is not the domain. The client reads it from the metadata document.
                server.on("/api/v1/.well-known/aauth-issuer", Reply.json(Map.of("issuer", "https://app.lumoauth.dev/orgs/acme-corp/api/v1")));
                assertThat(context.getBean(AAuthClient.class).issuer()).isEqualTo("https://app.lumoauth.dev/orgs/acme-corp/api/v1");
                assertThat(server.only().path()).isEqualTo("/api/v1/.well-known/aauth-issuer");
                assertThat(context.getBean(LumoAuthProperties.class).issuer()).isEqualTo(domain);
                assertThat(context.getBean(LumoAuthProperties.class).apiBaseUrl()).isEqualTo(domain + "/api/v1");
            });
    }

    @Test
    void anAAuthIssuerFromThePropertiesIsUsedAsItIs() {
        String pem = AAuthKeys.generateKeypair().privateKeyPem();
        runner.withPropertyValues("lumoauth.aauth.agent-identifier=https://agent.test", "lumoauth.aauth.private-key-pem=" + pem.replace("\n", "\\n"),
                "lumoauth.aauth.issuer=https://app.lumoauth.dev/orgs/acme-corp/api/v1")
            .run(context -> {
                assertThat(context.getBean(AAuthClient.class).issuer()).isEqualTo("https://app.lumoauth.dev/orgs/acme-corp/api/v1");
                assertThat(server.requests()).isEmpty();
            });
    }

    @Test
    void aCustomDomainWithAPathStopsTheStart() {
        new ApplicationContextRunner().withConfiguration(AutoConfigurations.of(LumoAuthAutoConfiguration.class))
            .withPropertyValues("lumoauth.custom-domain=https://auth.acme.com/orgs/acme-corp")
            .run(context -> {
                assertThat(context).hasFailed();
                Throwable root = context.getStartupFailure();
                while (root.getCause() != null) {
                    root = root.getCause();
                }
                assertThat(root).isInstanceOf(LumoAuthConfigException.class).hasMessageContaining("customDomain");
            });
    }

    @Test
    void accessTokensAreVerifiedWithTheKeysOfTheCustomDomain() {
        io.lumoauth.spring.support.TestIssuer issuer = io.lumoauth.spring.support.TestIssuer.customDomain(server);
        server.on("/api/v1/authz/permissions", Reply.json(Map.of("permissions", List.of(Map.of("slug", "doc.edit")))));
        runner.withPropertyValues("lumoauth.audience=https://api.acme.test", "lumoauth.security.permissions-as-authorities=true").run(context -> {
            // The issuer of a custom domain is the bare domain. The token also names it, so LumoAuth lists the permissions.
            Map<String, Object> claims = issuer.claims(List.of("https://api.acme.test", domain), "u1", "orders:read");
            claims.put("roles", List.of("admin"));
            String token = issuer.token(claims);
            OAuth2AuthenticatedPrincipal principal = context.getBean(OpaqueTokenIntrospector.class).introspect(token);
            assertThat(principal.getName()).isEqualTo("u1");
            assertThat(principal.getAuthorities()).extracting(Object::toString)
                .containsExactly("SCOPE_orders:read", "ROLE_admin", "PERMISSION_doc.edit");
            assertThat(server.requests()).extracting(FakeServer.Recorded::path)
                .containsExactly("/api/v1/.well-known/openid-configuration", "/api/v1/.well-known/jwks.json", "/api/v1/authz/permissions");
            assertThat(server.last().header("Authorization")).isEqualTo("Bearer " + token);
        });
    }

    @Test
    void checksUnderTheUsersTokenGoToTheCustomDomain() {
        server.on("/api/v1/authz/check", Reply.json(Map.of("allowed", true)));
        server.on("/api/v1/abac/check", Reply.json(Map.of("allowed", true)));
        runner.run(context -> {
            LumoAuthorization lumo = context.getBean("lumo", LumoAuthorization.class);
            OAuth2AccessToken token = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "USER", Instant.now(), Instant.now().plusSeconds(60));
            SecurityContextHolder.getContext().setAuthentication(new BearerTokenAuthentication(
                new OAuth2IntrospectionAuthenticatedPrincipal("u1", Map.of("sub", "u1"), List.of()), token, List.of()));
            assertThat(lumo.can("doc.edit")).isTrue();
            assertThat(lumo.abac("document", "read", "doc-1")).isTrue();
            assertThat(server.last().path()).isEqualTo("/api/v1/abac/check");
            assertThat(server.last().header("Authorization")).isEqualTo("Bearer USER");
            assertNoOrganizationInAnyPath();
        });
    }

    @Test
    void theHealthIndicatorReadsTheDiscoveryDocumentOfTheDomain() {
        server.on("/api/v1/.well-known/openid-configuration", Reply.json(Map.of("issuer", domain)));
        runner.run(context -> {
            Health health = context.getBean("lumoauthHealthIndicator", HealthIndicator.class).health();
            assertThat(health.getStatus()).isEqualTo(Status.UP);
            assertThat(health.getDetails()).containsEntry("url", domain).containsEntry("issuer", domain).doesNotContainKey("orgId");
            assertThat(server.only().path()).isEqualTo("/api/v1/.well-known/openid-configuration");
        });
    }

    // ── The Personal Agent Protocol helper ────────────────────────────

    @Test
    void requirePoppySessionVerifiesThroughTheCustomDomain() throws Exception {
        server.on("/api/v1/poppy/sessions/verify", Reply.json(Map.of("active", true, "client_id", "https://agent.example/agent.json",
            "user_id", "usr_1", "session", Map.of("id", 1, "sid", "sid-1"))));
        LumoAuth lumo = LumoAuth.builder().baseUrl("http://127.0.0.1:1").orgId(null).customDomain(domain).apiKey(null)
            .clientId("shop-api").clientSecret("shop-secret").build();
        MockMvc mvc = MockMvcBuilders.standaloneSetup(new Api())
            .addInterceptors(new RequirePoppySessionInterceptor(lumo, "https://shop.example.com"))
            .setCustomArgumentResolvers(new PoppyVerificationArgumentResolver())
            .build();

        mvc.perform(get("/api/catalog").header("Poppy-Session", "session.jwt").header("Poppy-Version", "1.0"))
            .andExpect(status().isOk());

        FakeServer.Recorded asked = server.only();
        assertThat(asked.path()).isEqualTo("/api/v1/poppy/sessions/verify");
        // The address of the request comes from the public origin of the API. The custom domain of
        // LumoAuth has no part in it.
        assertThat(asked.json()).containsEntry("url", "https://shop.example.com/api/catalog");
    }

    @RestController
    static class Api {
        @RequirePoppySession
        @GetMapping("/api/catalog")
        String catalog(PoppyVerification who) {
            return who.clientId();
        }
    }
}
