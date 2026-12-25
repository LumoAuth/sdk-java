package io.lumoauth.spring;

import io.lumoauth.spring.support.FakeServer;
import io.lumoauth.spring.support.FakeServer.Reply;
import io.lumoauth.spring.support.TestIssuer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.aop.AopAutoConfiguration;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.access.PermissionEvaluator;
import org.springframework.security.authentication.AuthenticationCredentialsNotFoundException;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthentication;
import org.springframework.security.oauth2.server.resource.introspection.BadOpaqueTokenException;
import org.springframework.security.oauth2.server.resource.introspection.OAuth2IntrospectionException;
import org.springframework.security.oauth2.server.resource.introspection.OpaqueTokenIntrospector;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class LumoAuthSecurityAutoConfigurationTest {

    private static final String AUDIENCE = "https://api.acme.test";

    private final FakeServer server = new FakeServer();
    private final TestIssuer issuer = TestIssuer.platform(server, "acme");
    private final ApplicationContextRunner runner = new ApplicationContextRunner()
        .withConfiguration(AutoConfigurations.of(AopAutoConfiguration.class, LumoAuthAutoConfiguration.class,
            LumoAuthSecurityAutoConfiguration.class, LumoAuthResourceServerAutoConfiguration.class))
        .withPropertyValues("lumoauth.url=" + server.url(), "lumoauth.org-id=acme", "lumoauth.api-key=k",
            "lumoauth.audience=" + AUDIENCE);

    @AfterEach
    void cleanUp() {
        SecurityContextHolder.clearContext();
        server.close();
    }

    private String token(Map<String, Object> extraClaims) {
        Map<String, Object> claims = issuer.claims(AUDIENCE, "u1", "orders:read");
        claims.putAll(extraClaims);
        return issuer.token(claims);
    }

    @Test
    void theIntrospectorVerifiesTheTokenInTheApplication() {
        runner.run(context -> {
            assertThat(context).hasSingleBean(OpaqueTokenIntrospector.class).hasBean("lumo").hasSingleBean(PermissionEvaluator.class);
            String good = token(Map.of("email", "a@b", "roles", List.of("admin"), "capabilities", List.of("documents:read")));
            OAuth2AuthenticatedPrincipal principal = context.getBean(OpaqueTokenIntrospector.class).introspect(good);
            assertThat(principal.getName()).isEqualTo("u1");
            assertThat(principal.getAttributes()).containsEntry("email", "a@b").containsEntry("aud", AUDIENCE);
            assertThat(principal.getAuthorities()).extracting(Object::toString)
                .containsExactly("SCOPE_orders:read", "ROLE_admin", "CAPABILITY_documents:read");
            // Only the discovery document and the key set are read: UserInfo is never asked.
            assertThat(server.requests()).extracting(FakeServer.Recorded::path).allMatch(path -> path.contains("/.well-known/"));

            OpaqueTokenIntrospector introspector = context.getBean(OpaqueTokenIntrospector.class);
            // A token for LumoAuth's own API, a token for another API, an opaque token and a DPoP-bound token.
            assertThatThrownBy(() -> introspector.introspect(issuer.token(issuer.issuer, "u1", "orders:read")))
                .isInstanceOf(BadOpaqueTokenException.class);
            assertThatThrownBy(() -> introspector.introspect(issuer.token("https://billing.acme.test", "u1", "orders:read")))
                .isInstanceOf(BadOpaqueTokenException.class);
            assertThatThrownBy(() -> introspector.introspect("opaque-token-value")).isInstanceOf(BadOpaqueTokenException.class);
            String bound = token(Map.of("cnf", Map.of("jkt", "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I")));
            assertThatThrownBy(() -> introspector.introspect(bound)).isInstanceOf(BadOpaqueTokenException.class)
                .satisfies(e -> assertThat(e.getMessage()).doesNotContain(bound));
        });
    }

    @Test
    void theIntrospectorNeverAcceptsATokenWhileTheKeySetCannotBeRead() {
        runner.withPropertyValues("lumoauth.url=http://127.0.0.1:1", "lumoauth.timeout=2s").run(context -> {
            Map<String, Object> claims = issuer.claims(AUDIENCE, "u1", "orders:read");
            claims.put("iss", "http://127.0.0.1:1/orgs/acme/api/v1");
            assertThatThrownBy(() -> context.getBean(OpaqueTokenIntrospector.class).introspect(issuer.token(claims)))
                .isInstanceOf(OAuth2IntrospectionException.class).isNotInstanceOf(BadOpaqueTokenException.class)
                // The cause is what the starter's filter answers with 503.
                .satisfies(e -> assertThat(LumoAuthNoDecisionException.find(e)).isNotNull()
                    .satisfies(failure -> assertThat(failure.status()).isEqualTo(503)));
        });
    }

    @Test
    void theIntrospectorChecksTheRequiredScopes() {
        runner.withPropertyValues("lumoauth.security.required-scopes=orders:write").run(context ->
            assertThatThrownBy(() -> context.getBean(OpaqueTokenIntrospector.class).introspect(token(Map.of())))
                .isInstanceOfSatisfying(org.springframework.security.oauth2.core.OAuth2AuthenticationException.class,
                    e -> assertThat(e.getError().getErrorCode()).isEqualTo("insufficient_scope")));
    }

    @Test
    void theAudienceIsRequiredAsSoonAsATokenBeanIsUsed() {
        new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(AopAutoConfiguration.class, LumoAuthAutoConfiguration.class,
                LumoAuthSecurityAutoConfiguration.class, LumoAuthResourceServerAutoConfiguration.class))
            .withPropertyValues("lumoauth.url=" + server.url(), "lumoauth.org-id=acme", "lumoauth.api-key=k")
            .run(context -> {
                // Without a web application nothing uses the beans, so the context starts.
                assertThat(context).hasNotFailed();
                for (Class<?> type : List.of(OpaqueTokenIntrospector.class, LumoAuthAccessTokens.class,
                    io.lumoauth.verify.AccessTokenVerifier.class)) {
                    assertThatThrownBy(() -> context.getBean(type)).as(type.getSimpleName())
                        .hasRootCauseInstanceOf(io.lumoauth.errors.LumoAuthConfigException.class)
                        .rootCause().hasMessageContaining("lumoauth.audience").hasMessageContaining("LUMOAUTH_AUDIENCE");
                }
            });
    }

    @Test
    void aSignInApplicationWithoutAnAudienceAcceptsNoAccessTokens() {
        new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(AopAutoConfiguration.class, LumoAuthAutoConfiguration.class,
                LumoAuthSecurityAutoConfiguration.class, LumoAuthResourceServerAutoConfiguration.class))
            .withPropertyValues("lumoauth.url=" + server.url(), "lumoauth.org-id=acme", "lumoauth.api-key=k",
                "lumoauth.login.client-id=web-client")
            .run(context -> assertThat(context).hasNotFailed().doesNotHaveBean(OpaqueTokenIntrospector.class)
                .doesNotHaveBean(LumoAuthAccessTokens.class).hasBean("lumo"));
    }

    @Test
    void anotherResourceServerSetUpOfTheApplicationIsLeftAlone() {
        ApplicationContextRunner bare = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(AopAutoConfiguration.class, LumoAuthAutoConfiguration.class,
                LumoAuthSecurityAutoConfiguration.class, LumoAuthResourceServerAutoConfiguration.class))
            .withPropertyValues("lumoauth.url=" + server.url(), "lumoauth.org-id=acme", "lumoauth.api-key=k");
        bare.withPropertyValues("spring.security.oauth2.resourceserver.jwt.issuer-uri=https://idp.example")
            .run(context -> assertThat(context).hasNotFailed().doesNotHaveBean(LumoAuthAccessTokens.class));
        OpaqueTokenIntrospector own = token -> {
            throw new BadOpaqueTokenException("refused");
        };
        bare.withBean("ownIntrospector", OpaqueTokenIntrospector.class, () -> own)
            .run(context -> assertThat(context).hasNotFailed().doesNotHaveBean(LumoAuthAccessTokens.class)
                .getBean(OpaqueTokenIntrospector.class).isSameAs(own));
        // With an audience the starter's support is active next to it, and the application's introspector stays.
        bare.withBean("ownIntrospector", OpaqueTokenIntrospector.class, () -> own).withPropertyValues("lumoauth.audience=" + AUDIENCE)
            .run(context -> assertThat(context).hasNotFailed().hasSingleBean(LumoAuthAccessTokens.class)
                .getBean(OpaqueTokenIntrospector.class).isSameAs(own));
    }

    @Test
    void lumoAuthRoleIdentifiersBecomeOneRoleAuthorityEach() {
        // The access token of a client with the JWT claim "User roles": the documented role identifiers.
        String withRoles = token(Map.of("roles", List.of("ROLE_USER", "ROLE_TENANT_ROLE_ACCOUNT-MANAGER", "ROLE_TENANT_ADMIN",
            "ROLE_TENANT_ROLE_EDITOR", "ROLE_TENANT_ROLE_EDITOR")));
        runner.run(context -> {
            OAuth2AuthenticatedPrincipal principal = context.getBean(OpaqueTokenIntrospector.class).introspect(withRoles);
            assertThat(principal.getAuthorities()).extracting(Object::toString)
                .containsExactly("SCOPE_orders:read", "ROLE_USER", "ROLE_account-manager", "ROLE_TENANT_ADMIN", "ROLE_editor");
            org.springframework.security.authentication.TestingAuthenticationToken authentication =
                new org.springframework.security.authentication.TestingAuthenticationToken(principal, null,
                    List.copyOf(principal.getAuthorities()));
            assertThat(org.springframework.security.authorization.AuthorityAuthorizationManager
                .<Object>hasRole("account-manager").authorize(() -> authentication, new Object()).isGranted()).isTrue();
            assertThat(org.springframework.security.authorization.AuthorityAuthorizationManager
                .<Object>hasRole("TENANT_ROLE_ACCOUNT-MANAGER").authorize(() -> authentication, new Object()).isGranted()).isFalse();
        });
        runner.withPropertyValues("lumoauth.security.role-authority-prefix=GROUP_").run(context ->
            assertThat(context.getBean(OpaqueTokenIntrospector.class).introspect(withRoles).getAuthorities())
                .extracting(Object::toString)
                .containsExactly("SCOPE_orders:read", "GROUP_USER", "GROUP_account-manager", "GROUP_TENANT_ADMIN", "GROUP_editor"));
    }

    @Test
    void refusedChecksBecomeSpringSecurityDecisions() {
        runner.run(context -> {
            LumoAuthorization lumo = context.getBean(LumoAuthorization.class);
            // A token that also names LumoAuth's own API: the checks run under the caller's token.
            String both = issuer.token(List.of(AUDIENCE, issuer.issuer), "u1", "orders:read");
            OAuth2AuthenticatedPrincipal principal = context.getBean(OpaqueTokenIntrospector.class).introspect(both);
            OAuth2AccessToken token = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, both, Instant.now(), Instant.now().plusSeconds(60));

            // Under the caller's bearer token: LumoAuth's 401 means that token cannot be used, so the caller authenticates again.
            SecurityContextHolder.getContext().setAuthentication(new BearerTokenAuthentication(principal, token, List.of()));
            server.on("/api/v1/authz/check", Reply.json(401, Map.of("error", "invalid_token")));
            assertThatThrownBy(() -> lumo.can("doc.edit"))
                .isInstanceOf(org.springframework.security.authentication.InsufficientAuthenticationException.class);
            server.on("/api/v1/authz/zanzibar/check", Reply.json(401, Map.of("error", "invalid_token")));
            assertThatThrownBy(() -> lumo.isViewer("document:1"))
                .isInstanceOf(org.springframework.security.authentication.InsufficientAuthenticationException.class);
            // A refusal of the check itself is a denial.
            server.on("/api/v1/authz/check", Reply.json(403, Map.of("error", "forbidden")));
            assertThat(lumo.can("doc.edit")).isFalse();
            server.on("/api/v1/authz/check-any", Reply.json(403, Map.of("error", "forbidden")));
            assertThat(lumo.satisfies(List.of("a", "b"), RequirePermission.Mode.ANY)).isFalse();

            // With the caller's token an outage is no decision: 503, also for a relation check.
            server.on("/api/v1/authz/zanzibar/check", Reply.json(503, Map.of()));
            assertThatThrownBy(() -> lumo.isViewer("document:1"))
                .isInstanceOfSatisfying(LumoAuthNoDecisionException.class, e -> assertThat(e.status()).isEqualTo(503));
            // A subject or an object that LumoAuth does not know is a denial.
            server.on("/api/v1/authz/zanzibar/check", Reply.json(404, Map.of("error", "not_found")));
            assertThat(lumo.isViewer("document:1")).isFalse();

            // Under the application's API key (a browser session): LumoAuth's 401 or 403 refuses the
            // application's own credential. The person is not at fault and cannot repair it: no decision, 502.
            SecurityContextHolder.getContext().setAuthentication(new TestingAuthenticationToken("u1", null, "ROLE_USER"));
            for (Reply refusal : List.of(Reply.json(401, Map.of("error", "invalid_api_key", "message", "words of LumoAuth")),
                Reply.json(403, Map.of("error", "forbidden", "message", "words of LumoAuth")),
                Reply.json(400, Map.of("error", "invalid_request", "message", "words of LumoAuth")),
                Reply.json(200, "<html>"))) {
                server.on("/api/v1/authz/check", refusal);
                assertThatThrownBy(() -> lumo.can("doc.edit")).as("status %s", refusal.status())
                    .isInstanceOfSatisfying(LumoAuthNoDecisionException.class, e -> {
                        assertThat(e.status()).isEqualTo(502);
                        assertThat(e.error()).isEqualTo("server_error");
                        assertThat(e.getMessage()).doesNotContain("words of LumoAuth");
                    });
            }
            // LumoAuth could not answer: no decision, 503, with LumoAuth's Retry-After when it sent one.
            server.on("/api/v1/authz/check", Reply.json(500, Map.of("message", "words of LumoAuth")));
            assertThatThrownBy(() -> lumo.can("doc.edit"))
                .isInstanceOfSatisfying(LumoAuthNoDecisionException.class, e -> {
                    assertThat(e.status()).isEqualTo(503);
                    assertThat(e.error()).isEqualTo("temporarily_unavailable");
                    assertThat(e.retryAfterSeconds()).isEmpty();
                    assertThat(e.getMessage()).doesNotContain("words of LumoAuth");
                    assertThat(e.getCause()).isInstanceOf(io.lumoauth.errors.LumoAuthApiException.class);
                });
            server.on("/api/v1/authz/check-all", Reply.json(429, Map.of("error", "rate_limited")).header("Retry-After", "7"));
            assertThatThrownBy(() -> lumo.satisfies(List.of("a", "b"), RequirePermission.Mode.ALL))
                .isInstanceOfSatisfying(LumoAuthNoDecisionException.class, e -> {
                    assertThat(e.status()).isEqualTo(503);
                    assertThat(e.retryAfterSeconds()).hasValue(7);
                });
            server.on("/api/v1/authz/check", Reply.drop());
            assertThatThrownBy(() -> lumo.can("doc.edit"))
                .isInstanceOfSatisfying(LumoAuthNoDecisionException.class, e -> assertThat(e.status()).isEqualTo(503));
            // An answer without the member is a denial, and only "allowed": true passes.
            server.on("/api/v1/authz/check", Reply.json(Map.of()));
            assertThat(lumo.can("doc.edit")).isFalse();
            server.on("/api/v1/authz/check", Reply.json(Map.of("allowed", true)));
            assertThat(lumo.can("doc.edit")).isTrue();
        });
    }

    @Test
    void aGuardedBeanMethodDoesNotRunWithoutADecision() {
        server.on("/api/v1/authz/check", Reply.json(503, Map.of()));
        runner.withUserConfiguration(ServiceConfig.class).run(context -> {
            TestingAuthenticationToken auth = new TestingAuthenticationToken("42", "pw");
            auth.setAuthenticated(true);
            SecurityContextHolder.getContext().setAuthentication(auth);
            DocumentService service = context.getBean(DocumentService.class);
            assertThatThrownBy(() -> service.edit("d1"))
                .isInstanceOfSatisfying(LumoAuthNoDecisionException.class, e -> assertThat(e.status()).isEqualTo(503))
                .isNotInstanceOf(AccessDeniedException.class);
            // Outside a servlet application there is nothing that writes an answer.
            assertThat(context).doesNotHaveBean(LumoAuthNoDecisionFilter.class).doesNotHaveBean(LumoAuthNoDecisionHandler.class);
        });
    }

    @Test
    void roleMappingRules() {
        assertThat(LumoAuthRoles.toAuthority("ROLE_TENANT_ROLE_BILLING-VIEWER", "ROLE_")).isEqualTo("ROLE_billing-viewer");
        assertThat(LumoAuthRoles.toAuthority("ROLE_TENANT_ROLE_TENANT_ADMIN", "ROLE_")).isEqualTo("ROLE_tenant_admin");
        assertThat(LumoAuthRoles.toAuthority("ROLE_USER", "ROLE_")).isEqualTo("ROLE_USER");
        assertThat(LumoAuthRoles.toAuthority("editor", "ROLE_")).isEqualTo("ROLE_editor");
        assertThat(LumoAuthRoles.toAuthority("ROLE_TENANT_ROLE_EDITOR", "")).isEqualTo("editor");
        assertThat(LumoAuthRoles.toAuthority("ROLE_TENANT_ROLE_", "ROLE_")).isNull();
        assertThat(LumoAuthRoles.toAuthority(" ", "ROLE_")).isNull();
        assertThat(LumoAuthRoles.toAuthority(null, "ROLE_")).isNull();
        assertThat(LumoAuthRoles.slug("ROLE_TENANT_ROLE_ACCOUNT-MANAGER")).contains("account-manager");
        assertThat(LumoAuthRoles.slug("ROLE_USER")).isEmpty();
    }

    @Test
    void permissionsCanBecomeAuthorities() {
        server.on("/api/v1/authz/permissions", Reply.json(Map.of("permissions", List.of(Map.of("slug", "doc.edit")))));
        runner.withPropertyValues("lumoauth.security.permissions-as-authorities=true").run(context -> {
            // A token that also names LumoAuth's own API: LumoAuth lists the caller's permissions under it.
            String both = issuer.token(List.of(AUDIENCE, issuer.issuer), "u1", "orders:read");
            OAuth2AuthenticatedPrincipal principal = context.getBean(OpaqueTokenIntrospector.class).introspect(both);
            assertThat(principal.getAuthorities()).extracting(Object::toString).containsExactly("SCOPE_orders:read", "PERMISSION_doc.edit");
            assertThat(server.last().header("Authorization")).isEqualTo("Bearer " + both);

            // A token for this API only is no credential at LumoAuth: no permission authorities, and no request with it.
            int before = server.requests().size();
            String own = issuer.token(AUDIENCE, "u1", "orders:read");
            assertThat(context.getBean(OpaqueTokenIntrospector.class).introspect(own).getAuthorities())
                .extracting(Object::toString).containsExactly("SCOPE_orders:read");
            assertThat(server.requests()).hasSize(before);

            // A failed listing gives fewer authorities, never an error that a filter could read as success.
            server.on("/api/v1/authz/permissions", Reply.json(500, Map.of()));
            assertThat(context.getBean(OpaqueTokenIntrospector.class).introspect(both).getAuthorities())
                .extracting(Object::toString).containsExactly("SCOPE_orders:read");
        });
    }

    @Test
    void aTokenForThisApiOnlyIsCheckedWithTheApplicationsKey() {
        server.on("/api/v1/authz/check", req -> Reply.json(Map.of("allowed", "k".equals(req.header("X-API-Key")))));
        runner.run(context -> {
            LumoAuthorization lumo = context.getBean("lumo", LumoAuthorization.class);
            LumoAuthAccessTokens tokens = context.getBean(LumoAuthAccessTokens.class);
            String own = issuer.token(AUDIENCE, "0195f3c2-0000-7000-8000-000000000001", "orders:read");
            SecurityContextHolder.getContext().setAuthentication(tokens.authentication(tokens.verifier().verify(own), own));
            assertThat(lumo.can("doc.edit")).isTrue();
            assertThat(server.last().header("Authorization")).isNull();
            assertThat(server.last().header("X-API-Key")).isEqualTo("k");
            assertThat(server.last().json()).containsEntry("subject", Map.of("type", "user", "id", "0195f3c2-0000-7000-8000-000000000001"));
            // LumoAuth refuses the API key on the ABAC routes, and this token is no credential there: denied.
            int before = server.requests().size();
            assertThat(lumo.abac("document", "read", "doc-1")).isFalse();
            assertThat(server.requests()).hasSize(before);

            // An agent's token names an agent subject.
            String agent = issuer.token(AUDIENCE, "agent_agt_1", "orders:read");
            SecurityContextHolder.getContext().setAuthentication(tokens.authentication(tokens.verifier().verify(agent), agent));
            assertThat(lumo.can("doc.edit")).isTrue();
            assertThat(server.last().json()).containsEntry("subject", Map.of("type", "agent", "id", "agt_1"));
        });
    }

    @Test
    void aGuardThatNamesNoPermissionDenies() {
        runner.run(context -> {
            LumoAuthorization lumo = context.getBean("lumo", LumoAuthorization.class);
            SecurityContextHolder.getContext().setAuthentication(new TestingAuthenticationToken("u1", null, "ROLE_USER"));
            int before = server.requests().size();
            assertThat(lumo.satisfies(List.of(), RequirePermission.Mode.ALL)).isFalse();
            assertThat(lumo.satisfies(null, RequirePermission.Mode.ANY)).isFalse();
            assertThat(server.requests()).hasSize(before);
        });
    }

    @Test
    void bearerTokensCanBeDisabled() {
        runner.withPropertyValues("lumoauth.security.bearer-tokens=false").run(context ->
            assertThat(context).doesNotHaveBean(OpaqueTokenIntrospector.class).hasBean("lumo"));
    }

    @Test
    void lumoBeanChecksUnderTheBearerTokenOrTheApiKey() {
        server.on("/api/v1/authz/check", req -> Reply.json(Map.of("allowed", "Bearer USER".equals(req.header("Authorization")))));
        runner.run(context -> {
            LumoAuthorization lumo = context.getBean("lumo", LumoAuthorization.class);
            assertThatThrownBy(() -> lumo.can("doc.edit")).isInstanceOf(AuthenticationCredentialsNotFoundException.class);

            OAuth2AccessToken token = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "USER", Instant.now(), Instant.now().plusSeconds(60));
            OAuth2AuthenticatedPrincipal principal = new org.springframework.security.oauth2.server.resource.introspection.OAuth2IntrospectionAuthenticatedPrincipal(
                "u1", Map.of("sub", "u1"), List.of());
            SecurityContextHolder.getContext().setAuthentication(new BearerTokenAuthentication(principal, token, List.of()));
            assertThat(lumo.can("doc.edit")).isTrue();
            assertThat(server.last().header("Authorization")).isEqualTo("Bearer USER");
            assertThat(server.last().json()).doesNotContainKey("user_id").doesNotContainKey("subject");

            TestingAuthenticationToken form = new TestingAuthenticationToken("42", "pw");
            form.setAuthenticated(true);
            SecurityContextHolder.getContext().setAuthentication(form);
            assertThat(lumo.can("doc.edit")).isFalse();
            assertThat(server.last().header("X-API-Key")).isEqualTo("k");
            assertThat(server.last().json()).containsEntry("subject", Map.of("type", "user", "id", "42"))
                .doesNotContainKey("user_id");

            TestingAuthenticationToken agentLogin = new TestingAuthenticationToken("agent_agt_7", "pw");
            agentLogin.setAuthenticated(true);
            SecurityContextHolder.getContext().setAuthentication(agentLogin);
            lumo.can("doc.edit");
            assertThat(server.last().json()).containsEntry("subject", Map.of("type", "agent", "id", "agt_7"));
            SecurityContextHolder.getContext().setAuthentication(form);

            server.on("/api/v1/authz/zanzibar/check", Reply.json(Map.of("allowed", true)));
            assertThat(lumo.isViewer("document:1")).isTrue();
            assertThat(server.last().json()).containsEntry("subject", "user:42");
            assertThat(context.getBean(PermissionEvaluator.class).hasPermission(form, "document:1", "viewer")).isTrue();
            // A form login has no user access token, and ABAC refuses the API key: deny without a request.
            server.on("/orgs/acme/api/v1/abac/check", Reply.json(Map.of("allowed", true)));
            int before = server.requests().size();
            assertThat(context.getBean(PermissionEvaluator.class).hasPermission(form, "d1", "document", "read")).isFalse();
            assertThat(server.requests()).hasSize(before);
        });
    }

    @Test
    void requirePermissionGuardsBeanMethods() {
        server.on("/api/v1/authz/check", req -> Reply.json(Map.of("allowed", "doc.edit".equals(req.json().get("permission")))));
        server.on("/api/v1/authz/check-any", Reply.json(Map.of("allowed", true)));
        runner.withUserConfiguration(ServiceConfig.class).run(context -> {
            TestingAuthenticationToken auth = new TestingAuthenticationToken("42", "pw");
            auth.setAuthenticated(true);
            SecurityContextHolder.getContext().setAuthentication(auth);
            DocumentService service = context.getBean(DocumentService.class);
            assertThat(service.edit("d1")).isEqualTo("edited d1");
            assertThatThrownBy(() -> service.delete("d1")).isInstanceOf(AccessDeniedException.class).hasMessageContaining("doc.delete");
            assertThat(service.publish("d1")).isEqualTo("published d1");
            assertThat(server.last().json()).containsEntry("permissions", List.of("doc.edit", "doc.admin"));
            assertThat(service.read("d1")).isEqualTo("read d1");
            SecurityContextHolder.clearContext();
            assertThatThrownBy(() -> service.edit("d1")).isInstanceOf(AuthenticationCredentialsNotFoundException.class);
        });
    }

    @Configuration(proxyBeanMethods = false)
    static class ServiceConfig {
        @Bean
        DocumentService documentService() {
            return new DocumentService();
        }
    }

    static class DocumentService {
        @RequirePermission("doc.edit")
        public String edit(String id) {
            return "edited " + id;
        }

        @RequirePermission("doc.delete")
        public String delete(String id) {
            return "deleted " + id;
        }

        @RequirePermission(value = {"doc.edit", "doc.admin"}, mode = RequirePermission.Mode.ANY)
        public String publish(String id) {
            return "published " + id;
        }

        public String read(String id) {
            return "read " + id;
        }
    }
}
