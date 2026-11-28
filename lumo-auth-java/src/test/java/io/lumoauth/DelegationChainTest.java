package io.lumoauth;

import io.lumoauth.errors.LumoAuthConfigException;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.support.FakeServer;
import io.lumoauth.support.FakeServer.Reply;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class DelegationChainTest {

    private final FakeServer server = new FakeServer();
    private final ConfidentialClient agent = new ConfidentialClient() {
        public String baseUrl() { return server.url(); }
        public String orgId() { return "acme"; }
        public String accessToken() { return "AGENT"; }
        public String clientId() { return "cid"; }
        public String clientSecret() { return "sec"; }
    };
    private final DelegationChain chain = new DelegationChain(agent);
    private final DelegationChain withApp = new DelegationChain(agent,
        io.lumoauth.model.ConsentApplication.confidentialApplication("app-client", "https://app.example.com/cb", "app-secret"));

    @AfterEach
    void stop() {
        server.close();
    }

    @Test
    void theConsentFlowRunsThroughTheApplication() {
        String url = withApp.consentUrl("s1", List.of("documents:read"));
        Map<String, String> query = query(url);
        assertThat(url).startsWith(server.url() + "/orgs/acme/api/v1/oauth/authorize?");
        // The application's client ID and redirect URI, never the agent's ID.
        assertThat(query).containsEntry("client_id", "app-client").containsEntry("redirect_uri", "https://app.example.com/cb")
            .containsEntry("response_type", "code").containsEntry("scope", "openid documents:read offline_access")
            .containsEntry("code_challenge_method", "S256").containsEntry("prompt", "consent")
            .doesNotContainKey("access_type");
        assertThat(query.get("state")).hasSizeGreaterThanOrEqualTo(20).doesNotContain("s1");
        assertThat(query.get("code_challenge")).matches("[A-Za-z0-9_-]{43}");

        server.queue("/orgs/acme/api/v1/oauth/token", Reply.json(Map.of("access_token", "USER", "refresh_token", "UR", "expires_in", 3600)),
            Reply.json(Map.of("access_token", "DELEGATED")));
        assertThatThrownBy(() -> withApp.handleConsentCallback("s1", "code-1", "wrong-state")).isInstanceOf(LumoAuthValidationException.class)
            .hasMessageContaining("state");
        withApp.handleConsentCallback("s1", "code-1", query.get("state"));
        // The application redeems the code, with the PKCE verifier of the URL; the agent's credentials play no part.
        Map<String, String> redeem = server.last().form();
        assertThat(redeem).containsEntry("grant_type", "authorization_code").containsEntry("code", "code-1")
            .containsEntry("redirect_uri", "https://app.example.com/cb").containsEntry("client_id", "app-client")
            .containsEntry("client_secret", "app-secret");
        assertThat(io.lumoauth.web.Pkce.challenge(redeem.get("code_verifier"))).isEqualTo(query.get("code_challenge"));
        assertThat(redeem.values()).doesNotContain("cid", "sec");
        assertThatThrownBy(() -> withApp.handleConsentCallback("s1", "code-again", query.get("state")))
            .isInstanceOf(LumoAuthValidationException.class).hasMessageContaining("no consent was started");

        server.on("/orgs/acme/api/v1/docs", Reply.json(Map.of("count", 1)));
        withApp.request("s1", "GET", "/orgs/acme/api/v1/docs", null, Map.class);
        assertThat(server.requests().get(1).form()).containsEntry("subject_token", "USER").containsEntry("actor_token", "AGENT");
        assertThat(server.last().header("Authorization")).isEqualTo("Bearer DELEGATED");

        // Revocation as the application ends the grant at LumoAuth.
        assertThat(withApp.revokesAtServer("s1")).isTrue();
        server.on("/orgs/acme/api/v1/oauth/revoke", Reply.empty(200));
        withApp.revoke("s1");
        assertThat(server.last().path()).isEqualTo("/orgs/acme/api/v1/oauth/revoke");
        assertThat(server.last().form()).containsEntry("token", "UR").containsEntry("token_type_hint", "refresh_token")
            .containsEntry("client_id", "app-client").containsEntry("client_secret", "app-secret");
        assertThat(withApp.activeSessions()).isEmpty();
        assertThatThrownBy(() -> withApp.exchange("s1")).isInstanceOf(LumoAuthConfigException.class).hasMessageContaining("consent flow");

        // A public application: no secret anywhere, and no offline_access when it asks for none.
        DelegationChain publicApp = new DelegationChain(agent,
            io.lumoauth.model.ConsentApplication.publicApplication("spa", "https://spa.example.com/cb").withoutOfflineAccess());
        assertThat(query(publicApp.consentUrl("p1", List.of())).get("scope")).isEqualTo("openid");
        server.queue("/orgs/acme/api/v1/oauth/token", Reply.json(Map.of("access_token", "U2", "expires_in", 3600)));
        publicApp.handleConsentCallback("p1", "code-2");
        assertThat(server.last().form()).containsEntry("client_id", "spa").doesNotContainKey("client_secret").containsKey("code_verifier");
        assertThat(publicApp.revokesAtServer("p1")).isFalse();
    }

    @Test
    @SuppressWarnings("deprecation")
    void theEarlierConstructorCannotStartAConsentAndRevokeOnlyForgets() {
        DelegationChain old = new DelegationChain(agent, "https://agent/cb");
        assertThatThrownBy(() -> old.consentUrl("s1", List.of("documents:read"))).isInstanceOf(LumoAuthConfigException.class)
            .hasMessageContaining("application");
        assertThatThrownBy(() -> old.handleConsentCallback("s1", "code")).isInstanceOf(LumoAuthConfigException.class);
        old.setUserToken("s1", "USER");
        assertThat(old.revokesAtServer("s1")).isFalse();
        old.revoke("s1");
        assertThat(server.requests()).isEmpty();
        assertThat(old.activeSessions()).isEmpty();
    }

    @Test
    void theApplicationRenewsThePersonsToken() throws Exception {
        String url = withApp.consentUrl("s9", List.of("documents:read"));
        server.queue("/orgs/acme/api/v1/oauth/token",
            Reply.json(Map.of("access_token", "OLD", "refresh_token", "R1", "expires_in", 1)),
            Reply.json(Map.of("access_token", "NEW", "refresh_token", "R2", "expires_in", 3600)),
            Reply.json(Map.of("access_token", "DELEGATED")));
        withApp.handleConsentCallback("s9", "code", query(url).get("state"));
        Thread.sleep(1100);
        withApp.exchange("s9");
        Map<String, String> refresh = server.requests().get(1).form();
        assertThat(refresh).containsEntry("grant_type", "refresh_token").containsEntry("refresh_token", "R1")
            .containsEntry("client_id", "app-client").containsEntry("client_secret", "app-secret");
        assertThat(server.last().form()).containsEntry("subject_token", "NEW");
    }

    private static Map<String, String> query(String url) {
        Map<String, String> out = new java.util.LinkedHashMap<>();
        for (String pair : java.net.URI.create(url).getRawQuery().split("&")) {
            int eq = pair.indexOf('=');
            out.put(java.net.URLDecoder.decode(pair.substring(0, eq), java.nio.charset.StandardCharsets.UTF_8),
                java.net.URLDecoder.decode(pair.substring(eq + 1), java.nio.charset.StandardCharsets.UTF_8));
        }
        return out;
    }

    @Test
    void setUserTokenAndSubAgentDelegation() {
        chain.setUserToken("s2", "USER2");
        server.queue("/orgs/acme/api/v1/oauth/token", Reply.json(Map.of("access_token", "D2")), Reply.json(Map.of("access_token", "SUB")));
        assertThat(chain.delegateToSubAgent("s2", "SUBAGENT", "read")).isEqualTo("SUB");
        assertThat(server.last().form()).containsEntry("subject_token", "D2").containsEntry("actor_token", "SUBAGENT").containsEntry("scope", "read");
        chain.revoke("s2"); // no refresh token: nothing to revoke server-side
        assertThat(server.requests()).hasSize(2);
        assertThatThrownBy(() -> chain.setUserToken("", "x")).isInstanceOf(LumoAuthValidationException.class);
    }

    @Test
    void depthErrorsAreExplained() {
        chain.setUserToken("s3", "U");
        server.on("/orgs/acme/api/v1/oauth/token", Reply.json(400, Map.of("error", "delegation_depth_exceeded", "max_depth", 3)));
        assertThatThrownBy(() -> chain.exchange("s3")).isInstanceOf(LumoAuthValidationException.class).hasMessageContaining("maximum depth: 3");
        server.on("/orgs/acme/api/v1/oauth/token", Reply.json(400, Map.of("error", "invalid_grant", "error_description", "bad")));
        assertThatThrownBy(() -> chain.exchange("s3")).hasMessage("token exchange failed: bad");
    }

    @Test
    void exchangesCanBeBoundToAnApi() {
        chain.setUserToken("s7", "USER");
        server.on("/orgs/acme/api/v1/oauth/token", req -> Reply.json(Map.of("access_token",
            "T-" + req.form().getOrDefault("resource", "agent") + "-" + req.form().get("actor_token"), "expires_in", 600)));
        assertThat(chain.exchangeForResource("s7", "https://orders.example.com", "orders:read")).isEqualTo("T-https://orders.example.com-AGENT");
        assertThat(server.last().form()).containsEntry("subject_token", "USER").containsEntry("resource", "https://orders.example.com")
            .containsEntry("scope", "orders:read");
        // The session's token for this agent is not replaced by the token for the API.
        assertThat(chain.delegatedToken("s7")).isEqualTo("T-agent-AGENT");
        assertThat(chain.delegateToSubAgentForResource("s7", "SUB", "https://search.example.com")).isEqualTo("T-https://search.example.com-SUB");
        assertThat(server.last().form()).containsEntry("subject_token", "T-agent-AGENT").containsEntry("actor_token", "SUB")
            .containsEntry("resource", "https://search.example.com");
        assertThatThrownBy(() -> chain.exchangeForResource("s7", " ")).isInstanceOf(LumoAuthValidationException.class);
        assertThatThrownBy(() -> chain.delegateToSubAgentForResource("s7", "SUB", null)).isInstanceOf(LumoAuthValidationException.class);
    }

    @Test
    void theServersDepthAnswerIsRecognisedAndTheLimitIsFive() {
        assertThat(io.lumoauth.resources.DelegationResource.MAX_DELEGATION_DEPTH).isEqualTo(5);
        chain.setUserToken("s6", "U");
        // OAuthGrantService::assertActDepthWithinLimit() answers this for a sixth actor.
        server.on("/orgs/acme/api/v1/oauth/token", Reply.json(400, Map.of("error", "invalid_request",
            "error_description", "Delegation chain too deep: act nesting depth 6 exceeds the maximum of 5")));
        assertThatThrownBy(() -> chain.exchange("s6")).isInstanceOf(LumoAuthValidationException.class)
            .hasMessageContaining("maximum depth: 5")
            .hasCauseInstanceOf(io.lumoauth.errors.LumoAuthApiException.class);
        assertThatThrownBy(() -> chain.delegateToSubAgent("s6", "SUB")).isInstanceOf(LumoAuthValidationException.class)
            .hasMessageContaining("maximum depth: 5");
        // Another invalid_request stays an API error.
        server.on("/orgs/acme/api/v1/oauth/token", Reply.json(400, Map.of("error", "invalid_request", "error_description", "subject_token is required")));
        assertThatThrownBy(() -> chain.exchange("s6")).isInstanceOf(io.lumoauth.errors.LumoAuthApiException.class)
            .hasMessage("token exchange failed: subject_token is required");
    }
}
