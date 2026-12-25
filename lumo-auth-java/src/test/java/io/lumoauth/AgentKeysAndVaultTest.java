package io.lumoauth;

import io.lumoauth.errors.LumoAuthConfigException;
import io.lumoauth.errors.LumoAuthNotFoundException;
import io.lumoauth.errors.LumoAuthPermissionDeniedException;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.jose.ClientAssertionSigner;
import io.lumoauth.jose.DpopProofSigner;
import io.lumoauth.jose.Jws;
import io.lumoauth.model.AgentConnection;
import io.lumoauth.model.ConnectionToken;
import io.lumoauth.model.WorkloadToken;
import io.lumoauth.support.FakeServer;
import io.lumoauth.support.FakeServer.Reply;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AgentKeysAndVaultTest {

    private static final String API = "/orgs/acme/api/v1";

    private FakeServer server;

    @BeforeEach
    void start() {
        server = new FakeServer();
    }

    @AfterEach
    void stop() {
        server.close();
    }

    private static Reply token(String type) {
        return Reply.json(Map.of("access_token", "at-1", "token_type", type, "expires_in", 900, "scope", "orders:read"));
    }

    private LumoAgent.Builder agent() {
        return LumoAgent.builder().baseUrl(server.url()).orgId("acme").clientId("agt_0123456789abcdef");
    }

    // ── private_key_jwt ───────────────────────────────────────────────

    @Test
    void aPrivateKeyJwtAgentSendsANewAssertionForTheIssuerInsteadOfASecret() {
        server.on(API + "/oauth/token", token("Bearer"));
        server.on(API + "/agents/ask", Reply.json(Map.of("allowed", true, "action", "orders:read")));
        ClientAssertionSigner signer = ClientAssertionSigner.generate("ES256", "agent-2026-11");
        LumoAgent agent = agent().privateKey(signer).build();
        assertThat(agent.clientSecret()).isNull();
        agent.ask("orders:read");
        Map<String, String> form = server.requests().get(0).form();
        assertThat(form).containsEntry("grant_type", "client_credentials").containsEntry("client_id", "agt_0123456789abcdef")
            .containsEntry("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
            .doesNotContainKey("client_secret");
        Jws.Decoded assertion = Jws.decode(form.get("client_assertion"));
        assertThat(assertion.header()).containsEntry("typ", "client-authentication+jwt").containsEntry("kid", "agent-2026-11");
        assertThat(assertion.claims()).containsEntry("iss", "agt_0123456789abcdef").containsEntry("sub", "agt_0123456789abcdef")
            .containsEntry("aud", server.url() + API);
        assertThat(Jws.verify(assertion, signer.key().publicKey())).isTrue();
        assertThat(server.last().header("Authorization")).isEqualTo("Bearer at-1");
        assertThat(agent.createClientAssertion()).isNotEqualTo(form.get("client_assertion"));
    }

    @Test
    void theAssertionAudienceIsTheBareCustomDomain() {
        ClientAssertionSigner signer = ClientAssertionSigner.generate("EdDSA", null);
        LumoAgent agent = LumoAgent.builder().customDomain("auth.acme.com").clientId("agt_1").privateKey(signer).build();
        assertThat(Jws.decode(agent.createClientAssertion()).claims()).containsEntry("aud", "https://auth.acme.com");
    }

    @Test
    void anAgentAuthenticatesWithOneMethod() {
        ClientAssertionSigner signer = ClientAssertionSigner.generate("ES256", null);
        assertThatThrownBy(() -> agent().clientSecret("s").privateKey(signer).build()).isInstanceOf(LumoAuthConfigException.class)
            .hasMessageContaining("one of clientSecret, privateKey and apiKey");
        assertThatThrownBy(() -> agent().privateKeyPem(signer.privateKeyPem()).clientSecret("s").build())
            .isInstanceOf(LumoAuthConfigException.class);
        assertThat(agent().privateKeyPem(signer.privateKeyPem()).keyId("k").build().clientAuthentication().method())
            .isEqualTo(io.lumoauth.model.ClientAuthentication.Method.PRIVATE_KEY_JWT);
    }

    // ── DPoP ──────────────────────────────────────────────────────────

    @Test
    void aDpopAgentBindsItsTokenAndSignsEveryCall() {
        server.on(API + "/oauth/token", token("DPoP"));
        server.on(API + "/agents/ask", Reply.json(Map.of("allowed", true, "action", "orders:read")));
        DpopProofSigner dpop = DpopProofSigner.generate();
        LumoAgent agent = agent().clientSecret("s3cret").dpop(dpop).build();
        agent.ask("orders:read");
        assertThat(agent.tokenType()).isEqualTo("DPoP");

        FakeServer.Recorded grant = server.requests().get(0);
        Jws.Decoded grantProof = Jws.decode(grant.header("DPoP"));
        assertThat(grantProof.claims()).containsEntry("htm", "POST").containsEntry("htu", server.url() + API + "/oauth/token")
            .doesNotContainKey("ath");
        assertThat(Jws.verify(grantProof, dpop.jwk().toPublicKey())).isTrue();

        FakeServer.Recorded call = server.last();
        assertThat(call.header("Authorization")).isEqualTo("DPoP at-1");
        Jws.Decoded callProof = Jws.decode(call.header("DPoP"));
        assertThat(callProof.claims()).containsEntry("htu", server.url() + API + "/agents/ask")
            .containsEntry("ath", DpopProofSigner.ath("at-1"));
    }

    @Test
    void aUseDpopNonceAnswerIsRetriedOnceWithTheNonce() {
        server.queue(API + "/oauth/token",
            Reply.json(400, Map.of("error", "use_dpop_nonce", "error_description", "Authorization server requires nonce"))
                .header("DPoP-Nonce", "n-token"),
            token("DPoP"));
        server.queue(API + "/agents/ask",
            Reply.json(401, Map.of("error", "use_dpop_nonce")).header("WWW-Authenticate", "DPoP error=\"use_dpop_nonce\"")
                .header("DPoP-Nonce", "n-api"),
            Reply.json(Map.of("allowed", true, "action", "orders:read")));
        DpopProofSigner dpop = DpopProofSigner.generate();
        LumoAgent agent = agent().clientSecret("s3cret").dpop(dpop).build();
        assertThat(agent.ask("orders:read").allowed()).isTrue();
        List<FakeServer.Recorded> requests = server.requests();
        assertThat(requests).hasSize(4);
        assertThat(Jws.decode(requests.get(0).header("DPoP")).claims()).doesNotContainKey("nonce");
        assertThat(Jws.decode(requests.get(1).header("DPoP")).claims()).containsEntry("nonce", "n-token");
        assertThat(Jws.decode(requests.get(3).header("DPoP")).claims()).containsEntry("nonce", "n-api");
        // The retry is a new proof (new jti) over the same body.
        assertThat(requests.get(1).body()).isEqualTo(requests.get(0).body());
        assertThat(Jws.decode(requests.get(1).header("DPoP")).claimString("jti"))
            .isNotEqualTo(Jws.decode(requests.get(0).header("DPoP")).claimString("jti"));
    }

    @Test
    void aNonceRetrySignsANewAssertionAndAnApplicationsRetryToo() {
        // The server spends an assertion's jti on the first try, so the retry must carry a new one.
        server.queue(API + "/oauth/token",
            Reply.json(400, Map.of("error", "use_dpop_nonce")).header("DPoP-Nonce", "n-1"), token("DPoP"));
        server.on(API + "/agents/ask", Reply.json(Map.of("allowed", true, "action", "a:b")));
        ClientAssertionSigner signer = ClientAssertionSigner.generate("ES256", "k");
        agent().privateKey(signer).dpop(DpopProofSigner.generate()).build().ask("a:b");
        String first = server.requests().get(0).form().get("client_assertion");
        String second = server.requests().get(1).form().get("client_assertion");
        assertThat(Jws.decode(second).claimString("jti")).isNotEqualTo(Jws.decode(first).claimString("jti"));

        // An application's PAR with private_key_jwt, and an attestation PoP, behind a nonce challenge.
        server.reset();
        server.queue(API + "/oauth/par",
            Reply.json(400, Map.of("error", "use_dpop_nonce")).header("DPoP-Nonce", "n-2"),
            Reply.json(201, Map.of("request_uri", "urn:r", "expires_in", 60)));
        LumoAuth app = LumoAuth.builder().baseUrl(server.url()).orgId("acme").withoutCredential().dpop(DpopProofSigner.generate()).build();
        app.auth().pushAuthorizationRequest(io.lumoauth.model.AuthorizationUrlRequest.builder("web", "https://w/cb").build(),
            io.lumoauth.model.ClientAuthentication.privateKeyJwt("web", signer));
        assertThat(Jws.decode(server.requests().get(1).form().get("client_assertion")).claimString("jti"))
            .isNotEqualTo(Jws.decode(server.requests().get(0).form().get("client_assertion")).claimString("jti"));
        assertThat(Jws.decode(server.requests().get(1).header("DPoP")).claims()).containsEntry("nonce", "n-2");

        server.reset();
        server.queue(API + "/oauth/token",
            Reply.json(400, Map.of("error", "use_dpop_nonce")).header("DPoP-Nonce", "n-3"), token("DPoP"));
        io.lumoauth.jose.SigningKey instance = io.lumoauth.jose.SigningKey.generate("ES256");
        app.auth().clientCredentials(io.lumoauth.model.ClientAuthentication.attestation("mobile", () -> "attestation-jwt", instance), null);
        Jws.Decoded pop1 = Jws.decode(server.requests().get(0).header("OAuth-Client-Attestation-PoP"));
        Jws.Decoded pop2 = Jws.decode(server.requests().get(1).header("OAuth-Client-Attestation-PoP"));
        assertThat(pop2.claimString("jti")).isNotEqualTo(pop1.claimString("jti"));
        assertThat(pop2.claims()).containsKey("exp");
    }

    @Test
    void jitAndDelegationOfADpopAgentPresentItsTokenWithProofs() {
        server.on(API + "/oauth/token", token("DPoP"));
        server.on(API + "/jit/task", Reply.json(Map.of("task_id", "task_1", "status", "active")));
        DpopProofSigner dpop = DpopProofSigner.generate();
        LumoAgent agent = agent().clientSecret("s").dpop(dpop).build();
        try (JitContext jit = new JitContext(agent)) {
            jit.createTask();
        } catch (RuntimeException ignored) {
            // completeTask on close answers 404 here; only the task request matters
        }
        FakeServer.Recorded task = server.requests().stream().filter(r -> r.path().equals(API + "/jit/task")).findFirst().orElseThrow();
        assertThat(task.header("Authorization")).isEqualTo("DPoP at-1");
        assertThat(Jws.decode(task.header("DPoP")).claims()).containsEntry("ath", DpopProofSigner.ath("at-1"));

        server.reset();
        server.on(API + "/oauth/token", Reply.json(Map.of("access_token", "obo-1", "token_type", "DPoP", "expires_in", 300,
            "issued_token_type", "urn:ietf:params:oauth:token-type:access_token")));
        DelegationChain chain = new DelegationChain(agent);
        chain.setUserToken("session-1", "user-access-token");
        chain.exchange("session-1");
        FakeServer.Recorded exchange = server.last();
        assertThat(exchange.form()).containsEntry("actor_token", "at-1");
        assertThat(exchange.header("DPoP")).isNotNull();
    }

    @Test
    void withoutASignerNothingChanges() {
        server.on(API + "/oauth/token", token("Bearer"));
        server.on(API + "/agents/ask", Reply.json(Map.of("allowed", true, "action", "a:b")));
        agent().clientSecret("s").build().ask("a:b");
        assertThat(server.requests()).allSatisfy(r -> assertThat(r.header("DPoP")).isNull());
        assertThat(server.last().header("Authorization")).isEqualTo("Bearer at-1");
    }

    // ── traceparent ───────────────────────────────────────────────────

    @Test
    void askSendsTheTraceparentAndNeverSendsAMalformedOne() {
        server.on(API + "/oauth/token", token("Bearer"));
        server.on(API + "/agents/ask", Reply.json(Map.of("allowed", true, "action", "a:b")));
        LumoAgent agent = agent().clientSecret("s").build();
        String trace = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        agent.ask("a:b", Map.of("id", "1"), trace);
        assertThat(server.last().header("traceparent")).isEqualTo(trace);
        assertThat(server.last().json()).containsEntry("action", "a:b");
        // A malformed value is never sent: the client starts a trace for the request (trace-context.json).
        for (String bad : List.of("garbage", "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01", "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01")) {
            assertThat(agent.ask("a:b", null, bad).allowed()).as(bad).isTrue();
            assertThat(server.last().header("traceparent")).as(bad).isNotEqualTo(bad).matches("^00-[0-9a-f]{32}-[0-9a-f]{16}-00$");
        }
    }

    // ── Token vault ───────────────────────────────────────────────────

    @Test
    void theVaultListsConnectionsAndHandsOutTokens() {
        server.on(API + "/oauth/token", token("Bearer"));
        server.on(API + "/agents/me/connections", Reply.json(Map.of("agent", Map.of("agent_id", "agt_1"),
            "connections", List.of(Map.of("connection_id", "conn_1", "name", "Google", "provider", "google",
                "provider_label", "Google", "grant_mode", "user", "scopes", List.of("calendar"), "user_delegated", true,
                "linked_users", 3)), "data", List.of(), "pagination", Map.of())));
        server.on(API + "/agents/me/connections/conn_1/token", Reply.json(Map.of("access_token", "ya29-secret",
            "token_type", "Bearer", "expires_at", "2026-11-28T10:00:00+00:00", "scopes", List.of("calendar"))));
        LumoAgent agent = agent().clientSecret("s").build();
        List<AgentConnection> connections = agent.listConnections();
        assertThat(connections).singleElement().satisfies(c -> {
            assertThat(c.connectionId()).isEqualTo("conn_1");
            assertThat(c.userDelegated()).isTrue();
            assertThat(c.linkedUsers()).isEqualTo(3);
            assertThat(c.machineGrantStatus()).isNull();
        });
        ConnectionToken token = agent.getConnectionToken("conn_1", "maya@acme.com");
        assertThat(token.accessToken()).isEqualTo("ya29-secret");
        assertThat(token.expiresAtInstant()).isPresent();
        assertThat(token.toString()).doesNotContain("ya29-secret");
        assertThat(server.last().json()).isEqualTo(Map.of("user_id", "maya@acme.com"));
        assertThat(server.last().header("Authorization")).isEqualTo("Bearer at-1");

        agent.getConnectionToken("conn_1");
        assertThat(server.last().json()).isEmpty();
    }

    @Test
    void vaultRefusalsAreTheNormalErrors() {
        server.on(API + "/oauth/token", token("Bearer"));
        server.on(API + "/agents/me/connections/conn_x/token", Reply.json(404, Map.of("error", "grant_not_found")));
        server.on(API + "/agents/me/connections/conn_y/token", Reply.json(403, Map.of("error", "agent_not_allowed")));
        LumoAgent agent = agent().clientSecret("s").build();
        assertThatThrownBy(() -> agent.getConnectionToken("conn_x")).isInstanceOf(LumoAuthNotFoundException.class)
            .extracting("code").isEqualTo("grant_not_found");
        assertThatThrownBy(() -> agent.getConnectionToken("conn_y")).isInstanceOf(LumoAuthPermissionDeniedException.class)
            .extracting("code").isEqualTo("agent_not_allowed");
    }

    // ── Workload attestation ──────────────────────────────────────────

    @Test
    void attestationSendsNoClientCredentialAndBindsWithDpop() {
        server.queue(API + "/agents/agt_1/attest",
            Reply.json(400, Map.of("error", "use_dpop_nonce")).header("DPoP-Nonce", "n-1"),
            Reply.json(Map.of("access_token", "wt-secret", "token_type", "DPoP", "expires_in", 900, "scope", "orders:read",
                "identity", Map.of("provider", "github", "subject", "repo:acme/agents"))));
        DpopProofSigner dpop = DpopProofSigner.generate();
        LumoAuth lumo = LumoAuth.builder().baseUrl(server.url()).orgId("acme").apiKey("lmk_admin").dpop(dpop).build();
        WorkloadToken token = lumo.agents().attest("agt_1", "github-oidc-jwt", "orders:read");
        assertThat(token.tokenType()).isEqualTo("DPoP");
        assertThat(token.identity()).containsEntry("provider", "github");
        assertThat(token.toString()).doesNotContain("wt-secret");
        FakeServer.Recorded second = server.last();
        assertThat(second.header("X-API-Key")).isNull();
        assertThat(second.header("Authorization")).isNull();
        assertThat(second.json()).isEqualTo(Map.of("attestation_token", "github-oidc-jwt", "scope", "orders:read"));
        assertThat(Jws.decode(second.header("DPoP")).claims()).containsEntry("nonce", "n-1")
            .containsEntry("htu", server.url() + API + "/agents/agt_1/attest");

        // Without a signer: no proof; a spent budget is the budget error.
        server.on(API + "/agents/agt_2/attest", Reply.json(429, Map.of("error", "budget_exceeded")));
        LumoAuth plain = LumoAuth.builder().baseUrl(server.url()).orgId("acme").withoutCredential().build();
        assertThatThrownBy(() -> plain.agents().attest("agt_2", "jwt"))
            .isInstanceOf(io.lumoauth.errors.LumoAuthBudgetExceededException.class);
        assertThat(server.last().header("DPoP")).isNull();
    }
}
