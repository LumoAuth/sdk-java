package io.lumoauth.verify;

import io.lumoauth.aauth.Jwks;
import io.lumoauth.errors.LumoAuthConfigException;
import io.lumoauth.jose.DpopProofSigner;
import io.lumoauth.jose.Jws;
import io.lumoauth.jose.SigningKey;
import io.lumoauth.support.FakeIssuer;
import io.lumoauth.support.FakeServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class VerifiersTest {

    private static final String RESOURCE = "https://mcp.example.com/mcp";

    private FakeServer server;
    private FakeIssuer issuer;

    @BeforeEach
    void start() {
        server = new FakeServer();
        issuer = new FakeIssuer(server, "acme", "RS256");
    }

    @AfterEach
    void stop() {
        server.close();
    }

    private static long now() {
        return Instant.now().getEpochSecond();
    }

    private Map<String, Object> accessClaims(Consumer<Map<String, Object>> change) {
        Map<String, Object> claims = new HashMap<>(Map.of("iss", issuer.issuer, "sub", "agent_agt_1", "aud", RESOURCE,
            "exp", now() + 600, "iat", now(), "jti", "j-1", "scope", "invoices:read invoices:refund", "is_agent", true,
            "client_id", "agt_1"));
        change.accept(claims);
        return claims;
    }

    private String accessToken(Consumer<Map<String, Object>> change) {
        return issuer.sign(Map.of("typ", "at+jwt"), accessClaims(change));
    }

    private AccessTokenVerifier verifier() {
        return AccessTokenVerifier.builder(RESOURCE).issuer(issuer.issuer).build();
    }

    // ── at+jwt ────────────────────────────────────────────────────────

    @Test
    void aValidTokenGivesItsClaimsThroughDiscovery() {
        AccessTokenClaims claims = verifier().verify(accessToken(c -> { }));
        assertThat(claims.subject()).isEqualTo("agent_agt_1");
        assertThat(claims.agent()).isTrue();
        assertThat(claims.scopes()).containsExactly("invoices:read", "invoices:refund");
        assertThat(claims.hasScope("invoices:read")).isTrue();
        assertThat(claims.callerAgent()).isEqualTo("agent_agt_1");
        assertThat(claims.dpopBound()).isFalse();
        // Discovery, then the key set from jwks_uri; cached afterwards.
        assertThat(server.requests()).extracting(FakeServer.Recorded::path)
            .containsExactly("/orgs/acme/api/v1/.well-known/openid-configuration", "/orgs/acme/api/v1/.well-known/jwks.json");
        verifier().verify(accessToken(c -> c.put("aud", List.of("https://other", RESOURCE))));
        AccessTokenVerifier shared = verifier();
        shared.verify(accessToken(c -> { }));
        server.reset();
        shared.verify(accessToken(c -> { }));
        assertThat(server.requests()).isEmpty();
    }

    @Test
    void theAuthorizationDetailsClaimIsExposedWithEveryMember() {
        List<Map<String, Object>> details = List.of(Map.of("type", "payment_initiation", "actions", List.of("initiate"),
            "instructedAmount", Map.of("currency", "EUR", "amount", "42.00"), "x-custom", true));
        AccessTokenClaims claims = verifier().verify(accessToken(c -> c.put("authorization_details", details)));
        assertThat(claims.authorizationDetails()).isEqualTo(details);
        assertThat(verifier().verify(accessToken(c -> { })).authorizationDetails()).isEmpty();
    }

    @Test
    void everyAccessTokenRuleRefuses() {
        AccessTokenVerifier verifier = verifier();
        Map<String, String> cases = new HashMap<>();
        cases.put("typ", issuer.sign(Map.of("typ", "JWT"), accessClaims(c -> { })));
        cases.put("issuer", accessToken(c -> c.put("iss", "https://evil.example.com/orgs/acme/api/v1")));
        cases.put("audience", accessToken(c -> c.put("aud", "https://other.example.com")));
        cases.put("expired", accessToken(c -> c.put("exp", now() - 120)));
        cases.put("not yet", accessToken(c -> c.put("nbf", now() + 600)));
        cases.put("no sub", accessToken(c -> c.remove("sub")));
        cases.put("test token", accessToken(c -> c.put("token_use", "test")));
        cases.put("unknown kid", SigningKey.generate("RS256", "other-kid").sign(Map.of("typ", "at+jwt"), accessClaims(c -> { })));
        cases.put("signature", SigningKey.generate("RS256", issuer.key.keyId()).sign(Map.of("typ", "at+jwt"), accessClaims(c -> { })));
        cases.put("alg", issuer.key.withAlgorithm("PS256").sign(Map.of("typ", "at+jwt"), accessClaims(c -> { })));
        cases.put("none", Jws.b64url("{\"alg\":\"none\",\"typ\":\"at+jwt\",\"kid\":\"k\"}".getBytes()) + "."
            + Jws.b64url(io.lumoauth.internal.Json.encode(accessClaims(c -> { }))) + ".AA");
        cases.forEach((name, token) -> assertThatThrownBy(() -> verifier.verify(token)).as(name)
            .isInstanceOf(TokenVerificationException.class).extracting("code").isEqualTo("invalid_token"));
    }

    @Test
    void onlyTheTwoNamesOfTheAccessTokenTypePass() {
        AccessTokenVerifier verifier = verifier();
        for (String typ : new String[] {"at+jwt", "application/at+jwt"}) {
            assertThat(verifier.verify(issuer.sign(Map.of("typ", typ), accessClaims(c -> { }))).subject()).as(typ).isEqualTo("agent_agt_1");
        }
        for (String typ : new String[] {"AT+JWT", "at+JWT", "application/AT+JWT", "application/jwt", "jwt", "at+jwt ", " at+jwt",
            "application/at+jwt; charset=utf-8", "txn_token+jwt", "dpop+jwt", ""}) {
            assertThatThrownBy(() -> verifier.verify(issuer.sign(Map.of("typ", typ), accessClaims(c -> { })))).as("typ '" + typ + "'")
                .isInstanceOf(TokenVerificationException.class);
        }
    }

    @Test
    void aDpopBoundTokenNeedsAProofOfItsKey() {
        DpopProofSigner dpop = DpopProofSigner.generate();
        String token = accessToken(c -> c.put("cnf", Map.of("jkt", dpop.thumbprint())));
        AccessTokenVerifier verifier = verifier();
        String proof = dpop.createProof("POST", RESOURCE, token, null);
        AccessTokenClaims claims = verifier.verifyRequest("POST", RESOURCE, "DPoP " + token, proof);
        assertThat(claims.dpopBound()).isTrue();
        assertThat(claims.jkt()).isEqualTo(dpop.thumbprint());

        // The same proof twice: a replay.
        assertThatThrownBy(() -> verifier.verifyRequest("POST", RESOURCE, "DPoP " + token, proof))
            .isInstanceOf(TokenVerificationException.class).hasMessageContaining("used before");
        // Bearer scheme, no proof, another key, another URL, another token's ath.
        assertThatThrownBy(() -> verifier.verifyRequest("POST", RESOURCE, "Bearer " + token, dpop.createProof("POST", RESOURCE, token, null)))
            .isInstanceOf(TokenVerificationException.class).hasMessageContaining("DPoP scheme");
        assertThatThrownBy(() -> verifier.verify(token)).isInstanceOf(TokenVerificationException.class)
            .extracting("code").isEqualTo("invalid_dpop_proof");
        DpopProofSigner other = DpopProofSigner.generate();
        assertThatThrownBy(() -> verifier.verifyRequest("POST", RESOURCE, "DPoP " + token, other.createProof("POST", RESOURCE, token, null)))
            .isInstanceOf(TokenVerificationException.class).hasMessageContaining("does not match the token's binding");
        assertThatThrownBy(() -> verifier.verifyRequest("POST", RESOURCE, "DPoP " + token,
            dpop.createProof("POST", "https://mcp.example.com/other", token, null))).hasMessageContaining("htu");
        assertThatThrownBy(() -> verifier.verifyRequest("GET", RESOURCE, "DPoP " + token, dpop.createProof("POST", RESOURCE, token, null)))
            .hasMessageContaining("htm");
        assertThatThrownBy(() -> verifier.verifyRequest("POST", RESOURCE, "DPoP " + token, dpop.createProof("POST", RESOURCE, "x", null)))
            .hasMessageContaining("ath");
        // The query does not count for htu.
        verifier.verifyRequest("POST", RESOURCE + "?session=1", "DPoP " + token, dpop.createProof("POST", RESOURCE, token, null));
        // An unbound token presented with the DPoP scheme, and requireDpop.
        String plain = accessToken(c -> { });
        assertThatThrownBy(() -> verifier.verifyRequest("POST", RESOURCE, "DPoP " + plain, dpop.createProof("POST", RESOURCE, plain, null)))
            .hasMessageContaining("not DPoP-bound");
        AccessTokenVerifier strict = AccessTokenVerifier.builder(RESOURCE).issuer(issuer.issuer)
            .keys(IssuerKeys.fixed(issuer.issuer, Jwks.of(issuer.key.publicJwk()))).requireDpop(true).build();
        assertThatThrownBy(() -> strict.verify(plain)).hasMessageContaining("not DPoP-bound");
    }

    @Test
    void theAgeOfAProofCanBeLimited() {
        DpopProofSigner dpop = DpopProofSigner.generate();
        String token = accessToken(c -> c.put("cnf", Map.of("jkt", dpop.thumbprint())));
        DpopProofSigner ninetySecondsAgo = DpopProofSigner.fromPem(dpop.privateKeyPem())
            .clock(java.time.Clock.offset(java.time.Clock.systemUTC(), java.time.Duration.ofSeconds(-90)));
        // The default accepts a proof of the last 60 seconds and refuses this one; the option allows up to 300.
        AccessTokenVerifier wide = AccessTokenVerifier.builder(RESOURCE).issuer(issuer.issuer)
            .dpopProofMaxAge(java.time.Duration.ofSeconds(300)).build();
        wide.verifyRequest("POST", RESOURCE, "DPoP " + token, ninetySecondsAgo.createProof("POST", RESOURCE, token, null));
        AccessTokenVerifier strict = verifier();
        assertThatThrownBy(() -> strict.verifyRequest("POST", RESOURCE, "DPoP " + token,
            ninetySecondsAgo.createProof("POST", RESOURCE, token, null))).hasMessageContaining("iat");
        strict.verifyRequest("POST", RESOURCE, "DPoP " + token, dpop.createProof("POST", RESOURCE, token, null));
        assertThatThrownBy(() -> AccessTokenVerifier.builder(RESOURCE).issuer(issuer.issuer).dpopProofMaxAge(java.time.Duration.ZERO).build())
            .isInstanceOf(io.lumoauth.errors.LumoAuthConfigException.class);
        // A longer time than LumoAuth's own 300 seconds is refused when the verifier is built.
        assertThatThrownBy(() -> AccessTokenVerifier.builder(RESOURCE).issuer(issuer.issuer)
            .dpopProofMaxAge(java.time.Duration.ofSeconds(301)).build())
            .isInstanceOf(io.lumoauth.errors.LumoAuthConfigException.class);
    }

    @Test
    void theReplayCacheIsBoundedAndNeverForgetsAValueEarly() {
        java.util.concurrent.atomic.AtomicLong millis = new java.util.concurrent.atomic.AtomicLong(1_000_000);
        java.time.Clock clock = new java.time.Clock() {
            @Override public java.time.ZoneId getZone() { return java.time.ZoneOffset.UTC; }
            @Override public java.time.Clock withZone(java.time.ZoneId zone) { return this; }
            @Override public Instant instant() { return Instant.ofEpochMilli(millis.get()); }
        };
        InMemoryDpopReplayCache cache = new InMemoryDpopReplayCache(clock, 3);
        assertThat(cache.add("a", 60)).isTrue();
        assertThat(cache.add("b", 60)).isTrue();
        assertThat(cache.add("c", 60)).isTrue();
        // Full: a new value is refused, and a value that was seen is still known.
        assertThat(cache.add("d", 60)).isFalse();
        assertThat(cache.add("a", 60)).isFalse();
        // After the values expire there is room again.
        millis.addAndGet(61_000);
        assertThat(cache.add("d", 60)).isTrue();
        assertThat(cache.add("a", 60)).isTrue();
        assertThatThrownBy(() -> new InMemoryDpopReplayCache(clock, 0)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void theIssuerOfACustomDomainIsTheBareDomain() {
        assertThat(AccessTokenVerifier.builder(RESOURCE).customDomain("Auth.Acme.com").build().issuer()).isEqualTo("https://auth.acme.com");
        assertThat(IssuerKeys.metadataBaseOf("https://auth.acme.com")).isEqualTo("https://auth.acme.com/api/v1");
        assertThat(IssuerKeys.metadataBaseOf("https://app.lumoauth.dev/orgs/acme-corp/api/v1"))
            .isEqualTo("https://app.lumoauth.dev/orgs/acme-corp/api/v1");
        assertThatThrownBy(() -> AccessTokenVerifier.builder(RESOURCE).customDomain("auth.acme.com")
            .issuer("https://app.lumoauth.dev/orgs/acme-corp/api/v1").build()).isInstanceOf(LumoAuthConfigException.class);
        assertThatThrownBy(() -> AccessTokenVerifier.builder(RESOURCE).build()).isInstanceOf(LumoAuthConfigException.class);
    }

    @Test
    void anUnknownKidRefetchesOnceAndThenWaits() {
        IssuerKeys keys = IssuerKeys.of(issuer.issuer);
        assertThat(keys.find(issuer.key.keyId())).isPresent();
        server.reset();
        assertThat(keys.find("rotated-key")).isEmpty();
        assertThat(keys.find("rotated-key-2")).isEmpty();
        // One refetch (discovery + key set), then none within 30 seconds.
        assertThat(server.requests()).hasSize(2);
    }

    // ── JIT tokens ────────────────────────────────────────────────────

    private Map<String, Object> jitClaims(Consumer<Map<String, Object>> change) {
        Map<String, Object> permissions = new HashMap<>(Map.of("agent_id", "agt_1", "task_id", "task_1", "jit_request_id", "jit_1",
            "authorization_details", List.of(Map.of("type", "invoice", "actions", List.of("refund"), "identifier", "INV-1001"))));
        Map<String, Object> claims = new HashMap<>(Map.of("iss", issuer.issuer, "aud", "acme", "sub", "user-1", "jit", true,
            "exp", now() + 300, "iat", now(), "permissions", permissions));
        change.accept(claims);
        return claims;
    }

    private String jit(Consumer<Map<String, Object>> change) {
        return issuer.sign(Map.of("typ", "JWT"), jitClaims(change));
    }

    private JitTokenVerifier jitVerifier() {
        return JitTokenVerifier.builder().issuer(issuer.issuer).build();
    }

    private static AccessTokenClaims caller(String sub, String actSub) {
        return new AccessTokenClaims("i", sub, List.of(RESOURCE), 0, 0, null, null, null, true,
            actSub == null ? null : Map.of("sub", actSub), null, Map.of());
    }

    @Test
    void aJitTokenOfTheCallerIsAccepted() {
        JitTokenVerifier verifier = jitVerifier();
        assertThat(verifier.orgId()).isEqualTo("acme");
        // Delegated: a user's approval in a call that the agent makes for that user.
        JitToken token = verifier.verify(jit(c -> { }), caller("user-1", "agent_agt_1"));
        assertThat(token.agentId()).isEqualTo("agt_1");
        assertThat(token.taskId()).isEqualTo("task_1");
        assertThat(token.requestId()).isEqualTo("jit_1");
        // The agent's own approval in its own call; typ in any case; aud as a list.
        verifier.verify(jit(c -> c.put("sub", "agent_agt_1")), caller("agent_agt_1", null));
        verifier.verify(issuer.sign(Map.of("typ", "jwt"), jitClaims(c -> c.put("aud", List.of("other", "acme")))));
        // Expected subject and agent instead of claims, in either agent form.
        verifier.verify(jit(c -> { }), "user-1", "agt_1", null);
        verifier.verify(jit(c -> { }), "user-1", "agent_agt_1", null);
    }

    @Test
    void everyJitRuleRefuses() {
        JitTokenVerifier verifier = jitVerifier();
        Map<String, String> cases = new HashMap<>();
        cases.put("typ at+jwt", issuer.sign(Map.of("typ", "at+jwt"), jitClaims(c -> { })));
        cases.put("no typ", issuer.sign(Map.of(), jitClaims(c -> { })));
        cases.put("EdDSA", SigningKey.generate("EdDSA", issuer.key.keyId()).sign(Map.of("typ", "JWT"), jitClaims(c -> { })));
        cases.put("issuer", jit(c -> c.put("iss", "https://evil/orgs/acme/api/v1")));
        cases.put("org", jit(c -> c.put("aud", "other-org")));
        cases.put("jit string", jit(c -> c.put("jit", "true")));
        cases.put("no jit", jit(c -> c.remove("jit")));
        cases.put("expired", jit(c -> c.put("exp", now() - 120)));
        cases.put("iat future", jit(c -> c.put("iat", now() + 600)));
        cases.put("nbf future", jit(c -> c.put("nbf", now() + 600)));
        cases.put("no sub", jit(c -> c.remove("sub")));
        cases.put("no permissions", jit(c -> c.remove("permissions")));
        cases.put("no agent", jit(c -> c.put("permissions", Map.of("authorization_details", List.of(Map.of("type", "x"))))));
        cases.put("no details", jit(c -> c.put("permissions", Map.of("agent_id", "agt_1", "authorization_details", List.of()))));
        cases.put("top-level details only", jit(c -> {
            c.put("permissions", Map.of("agent_id", "agt_1"));
            c.put("authorization_details", List.of(Map.of("type", "invoice")));
        }));
        cases.put("signature", SigningKey.generate("RS256", issuer.key.keyId()).sign(Map.of("typ", "JWT"), jitClaims(c -> { })));
        cases.forEach((name, token) -> assertThatThrownBy(() -> verifier.verify(token)).as(name)
            .isInstanceOf(TokenVerificationException.class).extracting("code").isEqualTo("invalid_jit_token"));
    }

    @Test
    void aJitTokenOfAnotherCallerIsRefused() {
        JitTokenVerifier verifier = jitVerifier();
        String delegated = jit(c -> { });
        String own = jit(c -> c.put("sub", "agent_agt_1"));
        Map<String, Runnable> cases = Map.of(
            "own approval in a delegated call", () -> verifier.verify(own, caller("user-1", "agent_agt_1")),
            "delegated approval in the agent's own call", () -> verifier.verify(delegated, caller("agent_agt_1", null)),
            "a user's own token", () -> verifier.verify(delegated, caller("user-1", null)),
            "another agent for the same user", () -> verifier.verify(delegated, caller("user-1", "agent_agt_2")),
            "another user", () -> verifier.verify(delegated, caller("user-2", "agent_agt_1")),
            "act of the approval names another agent", () -> verifier.verify(jit(c -> c.put("permissions", Map.of(
                "agent_id", "agt_1", "act", Map.of("sub", "agent_agt_2"),
                "authorization_details", List.of(Map.of("type", "invoice"))))), caller("user-1", "agent_agt_1")));
        cases.forEach((name, call) -> assertThatThrownBy(call::run).as(name)
            .isInstanceOf(TokenVerificationException.class).extracting("code").isEqualTo("jit_token_not_for_caller"));
    }

    @Test
    void requiredEntriesAreMatchedByTypeActionsLocationsAndIdentifier() {
        JitTokenVerifier verifier = jitVerifier();
        JitToken token = verifier.verify(jit(c -> { }));
        assertThat(token.covers(List.of(Map.of("type", "invoice", "actions", List.of("refund"), "identifier", "INV-1001")))).isTrue();
        assertThat(token.covers(List.of(Map.of("type", "invoice")))).isTrue();
        assertThat(token.missing(List.of(Map.of("type", "invoice", "identifier", "INV-1002")))).hasSize(1);
        assertThat(token.covers(List.of(Map.of("type", "invoice", "actions", List.of("refund", "void"))))).isFalse();
        assertThat(token.covers(List.of(Map.of("type", "payment")))).isFalse();
        JitToken wildcard = verifier.verify(jit(c -> c.put("permissions", Map.of("agent_id", "agt_1",
            "authorization_details", List.of(Map.of("type", "*", "actions", List.of("*"), "identifier", "*", "locations", List.of("*")))))));
        assertThat(wildcard.covers(List.of(Map.of("type", "invoice", "actions", List.of("refund"), "locations", List.of("eu"),
            "identifier", "INV-9")))).isTrue();
        assertThatThrownBy(() -> verifier.verify(jit(c -> { }), "user-1", "agt_1",
            List.of(Map.of("type", "invoice", "identifier", "INV-1002")))).hasMessageContaining("does not approve");
    }

    @Test
    void theOrganizationComesFromTheIssuerOrIsRequired() {
        assertThat(JitTokenVerifier.orgIdFromIssuer("https://app.lumoauth.dev/orgs/acme-corp/api/v1")).isEqualTo("acme-corp");
        assertThat(JitTokenVerifier.orgIdFromIssuer("https://auth.acme.com")).isNull();
        assertThatThrownBy(() -> JitTokenVerifier.builder().customDomain("auth.acme.com").build())
            .isInstanceOf(LumoAuthConfigException.class);
        assertThat(JitTokenVerifier.builder().customDomain("auth.acme.com").orgId("acme-corp").build().issuer())
            .isEqualTo("https://auth.acme.com");
    }
}
