package io.lumoauth;

import io.lumoauth.aauth.AAuthKeys;
import io.lumoauth.aauth.AAuthTokenResponse;
import io.lumoauth.aauth.IncomingRequest;
import io.lumoauth.aauth.Keypair;
import io.lumoauth.aauth.SignOptions;
import io.lumoauth.internal.HttpTransport;
import io.lumoauth.model.AgentRegistration;
import io.lumoauth.model.ApprovalResult;
import io.lumoauth.model.CodeExchangeRequest;
import io.lumoauth.model.McpToken;
import io.lumoauth.model.PoppyRequest;
import io.lumoauth.model.RefreshTokenRequest;
import io.lumoauth.model.RevokeRequest;
import io.lumoauth.model.TokenExchangeRequest;
import io.lumoauth.model.TokenResponse;
import io.lumoauth.web.AuthorizationCodeFlow;
import io.lumoauth.web.Pkce;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * A record prints every component in its generated {@code toString()}. The types that hold a
 * credential override it: a log line or an exception message that carries one of them shows each
 * secret as present or absent, and never its value.
 */
class SecretsNeverPrintTest {

    /** Every secret value of this test starts with this marker. */
    private static final String S = "SECRET-";

    private static void assertNoSecret(Object value) {
        assertThat(value.toString()).as(value.getClass().getSimpleName()).doesNotContain(S);
    }

    @Test
    void theTransportConfigurationPrintsNoCredential() {
        HttpTransport.Config config = new HttpTransport.Config("https://app.lumoauth.dev", "acme-corp", S + "api-key",
            () -> S + "bearer", Duration.ofSeconds(5), null, false,
            Map.of("Authorization", "Bearer " + S + "header", "X-Trace", S + "trace"), "agent/1", "auth.acme.com");
        String text = config.toString();
        assertThat(text).doesNotContain(S);
        // What is not a secret stays readable, and each credential says whether it is there.
        assertThat(text).contains("baseUrl=https://app.lumoauth.dev", "customDomain=auth.acme.com", "orgId=acme-corp",
            "apiKey=present", "tokenProvider=present", "timeout=PT5S", "[Authorization, X-Trace]");
        assertThat(new HttpTransport.Config("https://app.lumoauth.dev", null, null, null, null, null, false, null, null).toString())
            .contains("apiKey=absent", "tokenProvider=absent", "headers=[]");
    }

    @Test
    void theConfigurationForTheGeneratedClientPrintsNoCredential() {
        LumoAuth withKey = LumoAuth.builder().baseUrl("https://app.lumoauth.dev").orgId("acme-corp").customDomain(null)
            .apiKey(S + "api-key").build();
        assertThat(withKey.apiClientConfig().toString()).doesNotContain(S).contains("basePath=https://app.lumoauth.dev", "[X-API-Key]");
        LumoAuth withToken = LumoAuth.builder().baseUrl("https://app.lumoauth.dev").orgId("acme-corp").customDomain(null)
            .apiKey(null).accessToken(S + "bearer").build();
        assertThat(withToken.apiClientConfig().toString()).doesNotContain(S).contains("[Authorization]");
    }

    @Test
    void tokensAndClientSecretsNeverPrint() {
        TokenResponse tokens = new TokenResponse(S + "access", S + "refresh", S + "id", "Bearer", 3600, "openid", null);
        assertNoSecret(tokens);
        assertThat(tokens.toString()).contains("accessToken=present", "refreshToken=present", "idToken=present", "expiresIn=3600", "scope=openid");
        assertThat(new TokenResponse("A", null, "", "Bearer", 60, null, null).toString())
            .contains("accessToken=present", "refreshToken=absent", "idToken=absent");

        assertNoSecret(new McpToken(S + "access", "Bearer", 60, "read"));
        assertNoSecret(CodeExchangeRequest.of(S + "code", "https://app/cb", "cid").clientSecret(S + "client").codeVerifier(S + "verifier"));
        assertNoSecret(RefreshTokenRequest.of(S + "refresh", "cid", S + "client"));
        assertNoSecret(RevokeRequest.refreshToken(S + "refresh", "cid", S + "client"));
        assertNoSecret(TokenExchangeRequest.of(S + "subject").actorToken(S + "actor").audience("https://mcp.example.com/mcp"));
        assertNoSecret(new ApprovalResult("pending", S + "approval", "t1", null, "reason", null, null, null, null));
        assertNoSecret(new AgentRegistration("agt_1", "cid", "A", "active", null, Map.of("client_secret", S + "once", "agent_id", "agt_1")));
        assertThat(new AgentRegistration("agt_1", "cid", "A", "active", null, Map.of("client_secret", S + "once")).toString())
            .contains("agentId=agt_1", "[client_secret]");
    }

    @Test
    void signInStatePrintsNoSecret() {
        Pkce.Pair pkce = new Pkce.Pair(S + "verifier", "challenge");
        assertNoSecret(pkce);
        AuthorizationCodeFlow.PendingLogin login = new AuthorizationCodeFlow.PendingLogin(S + "state", S + "verifier",
            "https://app/cb", "/", "https://auth.acme.com/api/v1/oauth/authorize?state=" + S + "state&code_challenge=x");
        assertNoSecret(login);
        assertThat(login.toString()).contains("authorizationUrl=https://auth.acme.com/api/v1/oauth/authorize", "redirectUri=https://app/cb");
        assertNoSecret(new AuthorizationCodeFlow.SignedIn(null,
            new TokenResponse(S + "access", S + "refresh", S + "id", "Bearer", 3600, null, null), Instant.now()));
    }

    @Test
    void aauthKeysTokensAndRequestsPrintNoSecret() {
        Keypair keypair = AAuthKeys.generateKeypair("k1");
        String text = keypair.toString();
        assertThat(text).doesNotContain("PRIVATE KEY").contains("privateKeyPem=present", "PUBLIC KEY");
        for (String line : keypair.privateKeyPem().split("\n")) {
            if (!line.startsWith("-----") && !line.isBlank()) {
                assertThat(text).doesNotContain(line);
            }
        }
        assertNoSecret(new AAuthTokenResponse("auth", S + "auth", 900, "auth+jwt", S + "refresh", false, S + "request", null));
        assertNoSecret(SignOptions.body((S + "body").getBytes(StandardCharsets.UTF_8)).agentToken(S + "agent").authorization("Bearer " + S + "auth"));
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Authorization", "Bearer " + S + "auth");
        headers.put("Cookie", "sid=" + S + "cookie");
        IncomingRequest incoming = new IncomingRequest("POST", URI.create("https://api.example.com/v1/items"), headers,
            (S + "body").getBytes(StandardCharsets.UTF_8));
        assertNoSecret(incoming);
        assertThat(incoming.toString()).contains("method=POST", "https://api.example.com/v1/items", "bytes");
        assertNoSecret(PoppyRequest.of("GET", "https://shop.example.com/", Map.of("Authorization", "Bearer " + S + "access", "Poppy-Session", S + "jwt")));
    }

    @Test
    void theNewFlowsPrintNoSecret() {
        assertNoSecret(new io.lumoauth.model.DeviceAuthorization(S + "device", "WDJB-MJHT", "https://x", null, 600, 5, null));
        assertNoSecret(new io.lumoauth.model.BackchannelAuthorization(S + "arid", 120, 5));
        io.lumoauth.model.ClientAuthentication app = io.lumoauth.model.ClientAuthentication.secretBasic("app", S + "secret");
        assertNoSecret(io.lumoauth.model.BackchannelAuthorizationRequest.loginHint(app, S + "maya@acme.com"));
        assertNoSecret(io.lumoauth.model.TokenPollOptions.of(app));
        assertNoSecret(new io.lumoauth.model.ClientRegistration("lumo_1", S + "secret", 0, 1, S + "rat", "https://x", "n",
            null, null, null, "client_secret_basic", null, Map.of("client_secret", S + "secret")));
        assertNoSecret(new io.lumoauth.model.ConnectionToken(S + "vault", "Bearer", null, null));
        assertNoSecret(new io.lumoauth.model.WorkloadToken(S + "workload", "DPoP", 900, null, null));
        assertNoSecret(new io.lumoauth.model.AuthorizationResponse(S + "code", S + "state", "iss", null, null, Map.of()));
        assertNoSecret(new io.lumoauth.verify.IncomingDpop("GET", "https://x", S + "proof", "DPoP", null));
        io.lumoauth.model.ClientAuthentication attested = io.lumoauth.model.ClientAuthentication.attestation("app",
            () -> S + "attestation", io.lumoauth.jose.SigningKey.generate("ES256"));
        assertNoSecret(attested);
        assertNoSecret(new HttpTransport.Config("https://x", "o", null, null, null, null, false, null, null, null,
            io.lumoauth.jose.DpopProofSigner.generate()));
    }

    @Test
    void workloadGrantsPrintNoSecret() {
        io.lumoauth.model.WorkloadGrant grant = new io.lumoauth.model.WorkloadGrant(S + "grant", 300, "tickets:read",
            "https://auth.tickets.example");
        assertNoSecret(grant);
        assertThat(grant.toString()).contains("grant=present", "expiresIn=300", "scope=tickets:read", "audience=https://auth.tickets.example");
        assertNoSecret(io.lumoauth.model.WorkloadGrantRequest.of(S + "subject", "https://auth.tickets.example").scopes("tickets:read"));
        assertNoSecret(io.lumoauth.model.RedeemWorkloadGrantRequest.of(S + "grant", "https://tickets.example/mcp")
            .tokenEndpoint("https://auth.tickets.example/oauth/token"));
        assertNoSecret(io.lumoauth.model.RedeemWorkloadGrantRequest.of(grant, "https://tickets.example/mcp"));
        // A URL with user information is refused when it is used, and it is not printed either.
        assertNoSecret(io.lumoauth.model.RedeemWorkloadGrantRequest.of("g", "https://tickets.example/mcp")
            .tokenEndpoint("https://user:" + S + "password@auth.tickets.example/oauth/token"));
        assertThat(io.lumoauth.model.RedeemWorkloadGrantRequest.of("g", "https://tickets.example/mcp")
            .tokenEndpoint("https://auth.tickets.example/oauth/token").toString())
            .contains("assertion=present", "tokenEndpoint=https://auth.tickets.example/oauth/token");
    }

    @Test
    void recordsWithSecretsStillCompareByValue() {
        // Only toString changed: the components and equality are the generated ones.
        TokenResponse a = new TokenResponse("A", "R", null, "Bearer", 60, "s", null);
        assertThat(a).isEqualTo(new TokenResponse("A", "R", null, "Bearer", 60, "s", null));
        assertThat(a.accessToken()).isEqualTo("A");
        assertThat(List.of(a.toString())).allSatisfy(text -> assertThat(text).startsWith("TokenResponse["));
    }
}
