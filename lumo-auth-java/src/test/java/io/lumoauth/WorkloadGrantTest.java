package io.lumoauth;

import com.fasterxml.jackson.databind.JsonNode;
import io.lumoauth.errors.LumoAuthApiException;
import io.lumoauth.errors.LumoAuthAuthenticationException;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.jose.DpopProofSigner;
import io.lumoauth.jose.Jws;
import io.lumoauth.model.RedeemWorkloadGrantRequest;
import io.lumoauth.model.TokenResponse;
import io.lumoauth.model.WorkloadGrant;
import io.lumoauth.model.WorkloadGrantRequest;
import io.lumoauth.resources.AuthResource;
import io.lumoauth.support.ContractFiles;
import io.lumoauth.support.FakeServer;
import io.lumoauth.support.FakeServer.Reply;
import io.lumoauth.support.RecordingHttpClient;
import io.lumoauth.support.RecordingHttpClient.Sent;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Method;
import java.net.http.HttpClient;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Workload Authorization Grant (draft-carleton-workload-authz-grant-02). Two calls: an agent asks
 * LumoAuth for a grant that names it at another authorization server ({@code requestWorkloadGrant}),
 * and a grant is presented at a token endpoint for an access token ({@code redeemWorkloadGrant}).
 *
 * <p>The vector tests run {@code sdk-contract/vectors/workload-grant.json} through the SDK. They are
 * skipped when the contract is not checked out next to {@code sdk-java} ({@code LUMO_SDK_CONTRACT}
 * overrides). The behaviour tests below them need no contract. Most tests use an HTTP client that
 * records the request and sends nothing, so they see the exact URL; the redirect test uses a local
 * server.
 */
class WorkloadGrantTest {

    private static final String BASE = "https://app.lumoauth.dev";
    private static final String ORG = "acme-corp";
    private static final String TOKEN_URL = BASE + "/orgs/" + ORG + "/api/v1/oauth/token";
    private static final String AUDIENCE = "https://auth.tickets.example";
    private static final String RESOURCE = "https://tickets.example/mcp";
    private static final String ELSEWHERE = "https://auth.tickets.example/oauth/token";
    private static final String WAG = "urn:ietf:params:oauth:token-type:wag";
    private static final String GRANT = "GRANT.JWT.VALUE";
    private static final Map<String, Object> GRANT_ANSWER = ordered(
        "access_token", GRANT, "issued_token_type", WAG, "token_type", "N_A", "expires_in", 300,
        "scope", "tickets:read tickets:write");
    private static final Map<String, Object> TOKEN_ANSWER = ordered(
        "access_token", "at-resource", "token_type", "Bearer", "expires_in", 900, "scope", "tickets:read");
    private static final Map<String, Object> DPOP_TOKEN_ANSWER = ordered(
        "access_token", "at-resource", "token_type", "DPoP", "expires_in", 900, "scope", "tickets:read");

    private final RecordingHttpClient http = new RecordingHttpClient();

    private static Map<String, Object> ordered(Object... pairs) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            out.put((String) pairs[i], pairs[i + 1]);
        }
        return out;
    }

    /** An API key is configured, and neither call may send it. */
    private LumoAuth client() {
        return client(null);
    }

    private LumoAuth client(DpopProofSigner dpop) {
        return LumoAuth.builder().baseUrl(BASE).orgId(ORG).customDomain(null).apiKey("lmk_secret").dpop(dpop)
            .httpClient(http).build();
    }

    private LumoAgent.Builder agent() {
        return LumoAgent.builder().baseUrl(BASE).orgId(ORG).clientId("agt_client").clientSecret("agt_secret").httpClient(http);
    }

    private static Reply signedIn(String tokenType) {
        return Reply.json(ordered("access_token", "at-1", "token_type", tokenType, "expires_in", 3600));
    }

    private static void assertNoCredentials(Sent sent) {
        assertThat(sent.headers()).doesNotContainKeys("Authorization", "X-API-Key");
        assertThat(sent.form()).doesNotContainKeys("client_id", "client_secret", "client_assertion", "client_assertion_type");
    }

    private static Map<String, Object> proofClaims(Sent sent) {
        return Jws.decode(sent.header("DPoP")).claims();
    }

    // ── The contract ──────────────────────────────────────────────────

    private static JsonNode vector() {
        assumeTrue(ContractFiles.dir().isPresent(), "sdk-contract not found (set LUMO_SDK_CONTRACT)");
        return ContractFiles.load("vectors/workload-grant.json");
    }

    private static Map<String, String> strings(JsonNode object) {
        Map<String, String> out = new TreeMap<>();
        object.properties().forEach(member -> out.put(member.getKey(), member.getValue().asText()));
        return out;
    }

    private static String text(JsonNode node) {
        return node == null || node.isNull() ? null : node.asText();
    }

    private static List<String> scopes(JsonNode input) {
        if (!input.has("scopes")) {
            return null;
        }
        List<String> out = new ArrayList<>();
        input.get("scopes").forEach(scope -> out.add(scope.asText()));
        return out;
    }

    private static void assertTokenAnswer(TokenResponse token, JsonNode answer) {
        assertThat(token.accessToken()).isEqualTo(answer.get("access_token").asText());
        assertThat(token.tokenType()).isEqualTo(answer.get("token_type").asText());
        assertThat(token.expiresIn()).isEqualTo(answer.get("expires_in").intValue());
        assertThat(token.scope()).isEqualTo(text(answer.get("scope")));
        assertThat(token.refreshTokenOpt()).as("there is never a refresh token").isEmpty();
    }

    @Test
    void constantsMatchTheContract() throws Exception {
        JsonNode constants = vector().get("constants");
        assertThat(constants.properties()).hasSize(4);
        for (Map.Entry<String, JsonNode> constant : constants.properties()) {
            // "AuthResource.WORKLOAD_GRANT_TOKEN_TYPE"
            String[] name = constant.getValue().get("names").get("java").asText().split("\\.");
            assertThat(name[0]).as(constant.getKey()).isEqualTo(AuthResource.class.getSimpleName());
            assertThat(AuthResource.class.getField(name[1]).get(null)).as("%s: %s", constant.getKey(), name[1])
                .isEqualTo(constant.getValue().get("value").asText());
        }
    }

    @Test
    void theCallsHaveTheNamesOfTheContract() {
        JsonNode methods = vector().get("methods");
        for (String call : List.of("request", "redeem")) {
            // "auth().requestWorkloadGrant" and "LumoAgent.requestWorkloadGrant"
            String onAuth = methods.get(call).get("auth").get("java").asText();
            String onAgent = methods.get(call).get("agent").get("java").asText();
            assertThat(onAuth).startsWith("auth().");
            assertThat(onAgent).startsWith(LumoAgent.class.getSimpleName() + ".");
            assertThat(AuthResource.class.getMethods()).extracting(Method::getName).contains(onAuth.substring("auth().".length()));
            assertThat(LumoAgent.class.getMethods()).extracting(Method::getName).contains(onAgent.substring(onAgent.indexOf('.') + 1));
        }
    }

    @Test
    void theCapabilityIsClaimed() {
        vector();
        List<String> capabilities = new ArrayList<>();
        ContractFiles.load("features.json").get("sdks").get("java").get("capabilities").forEach(c -> capabilities.add(c.asText()));
        assertThat(capabilities).contains("workload_authorization_grant");
    }

    @Test
    void theGrantTokenTypeIsNoSubjectOrActorTokenType() {
        vector();
        List<String> types = new ArrayList<>();
        ContractFiles.load("token-types.json").findValues("urn").forEach(urn -> types.add(urn.asText()));
        assertThat(types).isNotEmpty().doesNotContain(AuthResource.WORKLOAD_GRANT_TOKEN_TYPE);
        // No route of its own either: both calls go to the token endpoint.
        assertThat(Routes.names()).noneMatch(route -> route.contains("workload") || route.contains("wag"));
    }

    @Test
    void requestSendsTheFormOfTheContract() {
        JsonNode cases = vector().get("cases");
        for (String name : List.of("request", "request_with_scopes")) {
            JsonNode spec = cases.get(name);
            JsonNode input = spec.get("input");
            http.queue(Reply.json(spec.get("answer").toString()));

            WorkloadGrant grant = client().auth().requestWorkloadGrant(
                input.get("subject_token").asText(), input.get("audience").asText(), scopes(input));

            Sent sent = http.last();
            assertThat(sent.method()).as(name).isEqualTo("POST");
            assertThat(sent.url()).as(name).isEqualTo(TOKEN_URL);
            assertThat(sent.form()).as(name).isEqualTo(strings(spec.get("form")));
            assertNoCredentials(sent);
            JsonNode result = spec.get("result");
            assertThat(grant.grant()).as(name).isEqualTo(result.get("grant").asText());
            assertThat(grant.expiresIn()).as(name).isEqualTo(result.get("expires_in").intValue());
            assertThat(grant.scope()).as(name).isEqualTo(text(result.get("scope")));
            assertThat(grant.audience()).as(name).isEqualTo(result.get("audience").asText());
        }
        assertThat(http.requests()).hasSize(2);
    }

    @Test
    void anAnswerThatIsNotAGrantIsNeverReturnedAsOne() {
        JsonNode refused = vector().get("refused_answers_of_request");
        assertThat(refused).isNotEmpty();
        for (JsonNode entry : refused) {
            http.queue(Reply.json(entry.get("answer").toString()));
            assertThatThrownBy(() -> client().auth().requestWorkloadGrant("AGENT_ACCESS_TOKEN", AUDIENCE))
                .as(entry.get("why").asText()).isInstanceOf(LumoAuthValidationException.class)
                .hasMessageNotContaining("X.Y.Z");
        }
        assertThat(http.requests()).hasSize(refused.size());
    }

    @Test
    void redeemSendsTheFormOfTheContract() {
        JsonNode spec = vector().get("cases").get("redeem");
        http.queue(Reply.json(spec.get("answer").toString()));

        TokenResponse token = client().auth().redeemWorkloadGrant(
            spec.get("input").get("assertion").asText(), spec.get("input").get("resource").asText());

        Sent sent = http.only();
        assertThat(sent.method()).isEqualTo("POST");
        assertThat(sent.url()).isEqualTo(TOKEN_URL);
        assertThat(sent.form()).isEqualTo(strings(spec.get("form")));
        assertNoCredentials(sent);
        assertTokenAnswer(token, spec.get("answer"));
    }

    @Test
    void redeemAtAnotherAuthorizationServer() {
        JsonNode spec = vector().get("cases").get("redeem_elsewhere");
        JsonNode input = spec.get("input");
        http.queue(Reply.json(spec.get("answer").toString()));

        TokenResponse token = client().auth().redeemWorkloadGrant(RedeemWorkloadGrantRequest
            .of(input.get("assertion").asText(), input.get("resource").asText())
            .scopes(scopes(input)).tokenEndpoint(input.get("token_endpoint").asText()));

        Sent sent = http.only();
        assertThat(sent.method()).isEqualTo("POST");
        assertThat(sent.url()).isEqualTo(spec.get("url").asText());
        assertThat(sent.form()).isEqualTo(strings(spec.get("form")));
        assertNoCredentials(sent);
        assertTokenAnswer(token, spec.get("answer"));
    }

    @Test
    void tokenEndpointsOfTheContract() {
        JsonNode endpoints = vector().get("token_endpoints");
        assertThat(endpoints.get("accepted")).isNotEmpty();
        for (JsonNode url : endpoints.get("accepted")) {
            http.queue(Reply.json(TOKEN_ANSWER));
            client().auth().redeemWorkloadGrant(RedeemWorkloadGrantRequest.of(GRANT, RESOURCE).tokenEndpoint(url.asText()));
            assertThat(http.last().url()).isEqualTo(url.asText());
        }
        int sent = http.requests().size();
        assertThat(endpoints.get("refused")).isNotEmpty();
        for (JsonNode url : endpoints.get("refused")) {
            assertThatThrownBy(() -> client().auth().redeemWorkloadGrant(
                RedeemWorkloadGrantRequest.of(GRANT, RESOURCE).tokenEndpoint(url.asText())))
                .as("tokenEndpoint(\"%s\")", url.asText()).isInstanceOf(LumoAuthValidationException.class)
                .hasMessageContaining("tokenEndpoint").hasMessageNotContaining(GRANT).hasMessageNotContaining("secret");
        }
        assertThat(http.requests()).as("a refused URL is never requested").hasSize(sent);
    }

    // ── Request ───────────────────────────────────────────────────────

    @Test
    void requestReturnsTheGrant() {
        http.queue(Reply.json(GRANT_ANSWER));

        WorkloadGrant grant = client().auth().requestWorkloadGrant("agent-token", AUDIENCE);

        assertThat(grant).isEqualTo(new WorkloadGrant(GRANT, 300, "tickets:read tickets:write", AUDIENCE));
        assertThat(grant.scopes()).containsExactly("tickets:read", "tickets:write");
        assertThat(http.only().form()).isEqualTo(Map.of(
            "grant_type", "urn:ietf:params:oauth:grant-type:token-exchange",
            "requested_token_type", WAG,
            "audience", AUDIENCE,
            "subject_token", "agent-token",
            "subject_token_type", "urn:ietf:params:oauth:token-type:access_token"));
        assertThat(grant.toString()).as("a grant is a credential: not in a log line").doesNotContain(GRANT)
            .contains("grant=present", "expiresIn=300", "audience=" + AUDIENCE);
    }

    @Test
    void requestKeepsTheScopesInTheCallersOrder() {
        http.queue(Reply.json(GRANT_ANSWER), Reply.json(GRANT_ANSWER), Reply.json(GRANT_ANSWER), Reply.json(GRANT_ANSWER),
            Reply.json(GRANT_ANSWER));
        AuthResource auth = client().auth();

        auth.requestWorkloadGrant("agent-token", AUDIENCE, List.of("b", "a"));
        assertThat(http.last().form()).containsEntry("scope", "b a");
        auth.requestWorkloadGrant(WorkloadGrantRequest.of("agent-token", AUDIENCE).scopes("a b"));
        assertThat(http.last().form()).containsEntry("scope", "a b");
        auth.requestWorkloadGrant(WorkloadGrantRequest.of("agent-token", AUDIENCE).scopes("c", "a", "b"));
        assertThat(http.last().form()).containsEntry("scope", "c a b");
        auth.requestWorkloadGrant("agent-token", AUDIENCE, List.of());
        assertThat(http.last().form()).doesNotContainKey("scope");
        auth.requestWorkloadGrant("agent-token", AUDIENCE, Arrays.asList("", null));
        assertThat(http.last().form()).doesNotContainKey("scope");
    }

    @Test
    void theAudienceIsSentAsGiven() {
        http.queue(Reply.json(GRANT_ANSWER));

        WorkloadGrant grant = client().auth().requestWorkloadGrant("agent-token", "https://Auth.Tickets.example/");

        assertThat(http.only().form()).containsEntry("audience", "https://Auth.Tickets.example/");
        assertThat(grant.audience()).isEqualTo("https://Auth.Tickets.example/");
    }

    @Test
    void requestNeedsATokenAndAnAudience() {
        AuthResource auth = client().auth();
        assertThatThrownBy(() -> auth.requestWorkloadGrant("", AUDIENCE)).isInstanceOf(LumoAuthValidationException.class);
        assertThatThrownBy(() -> auth.requestWorkloadGrant(null, AUDIENCE)).isInstanceOf(LumoAuthValidationException.class);
        assertThatThrownBy(() -> auth.requestWorkloadGrant("agent-token", "")).isInstanceOf(LumoAuthValidationException.class);
        assertThatThrownBy(() -> auth.requestWorkloadGrant("agent-token", (String) null)).isInstanceOf(LumoAuthValidationException.class);
        assertThatThrownBy(() -> auth.requestWorkloadGrant((WorkloadGrantRequest) null)).isInstanceOf(LumoAuthValidationException.class);
        assertThat(http.requests()).isEmpty();
    }

    @Test
    void aRefusalReachesTheCallerUnchanged() {
        http.queue(Reply.json(400, Map.of("error", "invalid_target", "error_description",
            "This agent gets no Workload Authorization Grant for this authorization server.")));

        assertThatThrownBy(() -> client().auth().requestWorkloadGrant("agent-token", AUDIENCE))
            .isInstanceOfSatisfying(LumoAuthApiException.class, e -> {
                assertThat(e.code()).isEqualTo("invalid_target");
                assertThat(e.statusCode()).isEqualTo(400);
                assertThat(e.getMessage()).contains("this authorization server").doesNotContain("agent-token");
            });
        assertThat(http.requests()).hasSize(1);
    }

    @Test
    void requestWithDpopSendsAProofWithoutAthAndRetriesOnANonce() {
        DpopProofSigner signer = DpopProofSigner.generate();
        http.queue(Reply.json(400, Map.of("error", "use_dpop_nonce")).header("DPoP-Nonce", "n-1"), Reply.json(GRANT_ANSWER));

        WorkloadGrant grant = client(signer).auth().requestWorkloadGrant("agent-token", AUDIENCE);

        assertThat(grant.grant()).isEqualTo(GRANT);
        assertThat(http.requests()).hasSize(2);
        Map<String, Object> first = proofClaims(http.requests().get(0));
        Map<String, Object> second = proofClaims(http.requests().get(1));
        assertThat(first).containsEntry("htu", TOKEN_URL).containsEntry("htm", "POST").doesNotContainKeys("ath", "nonce");
        assertThat(second).containsEntry("nonce", "n-1").doesNotContainKey("ath");
        assertNoCredentials(http.requests().get(1));
    }

    @Test
    void requestCanGoWithoutAProofForATokenThatIsNotBound() {
        http.queue(Reply.json(GRANT_ANSWER));

        client(DpopProofSigner.generate()).auth().requestWorkloadGrant(
            WorkloadGrantRequest.of("agent-token", AUDIENCE).withoutDpopProof());

        assertThat(http.only().headers()).doesNotContainKey("DPoP");
    }

    // ── Redeem ────────────────────────────────────────────────────────

    @Test
    void redeemTakesTheGrantObject() {
        http.queue(Reply.json(TOKEN_ANSWER));

        TokenResponse token = client().auth().redeemWorkloadGrant(new WorkloadGrant(GRANT, 300, null, AUDIENCE), RESOURCE);

        assertThat(token.accessToken()).isEqualTo("at-resource");
        assertThat(http.only().form()).isEqualTo(Map.of(
            "grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion", GRANT,
            "resource", RESOURCE));
    }

    @Test
    void redeemNeedsAGrantAndOneResource() {
        AuthResource auth = client().auth();
        assertThatThrownBy(() -> auth.redeemWorkloadGrant("", RESOURCE)).isInstanceOf(LumoAuthValidationException.class);
        assertThatThrownBy(() -> auth.redeemWorkloadGrant((String) null, RESOURCE)).isInstanceOf(LumoAuthValidationException.class);
        assertThatThrownBy(() -> auth.redeemWorkloadGrant((WorkloadGrant) null, RESOURCE)).isInstanceOf(LumoAuthValidationException.class);
        assertThatThrownBy(() -> auth.redeemWorkloadGrant(new WorkloadGrant("", null, null, AUDIENCE), RESOURCE))
            .isInstanceOf(LumoAuthValidationException.class);
        assertThatThrownBy(() -> auth.redeemWorkloadGrant(GRANT, "")).isInstanceOf(LumoAuthValidationException.class)
            .hasMessageNotContaining(GRANT);
        assertThatThrownBy(() -> auth.redeemWorkloadGrant(GRANT, null)).isInstanceOf(LumoAuthValidationException.class);
        assertThatThrownBy(() -> auth.redeemWorkloadGrant((RedeemWorkloadGrantRequest) null)).isInstanceOf(LumoAuthValidationException.class);
        assertThat(http.requests()).isEmpty();
    }

    @Test
    void redeemIsNotRetriedAfterARefusal() {
        http.queue(Reply.json(400, Map.of("error", "invalid_grant", "error_description", "The assertion was already used.")));

        assertThatThrownBy(() -> client().auth().redeemWorkloadGrant(GRANT, RESOURCE))
            .isInstanceOfSatisfying(LumoAuthApiException.class, e -> {
                assertThat(e.code()).isEqualTo("invalid_grant");
                assertThat(e.toString()).doesNotContain(GRANT);
            });
        assertThat(http.requests()).hasSize(1);
    }

    @Test
    void redeemWithDpopSignsForTheEndpointItPostsTo() {
        DpopProofSigner signer = DpopProofSigner.generate();
        http.queue(Reply.json(400, Map.of("error", "use_dpop_nonce")).header("DPoP-Nonce", "n-1"), Reply.json(DPOP_TOKEN_ANSWER));

        TokenResponse token = client(signer).auth().redeemWorkloadGrant(
            RedeemWorkloadGrantRequest.of(GRANT, RESOURCE).tokenEndpoint(ELSEWHERE));

        assertThat(token.tokenType()).isEqualTo("DPoP");
        assertThat(http.requests()).hasSize(2);
        assertThat(proofClaims(http.requests().get(0))).containsEntry("htu", ELSEWHERE).containsEntry("htm", "POST")
            .doesNotContainKey("ath");
        assertThat(proofClaims(http.requests().get(1))).containsEntry("nonce", "n-1").containsEntry("htu", ELSEWHERE);
        // The same grant on the retry: the server does not spend it on a nonce challenge.
        assertThat(http.requests()).allSatisfy(sent -> {
            assertThat(sent.url()).isEqualTo(ELSEWHERE);
            assertThat(sent.form()).containsEntry("assertion", GRANT);
            assertNoCredentials(sent);
        });
    }

    @Test
    void theProofOfAnEndpointWithAQueryNamesTheUrlWithoutIt() {
        http.queue(Reply.json(DPOP_TOKEN_ANSWER));

        client(DpopProofSigner.generate()).auth().redeemWorkloadGrant(
            RedeemWorkloadGrantRequest.of(GRANT, RESOURCE).tokenEndpoint("https://auth.tickets.example:8443/token?tenant=7"));

        assertThat(http.only().url()).isEqualTo("https://auth.tickets.example:8443/token?tenant=7");
        assertThat(proofClaims(http.only())).containsEntry("htu", "https://auth.tickets.example:8443/token");
    }

    @Test
    void redeemOnACustomDomainUsesItsTokenEndpoint() {
        http.queue(Reply.json(TOKEN_ANSWER));

        LumoAuth.builder().baseUrl(null).orgId(null).customDomain("auth.acme.com").apiKey(null).withoutCredential()
            .httpClient(http).build().auth().redeemWorkloadGrant(GRANT, RESOURCE);

        assertThat(http.only().url()).isEqualTo("https://auth.acme.com/api/v1/oauth/token");
    }

    @Test
    void noCredentialOfTheClientGoesWithEitherCall() {
        // Every way this client can hold a credential: an API key, a bearer token, and headers of its own.
        LumoAuth lumo = LumoAuth.builder().baseUrl(BASE).orgId(ORG).customDomain(null).apiKey("lmk_secret")
            .clientId("app").clientSecret("app-secret").accessToken("bearer-secret")
            .header("authorization", "Bearer configured").header("x-api-key", "configured").header("X-Trace", "t-1")
            .httpClient(http).build();
        http.queue(Reply.json(GRANT_ANSWER), Reply.json(TOKEN_ANSWER), Reply.json(TOKEN_ANSWER));

        lumo.auth().requestWorkloadGrant("agent-token", AUDIENCE);
        lumo.auth().redeemWorkloadGrant(GRANT, RESOURCE);
        lumo.auth().redeemWorkloadGrant(RedeemWorkloadGrantRequest.of(GRANT, RESOURCE).tokenEndpoint(ELSEWHERE));

        assertThat(http.requests()).hasSize(3).allSatisfy(sent -> {
            assertNoCredentials(sent);
            assertThat(sent.headers().toString() + sent.body()).doesNotContain("lmk_secret", "bearer-secret", "configured", "app-secret");
        });
        // The client's other headers stay with LumoAuth: another authorization server gets none of them.
        assertThat(http.requests().get(0).header("X-Trace")).isEqualTo("t-1");
        assertThat(http.requests().get(1).header("X-Trace")).isEqualTo("t-1");
        assertThat(http.requests().get(2).headers()).doesNotContainKey("X-Trace");
        assertThat(http.requests().get(2).url()).isEqualTo(ELSEWHERE);
    }

    @Test
    void aTokenEndpointThatIsNotWrittenStrictlyIsRefused() {
        // The URL is refused as it is given: the SDK does not trim it, drop the user information or
        // rewrite the scheme. A grant then never goes to an address that the caller did not name.
        List<String> refused = List.of(
            "HTTPS://auth.tickets.example/oauth/token",
            "Https://auth.tickets.example/oauth/token",
            "Http://localhost:8000/token",
            "HTTP://127.0.0.1:8000/token",
            "https://user:secret@auth.tickets.example/oauth/token",
            "https://user@auth.tickets.example/oauth/token",
            "https://@auth.tickets.example/oauth/token",
            " https://auth.tickets.example/oauth/token",
            "https://auth.tickets.example/oauth/token ",
            "https://auth.tickets.example/oauth/ token",
            "https://auth.tickets.example/oauth/token\n",
            "\thttps://auth.tickets.example/oauth/token",
            "https://auth.tickets.example/oauth/token\r\nX-Injected: 1",
            "https://auth.tickets.example/oauth/token\u0000",
            "https://auth.tickets.example/oauth/token\u007F");
        for (String url : refused) {
            assertThatThrownBy(() -> client().auth().redeemWorkloadGrant(
                RedeemWorkloadGrantRequest.of(GRANT, RESOURCE).tokenEndpoint(url)))
                .as("tokenEndpoint(\"%s\")", url).isInstanceOf(LumoAuthValidationException.class)
                .hasMessageContaining("tokenEndpoint").hasMessageNotContaining("secret").hasMessageNotContaining(GRANT);
        }
        assertThat(http.requests()).isEmpty();
    }

    @Test
    void anAnswerWithoutAnAccessTokenIsNotAToken() {
        http.queue(Reply.json(Map.of("token_type", "Bearer", "expires_in", 900)));

        assertThatThrownBy(() -> client().auth().redeemWorkloadGrant(GRANT, RESOURCE))
            .isInstanceOf(LumoAuthValidationException.class).hasMessageNotContaining(GRANT);
        assertThat(http.requests()).hasSize(1);
    }

    @Test
    void aRedirectOfANamedTokenEndpointIsNotFollowed() {
        // The caller's own HTTP client follows redirects. A 307 would send the grant on to another address.
        HttpClient following = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.ALWAYS).build();
        try (FakeServer server = new FakeServer()) {
            server.on("/as/token", Reply.empty(307).header("Location", server.url() + "/other/token"));
            server.on("/other/token", Reply.json(TOKEN_ANSWER));
            server.on("/moved", Reply.empty(307).header("Location", server.url() + "/here"));
            server.on("/here", Reply.json(Map.of("ok", true)));
            LumoAuth lumo = LumoAuth.builder().baseUrl(server.url()).orgId(ORG).customDomain(null).apiKey("lmk_secret")
                .httpClient(following).build();

            assertThatThrownBy(() -> lumo.auth().redeemWorkloadGrant(
                RedeemWorkloadGrantRequest.of(GRANT, RESOURCE).tokenEndpoint(server.url() + "/as/token")))
                .isInstanceOfSatisfying(LumoAuthApiException.class, e -> {
                    assertThat(e.statusCode()).isEqualTo(307);
                    assertThat(e.toString()).doesNotContain(GRANT);
                });
            assertThat(server.requests()).extracting(FakeServer.Recorded::path).containsExactly("/as/token");
            assertThat(server.only().form()).containsEntry("assertion", GRANT);
            assertThat(server.only().headers()).doesNotContainKeys("Authorization", "X-API-Key");

            // The client's other calls keep the redirect policy that the caller chose.
            assertThat(lumo.requestNode("GET", "/moved", null).get("ok").asBoolean()).isTrue();
            assertThat(server.requests()).extracting(FakeServer.Recorded::path).containsExactly("/as/token", "/moved", "/here");
        }
    }

    // ── The agent client ──────────────────────────────────────────────

    @Test
    void theAgentSignsInAndRequestsAGrantWithItsOwnToken() {
        http.queue(signedIn("Bearer"), Reply.json(GRANT_ANSWER));

        WorkloadGrant grant = agent().build().requestWorkloadGrant(AUDIENCE, List.of("tickets:read"));

        assertThat(grant.grant()).isEqualTo(GRANT);
        assertThat(grant.audience()).isEqualTo(AUDIENCE);
        assertThat(http.requests()).hasSize(2);
        assertThat(http.requests().get(0).form()).containsEntry("grant_type", "client_credentials");
        Sent sent = http.last();
        assertThat(sent.method()).isEqualTo("POST");
        assertThat(sent.url()).isEqualTo(TOKEN_URL);
        assertThat(sent.form()).isEqualTo(Map.of(
            "grant_type", "urn:ietf:params:oauth:grant-type:token-exchange",
            "requested_token_type", WAG,
            "audience", AUDIENCE,
            "subject_token", "at-1",
            "subject_token_type", "urn:ietf:params:oauth:token-type:access_token",
            "scope", "tickets:read"));
        assertNoCredentials(sent);
        assertThat(sent.headers()).doesNotContainKey("DPoP");
    }

    @Test
    void theAgentReusesTheTokenItHolds() {
        http.queue(signedIn("Bearer"), Reply.json(GRANT_ANSWER), Reply.json(GRANT_ANSWER));
        LumoAgent agent = agent().build();

        agent.requestWorkloadGrant(AUDIENCE);
        agent.requestWorkloadGrant(AUDIENCE);

        assertThat(http.requests()).as("one sign-in, then one request per grant (a grant is never cached)").hasSize(3);
        assertThat(http.requests().get(1).form()).isEqualTo(http.requests().get(2).form()).doesNotContainKey("scope");
    }

    @Test
    void theAgentCannotRequestAGrantWhenItCannotSignIn() {
        http.queue(Reply.json(401, Map.of("error", "invalid_client")));

        assertThatThrownBy(() -> agent().build().requestWorkloadGrant(AUDIENCE))
            .isInstanceOf(LumoAuthAuthenticationException.class);
        assertThat(http.requests()).hasSize(1);
    }

    @Test
    void theAgentNeedsAnAudience() {
        LumoAgent agent = agent().build();
        assertThatThrownBy(() -> agent.requestWorkloadGrant("")).isInstanceOf(LumoAuthValidationException.class);
        assertThatThrownBy(() -> agent.requestWorkloadGrant(null)).isInstanceOf(LumoAuthValidationException.class);
        assertThat(http.requests()).as("not even a sign-in").isEmpty();
    }

    @Test
    void aDpopAgentProvesItsKeyOnBothCalls() {
        DpopProofSigner signer = DpopProofSigner.generate();
        LumoAgent agent = agent().dpop(signer).build();
        http.queue(signedIn("DPoP"), Reply.json(GRANT_ANSWER), Reply.json(DPOP_TOKEN_ANSWER));

        WorkloadGrant grant = agent.requestWorkloadGrant(AUDIENCE);
        TokenResponse token = agent.redeemWorkloadGrant(RedeemWorkloadGrantRequest.of(grant, RESOURCE).tokenEndpoint(ELSEWHERE));

        Sent request = http.requests().get(1);
        Sent redeem = http.requests().get(2);
        assertThat(proofClaims(request)).containsEntry("htu", TOKEN_URL).doesNotContainKey("ath");
        assertThat(proofClaims(redeem)).containsEntry("htu", ELSEWHERE).doesNotContainKey("ath");
        assertThat(Jws.decode(request.header("DPoP")).header().get("jwk")).isEqualTo(signer.jwk().toMap())
            .isEqualTo(Jws.decode(redeem.header("DPoP")).header().get("jwk"));
        assertNoCredentials(request);
        assertNoCredentials(redeem);
        assertThat(redeem.url()).isEqualTo(ELSEWHERE);
        assertThat(redeem.form()).containsEntry("assertion", GRANT);
        assertThat(token.tokenType()).isEqualTo("DPoP");
        assertThat(http.requests()).hasSize(3);
    }

    @Test
    void anAgentWithABearerTokenSendsNoProofWithTheRequest() {
        // The agent has a key, but the server answered Bearer: the token is not bound.
        LumoAgent agent = agent().dpop(DpopProofSigner.generate()).build();
        http.queue(signedIn("Bearer"), Reply.json(GRANT_ANSWER));

        agent.requestWorkloadGrant(AUDIENCE);

        assertThat(http.last().form()).containsEntry("requested_token_type", WAG);
        assertThat(http.last().headers()).doesNotContainKey("DPoP");
    }

    @Test
    void theAgentRedeemsAtItsOwnOrganizationByDefault() {
        http.queue(Reply.json(TOKEN_ANSWER));
        LumoAgent agent = agent().build();

        TokenResponse token = agent.redeemWorkloadGrant(RedeemWorkloadGrantRequest.of(GRANT, RESOURCE).scopes("tickets:read"));

        Sent sent = http.only();
        assertThat(sent.method()).isEqualTo("POST");
        assertThat(sent.url()).isEqualTo(TOKEN_URL);
        assertThat(sent.form()).containsEntry("scope", "tickets:read").containsEntry("assertion", GRANT);
        assertNoCredentials(sent);
        assertThat(token.accessToken()).isEqualTo("at-resource");
        assertThat(token.tokenType()).isEqualTo("Bearer");
        assertThat(token.expiresIn()).isEqualTo(900);
        assertThat(token.scope()).isEqualTo("tickets:read");

        // The grant object and the string are the same call.
        http.queue(Reply.json(TOKEN_ANSWER), Reply.json(TOKEN_ANSWER));
        agent.redeemWorkloadGrant(new WorkloadGrant(GRANT, 300, null, AUDIENCE), RESOURCE);
        agent.redeemWorkloadGrant(GRANT, RESOURCE);
        assertThat(http.requests().get(1).form()).isEqualTo(http.requests().get(2).form())
            .containsEntry("assertion", GRANT).doesNotContainKey("scope");
        assertThat(http.requests()).as("the grant is the credential: the agent does not sign in to redeem").hasSize(3);
    }
}
