package io.lumoauth;

import com.fasterxml.jackson.databind.JsonNode;
import io.lumoauth.aauth.AAuthClient;
import io.lumoauth.aauth.AAuthKeys;
import io.lumoauth.errors.LumoAuthConfigException;
import io.lumoauth.internal.HttpTransport;
import io.lumoauth.model.AbacCheck;
import io.lumoauth.model.AuthorizationUrlRequest;
import io.lumoauth.model.PoppyRequest;
import io.lumoauth.support.ContractFiles;
import io.lumoauth.support.FakeServer;
import io.lumoauth.support.FakeServer.Reply;
import io.lumoauth.web.AuthorizationCodeFlow;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * An organization's custom domain: no path carries {@code /orgs/{orgId}}, the org ID is not needed,
 * and the issuer is the bare domain. The vector tests run every entry of
 * {@code sdk-contract/vectors/custom-domain.json} through the SDK's own resolution code. The other
 * tests send real requests to a local server that stands in for the custom domain.
 */
class CustomDomainTest {

    private final FakeServer server = new FakeServer();
    /** The local server as a custom domain: http:// is accepted for 127.0.0.1. */
    private final String domain = server.url();

    @AfterEach
    void stop() {
        server.close();
    }

    // ── The contract vector ───────────────────────────────────────────

    private static JsonNode vector() {
        assumeTrue(ContractFiles.dir().isPresent(), "sdk-contract not found (set LUMO_SDK_CONTRACT)");
        return ContractFiles.load("vectors/custom-domain.json");
    }

    private static LumoAuth platformClient(JsonNode vector) {
        return LumoAuth.builder().baseUrl(vector.get("platform").get("base_url").asText())
            .orgId(vector.get("platform").get("org_id").asText()).customDomain(null).apiKey(null).withoutCredential().build();
    }

    /** A custom domain client that has nothing but the domain: no base URL and no org ID. */
    private static LumoAuth customDomainClient(JsonNode vector) {
        return LumoAuth.builder().baseUrl(null).orgId(null)
            .customDomain(vector.get("custom_domain").get("custom_domain").asText()).apiKey(null).withoutCredential().build();
    }

    /** The same domain, with a base URL and an org ID given too. Neither may show in an address. */
    private static LumoAuth customDomainClientWithEverything(JsonNode vector) {
        return LumoAuth.builder().baseUrl(vector.get("platform").get("base_url").asText())
            .orgId(vector.get("platform").get("org_id").asText())
            .customDomain(vector.get("custom_domain").get("custom_domain").asText()).apiKey(null).withoutCredential().build();
    }

    private static String url(LumoAuth lumo, String route, Map<String, String> params) {
        HttpTransport http = lumo.transport();
        return http.baseUrl() + http.resolve(route, params).path();
    }

    @Test
    void vectorRoutesInBothForms() {
        JsonNode vector = vector();
        JsonNode missing = ContractFiles.load("features.json").get("sdks").get("java").get("known_missing_routes");
        LumoAuth platform = platformClient(vector);
        LumoAuth custom = customDomainClient(vector);
        LumoAuth customWithEverything = customDomainClientWithEverything(vector);

        Set<String> covered = new HashSet<>();
        for (JsonNode entry : vector.get("routes")) {
            String route = entry.get("route").asText();
            if (missing != null && missing.has(route)) {
                continue;
            }
            if (!Routes.names().contains(route)) {
                continue; // a namespace that this SDK does not claim
            }
            Map<String, String> params = new LinkedHashMap<>();
            entry.get("params").properties().forEach(p -> params.put(p.getKey(), p.getValue().asText()));

            assertThat(url(platform, route, params)).as("%s on the platform host", route)
                .isEqualTo(entry.get("platform_url").asText());
            assertThat(url(custom, route, params)).as("%s on a custom domain", route)
                .isEqualTo(entry.get("custom_domain_url").asText());
            assertThat(url(customWithEverything, route, params)).as("%s on a custom domain, with base URL and org ID given", route)
                .isEqualTo(entry.get("custom_domain_url").asText());
            // An org ID passed as a route parameter is not put in the path either.
            Map<String, String> withOrg = new LinkedHashMap<>(params);
            withOrg.put("orgId", "other-org");
            assertThat(url(custom, route, withOrg)).as("%s with an orgId parameter", route)
                .isEqualTo(entry.get("custom_domain_url").asText());
            covered.add(route);
        }
        // Every route of this SDK's registry has a line in the vector.
        Set<String> registry = new HashSet<>(Routes.names());
        registry.removeAll(covered);
        assertThat(registry).as("registry routes that the vector does not cover").isEmpty();
    }

    @Test
    void vectorCustomDomainValues() {
        JsonNode values = vector().get("custom_domain_values");
        assertThat(values.get("valid")).isNotEmpty();
        for (JsonNode valid : values.get("valid")) {
            String input = valid.get("input").asText();
            String normalized = valid.get("normalized").asText();
            LumoAuth lumo = LumoAuth.builder().customDomain(input).baseUrl("https://app.lumoauth.dev").orgId("acme-corp")
                .apiKey(null).withoutCredential().build();
            assertThat(lumo.customDomain()).as("customDomain(%s)", input).contains(normalized);
            assertThat(lumo.baseUrl()).as("baseUrl with customDomain(%s)", input).isEqualTo(normalized);
            assertThat(lumo.issuer()).as("issuer with customDomain(%s)", input).isEqualTo(normalized);
            assertThat(HttpTransport.normalizeCustomDomain(input)).isEqualTo(normalized);
            assertThat(agent(input).customDomain()).as("LumoAgent customDomain(%s)", input).isEqualTo(normalized);
            assertThat(aauth(input).customDomain()).as("AAuthClient customDomain(%s)", input).contains(normalized);
        }
        assertThat(values.get("invalid")).isNotEmpty();
        for (JsonNode invalid : values.get("invalid")) {
            String input = invalid.asText();
            List<Runnable> builds = List.of(
                () -> LumoAuth.builder().customDomain(input).orgId("acme-corp").apiKey(null).withoutCredential().build(),
                () -> agent(input),
                () -> aauth(input));
            for (Runnable build : builds) {
                assertThatThrownBy(build::run).as("customDomain(%s)", input)
                    .isInstanceOf(LumoAuthConfigException.class).hasMessageContaining("customDomain");
            }
        }
        assertThat(values.get("not_set")).isNotEmpty();
        for (JsonNode notSet : values.get("not_set")) {
            String input = notSet.asText();
            LumoAuth lumo = LumoAuth.builder().customDomain(input).baseUrl("https://app.lumoauth.dev").orgId("acme-corp")
                .apiKey(null).withoutCredential().build();
            assertThat(lumo.customDomain()).as("customDomain(\"%s\") is not set", input).isEmpty();
            assertThat(lumo.baseUrl()).isEqualTo("https://app.lumoauth.dev");
            assertThat(url(lumo, Routes.OAUTH_TOKEN, null)).isEqualTo("https://app.lumoauth.dev/orgs/acme-corp/api/v1/oauth/token");
        }
        // A value with credentials is refused without printing it.
        assertThatThrownBy(() -> HttpTransport.normalizeCustomDomain("https://user:s3cret@auth.acme.com"))
            .isInstanceOf(LumoAuthConfigException.class).message().doesNotContain("s3cret");
    }

    @Test
    void vectorDerivedAddresses() {
        JsonNode vector = vector();
        JsonNode derived = vector.get("derived");
        // The addresses that this SDK builds itself, each through the code that builds it.
        Map<String, Function<LumoAuth, String>> built = new LinkedHashMap<>();
        built.put("issuer", LumoAuth::issuer);
        built.put("openid_configuration", lumo -> lumo.baseUrl() + lumo.orgPath("/.well-known/openid-configuration"));
        built.put("jwks", lumo -> lumo.baseUrl() + lumo.orgPath("/.well-known/jwks.json"));
        built.put("authorization_endpoint", lumo -> {
            String url = lumo.auth().authorizationUrl(AuthorizationUrlRequest.builder("cid", "https://app.example.com/cb").build());
            return url.substring(0, url.indexOf('?'));
        });
        built.put("end_session_endpoint", lumo -> url(lumo, Routes.OAUTH_LOGOUT, null));
        assertThat(derived.has("issuer")).isTrue();

        LumoAuth platform = platformClient(vector);
        for (LumoAuth custom : List.of(customDomainClient(vector), customDomainClientWithEverything(vector))) {
            built.forEach((name, address) -> {
                if (!derived.has(name)) {
                    return;
                }
                assertThat(address.apply(platform)).as("%s on the platform host", name)
                    .isEqualTo(derived.get(name).get("platform").asText());
                assertThat(address.apply(custom)).as("%s on a custom domain", name)
                    .isEqualTo(derived.get(name).get("custom_domain").asText());
            });
        }
        // The AAuth issuer is not among these: it keeps the platform form (AAuthCustomDomainTest).
    }

    // ── Requests on a custom domain ───────────────────────────────────

    /** A client that knows only the custom domain: no org ID, and a base URL that answers nothing. */
    private LumoAuth.Builder onDomain() {
        return LumoAuth.builder().baseUrl("http://127.0.0.1:1").orgId(null).customDomain(domain).apiKey(null).accessToken("TOKEN");
    }

    private void assertNoOrganizationInAnyPath() {
        assertThat(server.requests()).isNotEmpty();
        assertThat(server.requests()).extracting(FakeServer.Recorded::path).allSatisfy(path -> assertThat(path).doesNotContain("/orgs"));
    }

    @Test
    void everyNamespaceSendsThePrefixLessPath() {
        LumoAuth lumo = onDomain().clientId("shop-api").clientSecret("shop-secret").build();
        assertThat(lumo.orgId()).isEmpty();

        // auth
        server.on("/api/v1/oauth/token", Reply.json(Map.of("access_token", "A", "expires_in", 3600)));
        assertThat(lumo.auth().clientCredentials("cid", "sec").accessToken()).isEqualTo("A");
        server.on("/api/v1/oauth/userinfo", Reply.json(Map.of("sub", "u1")));
        assertThat(lumo.auth().userinfo().sub()).isEqualTo("u1");
        assertThat(lumo.auth().authorizationUrl(AuthorizationUrlRequest.builder("cid", "https://app/cb").build()))
            .startsWith(domain + "/api/v1/oauth/authorize?");
        // permissions and zanzibar: routes that never had the segment keep their path
        server.on("/api/v1/authz/check", Reply.json(Map.of("allowed", true)));
        assertThat(lumo.permissions().check("doc.edit")).isTrue();
        server.on("/api/v1/authz/zanzibar/check", Reply.json(Map.of("allowed", true)));
        assertThat(lumo.zanzibar().isViewer("document:1", "user:bob")).isTrue();
        // abac
        server.on("/api/v1/abac/check", Reply.json(Map.of("allowed", true)));
        assertThat(lumo.abac().isAllowed(AbacCheck.of("document", "read"))).isTrue();
        // agents
        server.on("/api/v1/agents/ask", Reply.json(Map.of("allowed", true)));
        assertThat(lumo.agents().isAllowed("email:send")).isTrue();
        server.on("/api/v1/agents/me/mcp/authorize", Reply.json(Map.of("allowed", true, "agent_id", "agt_1")));
        assertThat(lumo.agents().authorizeMcpTool("mcp_1", "search").allowed()).isTrue();
        // approvals
        server.on("/api/v1/agents/me/approvals/tok/status", Reply.json(Map.of("status", "approved")));
        assertThat(lumo.approvals().status("tok").status()).isEqualTo("approved");
        // jit
        server.on("/api/v1/jit/request/r1/status", Reply.json(Map.of("request_id", "r1", "status", "approved")));
        assertThat(lumo.jit().status("r1").status()).isEqualTo("approved");
        // mcp and delegation
        server.on("/api/v1/mcp/servers/mcp_1/tools/authorize", Reply.json(Map.of("allowed", true)));
        assertThat(lumo.mcp().authorizeTool("mcp_1", "user", "u-1", "search").allowed()).isTrue();
        assertThat(lumo.mcp().token("https://mcp.example.com/mcp", "SUBJECT")).isEqualTo("A");
        assertThat(lumo.delegation().exchange("SUBJECT", "ACTOR", "read").accessToken()).isEqualTo("A");
        // poppy
        server.on("/api/v1/poppy/sessions/verify", Reply.json(Map.of("active", true, "client_id", "https://agent.example/agent.json",
            "user_id", "usr_1", "session", Map.of("id", 1, "sid", "sid-1"))));
        assertThat(lumo.poppy().verifyRequest(PoppyRequest.of("GET", "https://shop.example.com/api/cart", Map.of())).active()).isTrue();
        server.on("/api/v1/poppy/sessions/status", Reply.json(Map.of("status", "active")));
        assertThat(lumo.poppy().getSessionStatus("https://agent.example/agent.json", "sid-1").isActive()).isTrue();
        server.on("/api/v1/poppy/sessions/end", Reply.json(Map.of("ended", true)));
        assertThat(lumo.poppy().endSession("https://agent.example/agent.json", "sid-1")).isTrue();
        // the escape hatch
        server.on("/api/v1/admin/users", Reply.json(Map.of("total", 2)));
        assertThat(lumo.orgPath("/admin/users")).isEqualTo("/api/v1/admin/users");
        assertThat(lumo.requestMap("GET", lumo.orgPath("/admin/users"), null)).containsEntry("total", 2);

        assertNoOrganizationInAnyPath();
        assertThat(server.requests()).hasSizeGreaterThanOrEqualTo(15);
    }

    @Test
    void anOrgIdThatIsGivenTooIsNeverPutInAPath() {
        LumoAuth lumo = onDomain().orgId("acme").build();
        assertThat(lumo.orgId()).contains("acme");
        server.on("/api/v1/abac/check", Reply.json(Map.of("allowed", true)));
        assertThat(lumo.abac().isAllowed(AbacCheck.of("document", "read"))).isTrue();
        server.on("/api/v1/admin/users", Reply.json(Map.of("total", 2)));
        assertThat(lumo.requestMap("GET", lumo.orgPath("/admin/users"), null)).containsEntry("total", 2);
        // A prefixed path of the client's own organization loses the segment.
        assertThat(lumo.requestMap("GET", "/orgs/acme/api/v1/admin/users", null)).containsEntry("total", 2);
        assertThat(lumo.requestMap("GET", "/orgs/acme/api/v1/admin/users?page=2", null)).containsEntry("total", 2);
        assertThat(server.last().query()).isEqualTo("page=2");
        assertNoOrganizationInAnyPath();

        // Another organization's segment is not this client's to strip: the path goes out as given.
        server.on("/orgs/other/api/v1/admin/users", Reply.json(Map.of("total", 9)));
        assertThat(lumo.requestMap("GET", "/orgs/other/api/v1/admin/users", null)).containsEntry("total", 9);
        server.on("/orgs/acme-two/api/v1/admin/users", Reply.json(Map.of("total", 8)));
        assertThat(lumo.requestMap("GET", "/orgs/acme-two/api/v1/admin/users", null)).containsEntry("total", 8);
    }

    @Test
    void withoutAnOrgIdAPrefixedPathIsNotGuessedAt() {
        LumoAuth lumo = onDomain().build();
        server.on("/orgs/acme/api/v1/admin/users", Reply.json(Map.of("total", 7)));
        assertThat(lumo.requestMap("GET", "/orgs/acme/api/v1/admin/users", null)).containsEntry("total", 7);
        assertThat(server.only().path()).isEqualTo("/orgs/acme/api/v1/admin/users");
    }

    @Test
    void aClientWithoutACustomDomainIsUnchanged() {
        LumoAuth lumo = LumoAuth.builder().baseUrl(server.url()).orgId("acme").customDomain(null).apiKey(null).accessToken("TOKEN").build();
        assertThat(lumo.customDomain()).isEmpty();
        assertThat(lumo.issuer()).isEqualTo(server.url() + "/orgs/acme/api/v1");
        assertThat(lumo.orgPath("/admin/users")).isEqualTo("/orgs/acme/api/v1/admin/users");
        server.on("/orgs/acme/api/v1/abac/check", Reply.json(Map.of("allowed", true)));
        assertThat(lumo.abac().isAllowed(AbacCheck.of("document", "read"))).isTrue();
        server.on("/orgs/acme/api/v1/admin/users", Reply.json(Map.of("total", 2)));
        assertThat(lumo.requestMap("GET", "/orgs/acme/api/v1/admin/users", null)).containsEntry("total", 2);
        assertThat(server.last().path()).isEqualTo("/orgs/acme/api/v1/admin/users");
        // Without an org ID the platform host still needs one.
        LumoAuth noOrg = LumoAuth.builder().baseUrl(server.url()).orgId(null).customDomain(null).apiKey(null).accessToken("TOKEN").build();
        assumeTrue(noOrg.orgId().isEmpty(), "LUMOAUTH_ORG_ID is set in this environment");
        assertThatThrownBy(() -> noOrg.abac().isAllowed(AbacCheck.of("document", "read"))).isInstanceOf(LumoAuthConfigException.class);
        assertThatThrownBy(noOrg::issuer).isInstanceOf(LumoAuthConfigException.class);
    }

    // ── The agent client and the helpers built on it ──────────────────

    private LumoAgent agent(String customDomain) {
        return LumoAgent.builder().baseUrl("http://127.0.0.1:1").customDomain(customDomain).clientId("cid").clientSecret("sec").build();
    }

    private AAuthClient aauth(String customDomain) {
        return AAuthClient.builder().agentIdentifier("https://agent.example.com")
            .privateKeyPem(AAuthKeys.generateKeypair("k1").privateKeyPem()).baseUrl("http://127.0.0.1:1").customDomain(customDomain).build();
    }

    @Test
    void theAgentClientAndItsHelpersFollowTheDomain() {
        LumoAgent agent = agent(domain);
        assertThat(agent.customDomain()).isEqualTo(domain);
        assertThat(agent.baseUrl()).isEqualTo(domain);
        assertThat(agent.client().customDomain()).contains(domain);

        server.on("/api/v1/oauth/token", Reply.json(Map.of("access_token", "AGENT", "expires_in", 3600)));
        server.on("/api/v1/agents/ask", Reply.json(Map.of("allowed", true)));
        assertThat(agent.isAllowed("document:read", Map.of("id", "doc_99"))).isTrue();
        assertThat(server.last().header("Authorization")).isEqualTo("Bearer AGENT");

        // JIT: a context built from the agent sends to the same domain.
        server.on("/api/v1/jit/task", Reply.json(201, Map.of("task_id", "t1")));
        server.on("/api/v1/jit/request", Reply.json(201, Map.of("request_id", "r1", "status", "pending")));
        server.on("/api/v1/jit/task/t1/complete", Reply.empty(204));
        try (JitContext jit = new JitContext(agent)) {
            jit.createTask(io.lumoauth.model.CreateTaskRequest.named("summarize"));
            assertThat(jit.taskId()).contains("t1");
        }

        // Delegation: the consent URL and the exchange.
        DelegationChain chain = new DelegationChain(agent,
            io.lumoauth.model.ConsentApplication.publicApplication("app-client", "https://app.example.com/cb"));
        assertThat(chain.consentUrl("s1", List.of("documents:read"))).startsWith(domain + "/api/v1/oauth/authorize?");
        chain.setUserToken("s1", "USER");
        assertThat(chain.exchange("s1")).isEqualTo("AGENT");

        assertNoOrganizationInAnyPath();
    }

    @Test
    void signInThroughTheCustomDomain() {
        LumoAuth lumo = LumoAuth.builder().baseUrl("http://127.0.0.1:1").orgId(null).customDomain(domain).apiKey(null).withoutCredential().build();
        AuthorizationCodeFlow flow = AuthorizationCodeFlow.builder(lumo, "cid", "https://app.example.com/auth/callback").clientSecret("sec").build();

        AuthorizationCodeFlow.PendingLogin login = flow.start("/dashboard");
        assertThat(login.authorizationUrl()).startsWith(domain + "/api/v1/oauth/authorize?").contains("client_id=cid");

        server.on("/api/v1/oauth/token", Reply.json(Map.of("access_token", "A", "refresh_token", "R", "expires_in", 60)));
        server.on("/api/v1/oauth/userinfo", Reply.json(Map.of("sub", "u1", "email", "ada@acme.com")));
        AuthorizationCodeFlow.SignedIn user = flow.complete(login, Map.of("code", "c", "state", login.state()));
        assertThat(user.user().email()).isEqualTo("ada@acme.com");

        // The client for the signed-in user keeps the domain.
        LumoAuth asUser = flow.clientFor(user);
        assertThat(asUser.customDomain()).contains(domain);
        server.on("/api/v1/abac/check", Reply.json(Map.of("allowed", true)));
        assertThat(asUser.abac().isAllowed(AbacCheck.of("document", "read"))).isTrue();
        assertThat(server.last().header("Authorization")).isEqualTo("Bearer A");

        server.on("/api/v1/oauth/revoke", Reply.empty(200));
        flow.revoke(user);
        assertThat(server.last().path()).isEqualTo("/api/v1/oauth/revoke");
        assertNoOrganizationInAnyPath();
    }
}
