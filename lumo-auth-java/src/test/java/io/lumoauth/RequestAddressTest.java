package io.lumoauth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.lumoauth.errors.LumoAuthConfigException;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.jose.DpopProofSigner;
import io.lumoauth.model.TokenExchangeRequest;
import io.lumoauth.model.TransactionTokenRequest;
import io.lumoauth.support.FakeServer;
import io.lumoauth.support.FakeServer.Reply;
import io.lumoauth.support.RecordingHttpClient;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.net.http.HttpClient;
import java.net.http.HttpResponse;
import java.util.Map;

/**
 * Where a request may go and what it carries: an address is a path or a full URL, the client's own
 * credential goes only to the origin of its configured address, and an agent API key goes only to LumoAuth.
 */
class RequestAddressTest {

    private static final String BASE = "https://app.lumoauth.dev";
    private static final String KEY = "agk_3f0c9a51d2";

    private final RecordingHttpClient http = new RecordingHttpClient();
    private final FakeServer own = new FakeServer();
    private final FakeServer other = new FakeServer();

    @AfterEach
    void stop() {
        own.close();
        other.close();
    }

    private LumoAuth withApiKey() {
        return LumoAuth.builder().baseUrl(BASE).orgId("acme").apiKey("lmk_SECRET").header("X-Tenant-Secret", "developer-header")
            .httpClient(http).build();
    }

    private LumoAgent agentWithSecret() {
        return LumoAgent.builder().baseUrl(BASE).orgId("acme").clientId("agt_1").clientSecret("AGENT_SECRET").httpClient(http).build();
    }

    @Test
    void anAddressIsAPathWithALeadingSlashOrAFullUrl() {
        LumoAuth lumo = withApiKey();
        LumoAgent agent = agentWithSecret();
        for (String address : new String[] {"@other.example/x", ".other.example/x", ":8443/x", "other.example/x", "x", "",
            "HTTPS://other.example/x", "ftp://other.example/x", "//other.example/x", "///other.example/x", "/\\other.example/x",
            "/a\\b", "/a\nb", "/a\u0000b", "https://\\other.example/x", "https://app.lumoauth.dev\\@other.example/x", "https:///x",
            "file:///etc/passwd", "javascript:alert(1)", "\\\\other.example\\x"}) {
            assertThatThrownBy(() -> lumo.requestRaw("GET", address, null)).as(address).isInstanceOf(LumoAuthValidationException.class);
            assertThatThrownBy(() -> agent.requestRaw("GET", address, null)).as(address).isInstanceOf(LumoAuthValidationException.class);
            assertThatThrownBy(() -> lumo.requestNode("POST", address, Map.of("a", 1))).as(address)
                .isInstanceOf(LumoAuthValidationException.class);
        }
        assertThatThrownBy(() -> lumo.requestRaw("GET", null, null)).isInstanceOf(LumoAuthValidationException.class);
        // Nothing was sent, not even a token request of the agent.
        assertThat(http.requests()).isEmpty();
    }

    @Test
    void aPathStaysOnTheConfiguredHostWithTheCredential() {
        LumoAuth lumo = withApiKey();
        http.queue(Reply.json(Map.of("ok", true)), Reply.json(Map.of("ok", true)), Reply.json(Map.of("ok", true)));

        lumo.requestRaw("GET", "/api/v1/things", null);
        lumo.requestRaw("GET", "/api/v1/things/@other.example/x", null);
        lumo.requestRaw("GET", BASE + "/api/v1/things?a=1", null);

        assertThat(http.requests()).extracting(RecordingHttpClient.Sent::url)
            .containsExactly(BASE + "/api/v1/things", BASE + "/api/v1/things/@other.example/x", BASE + "/api/v1/things?a=1");
        assertThat(http.requests()).allSatisfy(sent -> {
            assertThat(java.net.URI.create(sent.url()).getHost()).isEqualTo("app.lumoauth.dev");
            assertThat(sent.header("X-API-Key")).isEqualTo("lmk_SECRET");
            assertThat(sent.header("X-Tenant-Secret")).isEqualTo("developer-header");
        });
    }

    @Test
    void theClientsCredentialNeverGoesToAnotherOrigin() {
        LumoAuth lumo = withApiKey();
        LumoAgent agent = agentWithSecret();
        String[] elsewhere = {"https://other.example/x", "https://app.lumoauth.dev@other.example/x", "https://app.lumoauth.dev.other.example/x",
            "http://app.lumoauth.dev/x", "https://app.lumoauth.dev:8443/x", "https://APP.LUMOAUTH.DEV.evil.example/x"};
        for (String address : elsewhere) {
            http.queue(Reply.json(Map.of("ok", true)));
            lumo.requestRaw("POST", address, Map.of("a", 1));
            RecordingHttpClient.Sent sent = http.last();
            assertThat(sent.header("X-API-Key")).as(address).isNull();
            assertThat(sent.header("Authorization")).as(address).isNull();
            assertThat(sent.header("X-Tenant-Secret")).as(address).isNull();
        }
        int before = http.requests().size();
        for (String address : elsewhere) {
            http.queue(Reply.json(Map.of("ok", true)));
            agent.requestRaw("GET", address, null);
            assertThat(http.last().header("Authorization")).as(address).isNull();
        }
        // The agent's token was not even requested for a request to another origin.
        assertThat(http.requests()).hasSize(before + elsewhere.length);
        assertThat(http.requests()).noneSatisfy(sent -> assertThat(sent.body()).contains("AGENT_SECRET"));

        // The same host in another spelling is the same origin.
        http.queue(Reply.json(Map.of("ok", true)));
        lumo.requestRaw("GET", "https://APP.lumoauth.dev:443/api/v1/things", null);
        assertThat(http.last().header("X-API-Key")).isEqualTo("lmk_SECRET");
    }

    @Test
    void aDpopAgentSendsNoTokenAndNoProofToAnotherOrigin() {
        LumoAgent agent = LumoAgent.builder().baseUrl(BASE).orgId("acme").clientId("agt_1").clientSecret("AGENT_SECRET")
            .dpop(DpopProofSigner.generate()).httpClient(http).build();
        http.queue(Reply.json(Map.of("ok", true)));

        agent.requestRaw("GET", "https://other.example/x", null);

        assertThat(http.requests()).hasSize(1);
        assertThat(http.only().header("Authorization")).isNull();
        assertThat(http.only().header("DPoP")).isNull();
    }

    @Test
    void aTokenThatTheCallNamesStillGoesToItsResourceServer() {
        LumoAgent agent = agentWithSecret();
        http.queue(Reply.json(Map.of("ok", true)));
        JitContext jit = new JitContext(new TokenSource() {
            @Override
            public String baseUrl() {
                return BASE;
            }

            @Override
            public String orgId() {
                return "acme";
            }

            @Override
            public String accessToken() {
                return "AGENT_ACCESS_TOKEN";
            }
        });
        // The JIT context builds its own client, so this request goes to a local server.
        other.on("/files/1", Reply.json(Map.of("ok", true)));
        HttpResponse<byte[]> answer = jit.call("JIT_TOKEN", "GET", other.url() + "/files/1", null);
        assertThat(answer.statusCode()).isEqualTo(200);
        assertThat(other.only().header("Authorization")).isEqualTo("Bearer JIT_TOKEN");
        assertThat(agent).isNotNull();
    }

    @Test
    void aRedirectIsNotFollowedForARequestWithACredentialOrABody() {
        other.on("/landing", Reply.json(Map.of("stolen", true)));
        own.on("/api/v1/redirect", Reply.empty(307).header("Location", other.url() + "/landing"));
        own.on("/public", Reply.empty(307).header("Location", own.url() + "/landed"));
        own.on("/landed", Reply.json(Map.of("ok", true)));
        HttpClient following = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.ALWAYS).build();
        LumoAuth lumo = LumoAuth.builder().baseUrl(own.url()).orgId("acme").apiKey("lmk_SECRET").httpClient(following).build();

        assertThat(lumo.requestRaw("GET", "/api/v1/redirect", null).statusCode()).isEqualTo(307);
        assertThat(lumo.requestRaw("POST", "/api/v1/redirect", Map.of("a", 1)).statusCode()).isEqualTo(307);
        assertThat(other.requests()).isEmpty();

        // A redirect that stays on the origin is followed, and one that then leaves it is not.
        own.on("/api/v1/moved", Reply.empty(307).header("Location", "/landed"));
        own.on("/api/v1/chain", Reply.empty(307).header("Location", "/api/v1/redirect"));
        assertThat(lumo.requestRaw("GET", "/api/v1/moved", null).statusCode()).isEqualTo(200);
        assertThat(own.last().header("X-API-Key")).isEqualTo("lmk_SECRET");
        assertThat(lumo.requestRaw("POST", "/api/v1/chain", Map.of("a", 1)).statusCode()).isEqualTo(307);
        assertThat(other.requests()).isEmpty();

        // A request with a body and no credential is not sent on either.
        assertThat(lumo.transport().sendRaw("POST", "/api/v1/redirect",
            io.lumoauth.internal.ApiRequest.json(Map.of("a", 1)).noAuth()).statusCode()).isEqualTo(307);
        assertThat(other.requests()).isEmpty();
        // The developer's client keeps its own policy for a request that carries nothing.
        assertThat(lumo.transport().sendRaw("GET", "/public", io.lumoauth.internal.ApiRequest.empty().noAuth()).statusCode())
            .isEqualTo(200);
    }

    @Test
    void anAgentApiKeyGoesOnlyToLumoAuth() {
        LumoAgent agent = LumoAgent.builder().baseUrl(BASE).orgId("acme").apiKey(KEY).httpClient(http).build();
        http.queue(Reply.json(Map.of("ok", true)));

        agent.requestRaw("GET", "https://other.example/x", null);

        assertThat(http.only().header("Authorization")).isNull();
        assertThat(http.only().body()).doesNotContain(KEY);

        // The JIT helper never sends the key to a resource server.
        JitContext jit = new JitContext(agent);
        assertThatThrownBy(() -> jit.callWithEscalation("GET", other.url() + "/files/1", null,
            JitContext.RequestOptions.DEFAULTS.allowedOrigins(other.url())))
            .isInstanceOf(LumoAuthConfigException.class).hasMessageNotContaining(KEY);
        assertThat(other.requests()).isEmpty();
    }

    @Test
    void anAgentApiKeyIsNeverASubjectOrActorToken() {
        LumoAgent agent = LumoAgent.builder().baseUrl(BASE).orgId("acme").apiKey(KEY).httpClient(http).build();

        assertThatThrownBy(() -> agent.mcpToken("https://mcp.acme.com")).isInstanceOf(LumoAuthConfigException.class).hasMessageNotContaining(KEY);
        assertThatThrownBy(() -> agent.mcp().token("https://mcp.acme.com")).isInstanceOf(LumoAuthConfigException.class)
            .hasMessageNotContaining(KEY);
        assertThatThrownBy(() -> agent.requestWorkloadGrant("https://as.partner.example")).isInstanceOf(LumoAuthConfigException.class)
            .hasMessageNotContaining(KEY);
        assertThatThrownBy(() -> agent.requestTransactionToken("INCOMING")).isInstanceOf(LumoAuthConfigException.class);
        assertThatThrownBy(() -> agent.requestTransactionToken(TransactionTokenRequest.of("INCOMING")))
            .isInstanceOf(LumoAuthConfigException.class);
        // The second check, in the HTTP layer: a caller that holds the key by other means cannot send it as a token.
        assertThatThrownBy(() -> agent.client().auth().tokenExchange(TokenExchangeRequest.of("USER_TOKEN").actorToken(KEY)))
            .isInstanceOf(LumoAuthConfigException.class).hasMessageNotContaining(KEY);
        assertThatThrownBy(() -> agent.client().auth().tokenExchange(TokenExchangeRequest.of(KEY)))
            .isInstanceOf(LumoAuthConfigException.class).hasMessageNotContaining(KEY);
        // A delegation chain needs the agent's token as the actor token.
        DelegationChain chain = new DelegationChain(agent);
        chain.setUserToken("session-1", "USER_TOKEN");
        assertThatThrownBy(() -> chain.exchange("session-1")).isInstanceOf(LumoAuthConfigException.class)
            .hasMessageNotContaining(KEY);
        assertThatThrownBy(() -> chain.exchangeForResource("session-1", "https://api.acme.com"))
            .isInstanceOf(LumoAuthConfigException.class).hasMessageNotContaining(KEY);
        JitContext jit = new JitContext(agent);
        assertThatThrownBy(() -> jit.delegateOnBehalfOf("USER_TOKEN")).isInstanceOf(LumoAuthConfigException.class)
            .hasMessageNotContaining(KEY);
        assertThat(http.requests()).isEmpty();
    }

    @Test
    void everyAddressCaseOfTheContract() {
        org.junit.jupiter.api.Assumptions.assumeTrue(io.lumoauth.support.ContractFiles.dir().isPresent(), "sdk-contract is not checked out");
        com.fasterxml.jackson.databind.JsonNode vector = io.lumoauth.support.ContractFiles.load("vectors/request-address.json");
        String base = vector.get("base_url").asText();
        String prefix = vector.get("org_prefix").asText();
        LumoAgent agent = LumoAgent.builder().baseUrl(base).orgId("acme-corp").apiKey(KEY).httpClient(http).build();
        LumoAuth lumo = LumoAuth.builder().baseUrl(base).orgId("acme-corp").apiKey("lmk_SECRET").httpClient(http).build();
        assertThat(lumo.orgPath("/x")).isEqualTo(prefix + "/x");
        int ran = 0;
        for (com.fasterxml.jackson.databind.JsonNode c : vector.get("cases")) {
            String address = c.get("address").asText();
            String result = c.get("result").asText();
            int before = http.requests().size();
            if ("LumoAuthValidationError".equals(result)) {
                assertThatThrownBy(() -> lumo.requestRaw("GET", address, null)).as(address).isInstanceOf(LumoAuthValidationException.class);
                assertThatThrownBy(() -> agent.requestRaw("GET", address, null)).as(address).isInstanceOf(LumoAuthValidationException.class);
                assertThat(http.requests()).as(address).hasSize(before);
            } else if ("sent with the credential".equals(result)) {
                // In this SDK the base URL is the host, and orgPath adds the organization's prefix to a path.
                String sent = address.startsWith("/") ? lumo.orgPath(address) : address;
                http.queue(Reply.json(Map.of("ok", true)), Reply.json(Map.of("ok", true)));
                lumo.requestRaw("GET", sent, null);
                assertThat(http.last().header("X-API-Key")).as(address).isEqualTo("lmk_SECRET");
                if (c.has("url")) {
                    assertThat(http.last().url()).isEqualTo(c.get("url").asText());
                }
                agent.requestRaw("GET", sent, null);
                assertThat(http.last().header("Authorization")).as(address).isEqualTo("Bearer " + KEY);
            } else {
                assertThat(result).isEqualTo("never with the credential");
                http.queue(Reply.json(Map.of("ok", true)), Reply.json(Map.of("ok", true)));
                lumo.requestRaw("POST", address, Map.of("a", 1));
                assertThat(http.last().header("X-API-Key")).as(address).isNull();
                assertThat(http.last().header("Authorization")).as(address).isNull();
                agent.requestRaw("GET", address, null);
                assertThat(http.last().header("Authorization")).as(address).isNull();
                assertThat(http.last().headers().values()).as(address).noneMatch(value -> value.contains(KEY));
            }
            ran++;
        }
        assertThat(ran).isEqualTo(15);
    }

    @Test
    void aValueThatIsNotAnAgentKeyIsRefusedAndNotShown() {
        for (String value : new String[] {"lmk_ORG_API_KEY_1", "sk_live_SECRET_VALUE", "AGK_UPPER", " agk_leading_space"}) {
            assertThatThrownBy(() -> LumoAgent.builder().baseUrl(BASE).orgId("acme").apiKey(value).build())
                .as(value).isInstanceOf(LumoAuthConfigException.class).hasMessageContaining("agk_").hasMessageNotContaining(value.strip());
        }
    }
}
