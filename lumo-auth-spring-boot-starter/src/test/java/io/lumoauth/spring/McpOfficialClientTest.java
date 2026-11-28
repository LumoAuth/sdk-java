package io.lumoauth.spring;

import io.lumoauth.LumoAgent;
import io.lumoauth.internal.Json;
import io.lumoauth.jose.DpopProofSigner;
import io.lumoauth.mcp.LumoAuthMcpTransport;
import io.lumoauth.mcp.McpAuthorization;
import io.lumoauth.spring.support.FakeServer;
import io.lumoauth.spring.support.FakeServer.Recorded;
import io.lumoauth.spring.support.FakeServer.Reply;
import io.lumoauth.verify.DpopProofVerifier;
import io.lumoauth.verify.InMemoryDpopReplayCache;
import io.modelcontextprotocol.client.McpClient;
import io.modelcontextprotocol.client.McpSyncClient;
import io.modelcontextprotocol.client.transport.HttpClientStreamableHttpTransport;
import io.modelcontextprotocol.spec.McpSchema;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The official MCP Java client ({@code io.modelcontextprotocol.sdk:mcp}) with
 * {@link LumoAuthMcpTransport}, end to end against a fake LumoAuth and a fake secured MCP server.
 * It lives in the starter's tests because the MCP client needs Jackson 3, which Spring Boot manages.
 */
class McpOfficialClientTest {

    private FakeServer server;

    @BeforeEach
    void start() {
        server = new FakeServer();
    }

    @AfterEach
    void stop() {
        server.close();
    }

    // ── The official MCP Java client ──────────────────────────────────

    /** A fake MCP server at /mcp that needs a DPoP-bound token and asks for a nonce once. */
    private void fakeMcpServer(String expectedToken, DpopProofSigner dpop, List<String> log) {
        String endpoint = server.url() + "/mcp";
        server.on("/.well-known/oauth-protected-resource/mcp", Reply.json(Map.of("resource", endpoint,
            "authorization_servers", List.of(server.url() + "/orgs/acme/api/v1"), "scopes_supported", List.of("invoices:read"))));
        InMemoryDpopReplayCache replay = new InMemoryDpopReplayCache();
        boolean[] nonceAsked = {false};
        server.on("/mcp", (Recorded r) -> {
            if (!r.method().equals("POST")) {
                return Reply.empty(405);
            }
            String authorization = r.header("Authorization");
            if (authorization == null) {
                log.add("challenge");
                return Reply.json(401, Map.of("error", "invalid_token")).header("WWW-Authenticate",
                    "Bearer resource_metadata=\"" + server.url() + "/.well-known/oauth-protected-resource/mcp\"");
            }
            if (!authorization.equals("DPoP " + expectedToken)) {
                log.add("wrong credential " + authorization);
                return Reply.json(401, Map.of("error", "invalid_token"));
            }
            if (!nonceAsked[0]) {
                nonceAsked[0] = true;
                log.add("nonce");
                return Reply.json(401, Map.of("error", "use_dpop_nonce")).header("WWW-Authenticate", "DPoP error=\"use_dpop_nonce\"")
                    .header("DPoP-Nonce", "mcp-nonce");
            }
            DpopProofVerifier.verify(r.header("DPoP"), "POST", endpoint, expectedToken, "mcp-nonce", replay, Clock.systemUTC());
            Map<String, Object> message = r.json();
            String method = (String) message.get("method");
            log.add(method);
            if (!message.containsKey("id")) {
                return Reply.empty(202);
            }
            Object result = switch (method) {
                case "initialize" -> Map.of("protocolVersion", ((Map<?, ?>) message.get("params")).get("protocolVersion"),
                    "capabilities", Map.of("tools", Map.of()), "serverInfo", Map.of("name", "invoices", "version", "1.0.0"));
                case "tools/list" -> Map.of("tools", List.of(Map.of("name", "list_invoices", "description", "Lists invoices",
                    "inputSchema", Map.of("type", "object"))));
                default -> Map.of();
            };
            return Reply.json(Map.of("jsonrpc", "2.0", "id", message.get("id"), "result", result));
        });
    }

    @Test
    void theOfficialClientReachesASecuredServerAsTheAgent() {
        DpopProofSigner dpop = DpopProofSigner.generate();
        String endpoint = server.url() + "/mcp";
        // LumoAuth: the agent's own token, then the exchange for the MCP server's resource.
        server.on("/orgs/acme/api/v1/oauth/token", (Recorded r) -> {
            Map<String, String> form = r.form();
            if ("client_credentials".equals(form.get("grant_type"))) {
                return Reply.json(Map.of("access_token", "agent-token", "token_type", "DPoP", "expires_in", 900));
            }
            assertThat(form).containsEntry("resource", endpoint).containsEntry("subject_token", "agent-token");
            assertThat(r.header("DPoP")).isNotNull();
            return Reply.json(Map.of("access_token", "mcp-token", "token_type", "DPoP", "expires_in", 300,
                "issued_token_type", "urn:ietf:params:oauth:token-type:access_token"));
        });
        List<String> log = new ArrayList<>();
        fakeMcpServer("mcp-token", dpop, log);

        LumoAgent agent = LumoAgent.builder().baseUrl(server.url()).orgId("acme").clientId("agt_1").clientSecret("s").dpop(dpop).build();
        McpAuthorization auth = McpAuthorization.builder(agent).build();
        HttpClientStreamableHttpTransport transport = LumoAuthMcpTransport
            .configure(HttpClientStreamableHttpTransport.builder(server.url()).endpoint("/mcp"), auth).build();
        try (McpSyncClient client = McpClient.sync(transport).requestTimeout(Duration.ofSeconds(10)).build()) {
            client.initialize();
            McpSchema.ListToolsResult tools = client.listTools();
            assertThat(tools.tools()).extracting(McpSchema.Tool::name).containsExactly("list_invoices");
        }
        assertThat(auth.resource()).isEqualTo(endpoint);
        assertThat(log).startsWith("challenge", "nonce", "initialize").contains("notifications/initialized", "tools/list")
            .noneMatch(line -> line.startsWith("wrong"));
        // One exchange for the whole session.
        long exchanges = server.requests().stream().filter(r -> r.path().endsWith("/oauth/token")
            && r.body().contains("token-exchange")).count();
        assertThat(exchanges).isEqualTo(1);
        assertThat(Json.encodeToString(auth.protectedResourceMetadata())).contains("invoices:read");
    }
}
