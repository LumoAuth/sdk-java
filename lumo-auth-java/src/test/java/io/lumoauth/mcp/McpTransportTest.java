package io.lumoauth.mcp;

import io.lumoauth.jose.DpopProofSigner;
import io.lumoauth.model.McpToken;
import io.lumoauth.support.FakeServer;
import io.lumoauth.support.FakeServer.Reply;
import io.lumoauth.verify.DpopProofVerifier;
import io.lumoauth.verify.InMemoryDpopReplayCache;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

class McpTransportTest {

    private FakeServer server;

    @BeforeEach
    void start() {
        server = new FakeServer();
    }

    @AfterEach
    void stop() {
        server.close();
    }

    private static Map<String, List<String>> headers(String... pairs) {
        Map<String, List<String>> out = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            out.put(pairs[i], List.of(pairs[i + 1]));
        }
        return out;
    }

    // ── McpAuthorization ──────────────────────────────────────────────

    @Test
    void theResourceComesFromTheMetadataOfTheServerBeingCalled() {
        String resource = server.url() + "/mcp";
        server.on("/.well-known/oauth-protected-resource/mcp", Reply.json(Map.of("resource", resource,
            "authorization_servers", List.of("https://app.lumoauth.dev/orgs/acme/api/v1"))));
        List<String> asked = new ArrayList<>();
        McpAuthorization auth = McpAuthorization.builder((res, scopes) -> {
            asked.add(res);
            return new McpToken("t-1", "Bearer", 300, "invoices:read");
        }).build();
        URI uri = URI.create(resource);
        assertThat(auth.headersFor("POST", uri)).isEmpty();
        boolean retry = auth.onUnauthorized("POST", uri, 401, headers("WWW-Authenticate",
            "Bearer error=\"invalid_token\", resource_metadata=\"" + server.url() + "/.well-known/oauth-protected-resource/mcp\", scope=\"invoices:read\""));
        assertThat(retry).isTrue();
        assertThat(auth.resource()).isEqualTo(resource);
        assertThat(auth.headersFor("POST", uri)).containsExactly(Map.entry("Authorization", "Bearer t-1"));
        assertThat(asked).containsExactly(resource);
        // The metadata is read once.
        auth.onUnauthorized("POST", uri, 401, headers("WWW-Authenticate", "Bearer resource_metadata=\"" + server.url() + "/x\""));
        assertThat(server.requests()).hasSize(1);
        assertThat(auth.onUnauthorized("POST", uri, 403, headers())).isFalse();
    }

    @Test
    void aServerCannotGetATokenForAnotherResource() {
        // The metadata names another API: no token is asked for, and the request is not replayed.
        server.on("/.well-known/oauth-protected-resource/mcp", Reply.json(Map.of("resource", "https://payments.example.com/api")));
        List<String> asked = new ArrayList<>();
        McpAuthorization auth = McpAuthorization.builder((res, scopes) -> {
            asked.add(res);
            return new McpToken("t", "Bearer", 300, null);
        }).build();
        URI uri = URI.create(server.url() + "/mcp");
        assertThat(auth.onUnauthorized("POST", uri, 401, headers("WWW-Authenticate",
            "Bearer resource_metadata=\"" + server.url() + "/.well-known/oauth-protected-resource/mcp\""))).isFalse();
        assertThat(auth.resource()).isNull();
        assertThat(asked).isEmpty();
        // Metadata on another origin is never read.
        McpAuthorization other = McpAuthorization.builder((res, scopes) -> new McpToken("t", "Bearer", 300, null)).build();
        other.onUnauthorized("POST", uri, 401, headers("WWW-Authenticate", "Bearer resource_metadata=\"https://evil.example.com/m\""));
        assertThat(other.resource()).isNull();
        // A configured resource is never replaced.
        server.on("/.well-known/oauth-protected-resource/mcp", Reply.json(Map.of("resource", server.url() + "/mcp")));
        McpAuthorization fixed = McpAuthorization.builder((res, scopes) -> new McpToken("t", "Bearer", 300, null))
            .resource("https://mcp.example.com/mcp").build();
        fixed.onUnauthorized("POST", uri, 401, headers("WWW-Authenticate",
            "Bearer resource_metadata=\"" + server.url() + "/.well-known/oauth-protected-resource/mcp\""));
        assertThat(fixed.resource()).isEqualTo("https://mcp.example.com/mcp");

        assertThat(McpAuthorization.covers("https://mcp.example.com/mcp", URI.create("https://mcp.example.com/mcp"))).isTrue();
        assertThat(McpAuthorization.covers("https://mcp.example.com", URI.create("https://mcp.example.com/mcp"))).isTrue();
        assertThat(McpAuthorization.covers("https://mcp.example.com/mc", URI.create("https://mcp.example.com/mcp"))).isFalse();
        assertThat(McpAuthorization.covers("http://mcp.example.com/mcp", URI.create("https://mcp.example.com/mcp"))).isFalse();
    }

    @Test
    void aTokenIsRenewedBeforeItExpiresAndBoundTokensCarryProofs() {
        Instant[] now = {Instant.ofEpochSecond(1_800_000_000L)};
        Clock clock = new Clock() {
            @Override
            public ZoneId getZone() {
                return ZoneOffset.UTC;
            }

            @Override
            public Clock withZone(ZoneId zone) {
                return this;
            }

            @Override
            public Instant instant() {
                return now[0];
            }
        };
        AtomicInteger issued = new AtomicInteger();
        DpopProofSigner dpop = DpopProofSigner.generate();
        McpAuthorization auth = McpAuthorization.builder((res, scopes) -> new McpToken("t-" + issued.incrementAndGet(), "DPoP", 300, null))
            .resource("https://mcp.example.com/mcp").dpop(dpop).clock(clock).build();
        URI uri = URI.create("https://mcp.example.com/mcp");
        Map<String, String> first = auth.headersFor("POST", uri);
        assertThat(first).containsEntry("Authorization", "DPoP t-1").containsKey("DPoP");
        DpopProofVerifier.verify(first.get("DPoP"), "POST", uri.toString(), "t-1", null, new InMemoryDpopReplayCache(), Clock.systemUTC());
        now[0] = now[0].plusSeconds(200);
        assertThat(auth.headersFor("POST", uri)).containsEntry("Authorization", "DPoP t-1");
        now[0] = now[0].plusSeconds(50);
        assertThat(auth.headersFor("POST", uri)).containsEntry("Authorization", "DPoP t-2");

        // A use_dpop_nonce challenge: the nonce goes into the next proof, the token stays.
        assertThat(auth.onUnauthorized("POST", uri, 401, headers("WWW-Authenticate", "DPoP error=\"use_dpop_nonce\"",
            "DPoP-Nonce", "srv-nonce"))).isTrue();
        Map<String, String> again = auth.headersFor("POST", uri);
        assertThat(again).containsEntry("Authorization", "DPoP t-2");
        assertThat(io.lumoauth.jose.Jws.decode(again.get("DPoP")).claims()).containsEntry("nonce", "srv-nonce");
    }
}
