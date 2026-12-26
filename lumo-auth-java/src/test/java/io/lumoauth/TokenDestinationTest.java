package io.lumoauth;

import com.fasterxml.jackson.databind.JsonNode;
import io.lumoauth.errors.LumoAuthPermissionDeniedException;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.internal.HttpTransport;
import io.lumoauth.support.ContractFiles;
import io.lumoauth.support.FakeServer;
import io.lumoauth.support.FakeServer.Reply;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.StreamSupport;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Where the helpers that hold a token of their own may send it. */
class TokenDestinationTest {

    private static final String TOKEN = "/orgs/acme/api/v1/oauth/token";

    private final FakeServer server = new FakeServer();
    private final FakeServer other = new FakeServer();
    private final ConfidentialClient agent = new ConfidentialClient() {
        public String baseUrl() { return server.url(); }
        public String orgId() { return "acme"; }
        public String accessToken() { return "AGENT"; }
        public String clientId() { return "cid"; }
        public String clientSecret() { return "sec"; }
    };

    @AfterEach
    void stop() {
        server.close();
        other.close();
    }

    @Test
    void aDelegatedTokenStaysAtTheConfiguredAddress() {
        server.on(TOKEN, Reply.json(Map.of("access_token", "DELEGATED")));
        server.on("/api/docs", Reply.json(Map.of("ok", true)));
        DelegationChain chain = new DelegationChain(agent);
        chain.setUserToken("s1", "USER");
        for (String url : List.of(other.url() + "/x", "https://api.example.com/x", "HTTPS://api.example.com/x")) {
            assertThatThrownBy(() -> chain.request("s1", "GET", url, null, Map.class)).isInstanceOf(LumoAuthValidationException.class);
            assertThatThrownBy(() -> chain.requestRaw("s1", "GET", url, null)).isInstanceOf(LumoAuthValidationException.class);
        }
        assertThat(other.requests()).isEmpty();
        assertThat(server.requests()).as("no exchange for a refused address").isEmpty();
        assertThat(chain.request("s1", "GET", server.url() + "/api/docs", null, Map.class)).containsEntry("ok", true);
        assertThat(server.last().header("Authorization")).isEqualTo("Bearer DELEGATED");
    }

    @Test
    void aTokenOfTheFormerPersonIsNotKeptForTheSession() {
        DelegationChain chain = new DelegationChain(agent);
        chain.setUserToken("s1", "USER-A");
        // The session goes to another person while the exchange for the first one runs.
        server.on(TOKEN, req -> {
            if ("USER-A".equals(req.form().get("subject_token"))) {
                chain.setUserToken("s1", "USER-B");
            }
            return Reply.json(Map.of("access_token", "FOR-" + req.form().get("subject_token")));
        });
        chain.exchange("s1");
        assertThat(chain.hasDelegation("s1")).isFalse();
        assertThat(chain.delegatedToken("s1")).isEqualTo("FOR-USER-B");

        // The same when the delegation ends meanwhile.
        chain.setUserToken("s2", "USER-C");
        server.on(TOKEN, req -> {
            chain.revoke("s2");
            return Reply.json(Map.of("access_token", "LATE"));
        });
        chain.exchange("s2");
        assertThat(chain.hasDelegation("s2")).isFalse();
    }

    @Test
    void withoutALimitTheCalledApiCannotNameAPermission() {
        String details = Base64.getEncoder().encodeToString("{\"type\":\"payments\",\"actions\":[\"transfer\"]}".getBytes());
        other.on("/pay", Reply.json(403, Map.of()).header("Insufficient-Authorization-Details", details));
        other.on("/open", Reply.json(Map.of("ok", true)));
        server.on("/orgs/acme/api/v1/jit/task", Reply.json(201, Map.of("task_id", "t1")));
        server.on("/orgs/acme/api/v1/jit/request", Reply.json(201, Map.of("request_id", "r1", "status", "approved")));
        server.on("/orgs/acme/api/v1/jit/request/r1/token", Reply.json(Map.of("access_token", "JIT")));
        JitContext jit = new JitContext(agent);
        jit.createTask();
        for (JitContext.RequestOptions options : new JitContext.RequestOptions[] {JitContext.RequestOptions.DEFAULTS.allowedOrigins(other.url()),
            JitContext.RequestOptions.justification("x").allowedOrigins(other.url())}) {
            assertThatThrownBy(() -> jit.callWithEscalation("POST", other.url() + "/pay", Map.of(), options))
                .isInstanceOf(LumoAuthPermissionDeniedException.class).hasMessageContaining("allowedDetails");
        }
        assertThat(server.requests()).as("only the task").hasSize(1);
        assertThat(other.requests()).extracting(r -> r.header("Authorization")).containsOnly("Bearer AGENT");
        // A call that needs no escalation works as before.
        assertThat(jit.callWithEscalation("GET", other.url() + "/open", null, JitContext.RequestOptions.DEFAULTS.allowedOrigins(other.url())).statusCode()).isEqualTo(200);
    }

    /** The {@code token_destination} cases of {@code vectors/request-address.json}. */
    @Test
    void escalationSendsTheTokenToLumoAuthAndTheListedOriginsOnly() {
        // Every request goes to a local server: JitContext makes an HTTP client of its own.
        JsonNode cases = ContractFiles.load("vectors/request-address.json").get("token_destination");
        String[] listed = texts(cases.get("allowed_origins"));
        JitContext jit = new JitContext(agent);
        for (String address : texts(cases.get("refused"))) {
            assertThatThrownBy(() -> jit.callWithEscalation("GET", address, null, JitContext.RequestOptions.DEFAULTS.allowedOrigins(listed)))
                .as(address).isInstanceOf(LumoAuthValidationException.class);
        }
        for (String origin : texts(cases.get("origins_not_valid"))) {
            assertThatThrownBy(() -> jit.callWithEscalation("GET", server.url() + "/x", null,
                JitContext.RequestOptions.DEFAULTS.allowedOrigins(origin))).as(origin).isInstanceOf(LumoAuthValidationException.class);
        }
        assertThatThrownBy(() -> jit.callWithEscalation("GET", other.url() + "/x", null)).isInstanceOf(LumoAuthValidationException.class);
        assertThat(server.requests()).isEmpty();
        assertThat(other.requests()).isEmpty();

        HttpTransport transport = LumoAuth.builder().baseUrl("https://app.lumoauth.dev").orgId("acme").apiKey("lmk_1").build().transport();
        for (String address : texts(cases.get("sent"))) {
            assertThatCode(() -> transport.requireTokenDestination(address, List.of(listed))).as(address).doesNotThrowAnyException();
        }

        server.on("/x", Reply.json(Map.of("ok", true)));
        other.on("/x", Reply.json(Map.of("ok", true)));
        assertThat(jit.callWithEscalation("GET", server.url() + "/x", null).statusCode()).isEqualTo(200);
        assertThat(jit.callWithEscalation("GET", other.url() + "/x", null,
            JitContext.RequestOptions.DEFAULTS.allowedOrigins(other.url())).statusCode()).isEqualTo(200);
        assertThat(other.last().header("Authorization")).isEqualTo("Bearer AGENT");
    }

    private static String[] texts(JsonNode list) {
        assertThat(list).isNotEmpty();
        return StreamSupport.stream(list.spliterator(), false).map(JsonNode::asText).toArray(String[]::new);
    }

    @Test
    void escalationSendsTheTokenOnlyOverHttpsAndFollowsNoRedirect() {
        AtomicReference<String> read = new AtomicReference<>();
        TokenSource source = new TokenSource() {
            public String baseUrl() { return server.url(); }
            public String orgId() { return "acme"; }
            public String accessToken() {
                read.set("yes");
                return "AGENT";
            }
        };
        JitContext jit = new JitContext(source);
        for (String url : List.of("http://api.example.com/x", "http://localhost.example.com/x", "http://127.0.0.1.example.com/x",
            "ftp://api.example.com/x", "//api.example.com/x")) {
            assertThatThrownBy(() -> jit.callWithEscalation("GET", url, null)).isInstanceOf(LumoAuthValidationException.class);
        }
        assertThat(jit.taskId()).isEmpty();

        other.on("/moved", Reply.empty(307).header("Location", "/next"));
        other.on("/next", Reply.json(Map.of()));
        JitContext following = new JitContext(source);
        assertThat(following.callWithEscalation("GET", other.url() + "/moved", null, JitContext.RequestOptions.DEFAULTS.allowedOrigins(other.url())).statusCode()).isEqualTo(307);
        assertThat(other.requests()).hasSize(1);
    }
}
