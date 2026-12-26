package io.lumoauth;

import io.lumoauth.JitContext.RequestOptions;
import io.lumoauth.errors.LumoAuthPermissionDeniedException;
import io.lumoauth.jose.DpopProofSigner;
import io.lumoauth.jose.Jws;
import io.lumoauth.support.FakeServer;
import io.lumoauth.support.FakeServer.Reply;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The limits that an application sets for {@link JitContext#callWithEscalation}. */
class EscalationLimitsTest {

    private final FakeServer server = new FakeServer();
    private final FakeServer api = new FakeServer();
    private DpopProofSigner dpop;
    private final TokenSource source = new TokenSource() {
        public String baseUrl() { return server.url(); }
        public String orgId() { return "acme"; }
        public String accessToken() { return "AGENT"; }
        public DpopProofSigner dpop() { return dpop; }
    };

    @BeforeEach
    void routes() {
        server.on("/orgs/acme/api/v1/jit/task", Reply.json(201, Map.of("task_id", "t1")));
        server.on("/orgs/acme/api/v1/jit/request", Reply.json(201, Map.of("request_id", "r1", "status", "approved")));
        server.on("/orgs/acme/api/v1/jit/task/t1/complete", Reply.empty(204));
        server.on("/orgs/acme/api/v1/jit/request/r1/token", Reply.json(Map.of("access_token", "JIT")));
    }

    @AfterEach
    void stop() {
        server.close();
        api.close();
    }

    private int escalate(String askedJson, RequestOptions options) {
        String header = Base64.getEncoder().encodeToString(askedJson.getBytes());
        api.on("/pay", req -> "Bearer JIT".equals(req.header("Authorization")) ? Reply.json(Map.of("ok", true))
            : Reply.json(403, Map.of()).header("Insufficient-Authorization-Details", header));
        try (JitContext jit = new JitContext(source)) {
            jit.createTask();
            return jit.callWithEscalation("POST", api.url() + "/pay", Map.of("n", 1), options.allowedOrigins(api.url())).statusCode();
        }
    }

    @Test
    void onlyAPermissionWithinTheListIsRequested() {
        RequestOptions limits = RequestOptions.DEFAULTS.allowedDetails(List.of(
            Map.of("type", "invoice", "actions", List.of("read")),
            Map.of("type", "payment", "actions", List.of("transfer"), "identifier", "acc-1", "currency", "EUR", "max", 5),
            Map.of("type", "file", "locations", List.of("eu"), "identifier", "q4")));
        assertThat(escalate("{\"type\":\"invoice\",\"actions\":[\"read\"]}", limits)).isEqualTo(200);
        assertThat(escalate("{\"type\":\"payment\",\"actions\":[\"transfer\"],\"identifier\":\"acc-1\",\"currency\":\"EUR\",\"max\":5}", limits))
            .isEqualTo(200);
        server.reset();
        for (String asked : List.of(
            "{\"type\":\"invoice\",\"actions\":[\"read\",\"delete\"]}",
            // A limit that the API leaves out, or writes in a form that cannot be compared.
            "{\"type\":\"invoice\"}",
            "{\"type\":\"invoice\",\"actions\":[]}",
            "{\"type\":\"invoice\",\"actions\":null}",
            "{\"type\":\"invoice\",\"actions\":\"read\"}",
            "{\"type\":\"invoice\",\"actions\":[\"*\"]}",
            "{\"type\":\"invoice\",\"Actions\":[\"read\"]}",
            "{\"type\":\"Invoice\",\"actions\":[\"read\"]}",
            // A member that the list does not name.
            "{\"type\":\"invoice\",\"actions\":[\"read\"],\"privileges\":[\"admin\"]}",
            "{\"type\":\"invoice\",\"actions\":[\"read\"],\"ACTIONS\":[\"delete\"]}",
            "{\"type\":\"invoice\",\"actions\":[\"read\"],\"note\":null}",
            "{\"type\":\"payment\",\"actions\":[\"transfer\"],\"currency\":\"EUR\",\"max\":5}",
            "{\"type\":\"payment\",\"actions\":[\"transfer\"],\"identifier\":7,\"currency\":\"EUR\",\"max\":5}",
            "{\"type\":\"payment\",\"actions\":[\"transfer\"],\"identifier\":\"acc-1\",\"currency\":\"EUR\",\"max\":5000}",
            "{\"type\":\"payment\",\"actions\":[\"transfer\"],\"identifier\":\"acc-1\",\"max\":5}",
            "{\"type\":\"file\",\"identifier\":\"q4\"}",
            "{\"type\":\"file\",\"locations\":[\"eu\",\"us\"],\"identifier\":\"q4\"}",
            "{\"type\":\"*\"}",
            "{\"actions\":[\"read\"]}")) {
            assertThatThrownBy(() -> escalate(asked, limits)).as(asked).isInstanceOf(LumoAuthPermissionDeniedException.class)
                .hasMessageContaining(api.url()).satisfies(e ->
                    assertThat(((LumoAuthPermissionDeniedException) e).statusCode()).isEqualTo(403));
        }
        assertThat(server.requests()).noneMatch(r -> r.path().endsWith("/jit/request"));
    }

    @Test
    void aPolicyOfTheApplicationDecides() {
        List<String> seen = new ArrayList<>();
        String asked = "{\"type\":\"invoice\",\"actions\":[\"read\"]}";
        RequestOptions yes = RequestOptions.justification("Monthly report").allowDetails((details, origin) -> {
            seen.add(details.get("type") + " " + origin);
            assertThatThrownBy(() -> details.put("type", "other")).isInstanceOf(UnsupportedOperationException.class);
            return true;
        });
        assertThat(escalate(asked, yes)).isEqualTo(200);
        assertThat(seen).containsExactly("invoice " + api.url());
        assertThat(server.requests().stream().filter(r -> r.path().endsWith("/jit/request")).findFirst().orElseThrow().json())
            .containsEntry("justification", "Monthly report");
        assertThatThrownBy(() -> escalate(asked, RequestOptions.DEFAULTS.allowDetails((d, o) -> false)))
            .isInstanceOf(LumoAuthPermissionDeniedException.class).hasMessageContaining("allowDetails");
        // With both limits, both must allow it.
        assertThatThrownBy(() -> escalate(asked, yes.allowedDetails(List.of()))).isInstanceOf(LumoAuthPermissionDeniedException.class);
    }

    @Test
    void theLimitsSurviveTheOtherSettings() {
        RequestOptions options = RequestOptions.DEFAULTS.allowedDetails(List.of(Map.of("type", "x"))).allowDetails((d, o) -> true)
            .allowedOrigins("https://api.example.com")
            .ttl(5).noWait().polling(null).taskId("t").allowedDetails(List.of(Map.of("type", "x"))).allowDetails((d, o) -> true);
        assertThat(options.allowedOrigins()).containsExactly("https://api.example.com");
        assertThat(options.allowedDetails()).hasSize(1);
        assertThat(options.allowDetails()).isNotNull();
    }

    @Test
    void aBoundAgentTokenGoesOutWithAProof() {
        dpop = DpopProofSigner.generate();
        api.on("/data", Reply.json(Map.of()));
        new JitContext(source).callWithEscalation("GET", api.url() + "/data", null, RequestOptions.DEFAULTS.allowedOrigins(api.url()));
        assertThat(api.only().header("Authorization")).isEqualTo("DPoP AGENT");
        assertThat(Jws.decode(api.only().header("DPoP")).claims()).containsEntry("ath", DpopProofSigner.ath("AGENT"))
            .containsEntry("htu", api.url() + "/data");
    }
}
