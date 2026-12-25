package io.lumoauth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.fasterxml.jackson.databind.JsonNode;
import io.lumoauth.internal.ApiRequest;
import io.lumoauth.internal.CurrentSpan;
import io.lumoauth.jose.DpopProofSigner;
import io.lumoauth.model.ApprovalImpact;
import io.lumoauth.model.ApprovalRequest;
import io.lumoauth.model.WaitOptions;
import io.lumoauth.support.ContractFiles;
import io.lumoauth.support.FakeServer.Reply;
import io.lumoauth.support.RecordingHttpClient;
import io.lumoauth.support.RecordingHttpClient.Sent;
import io.opentelemetry.api.trace.Span;
import io.opentelemetry.api.trace.SpanContext;
import io.opentelemetry.api.trace.TraceFlags;
import io.opentelemetry.api.trace.TraceState;
import io.opentelemetry.context.Scope;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/** The {@code traceparent} header of every request, driven by {@code sdk-contract/vectors/trace-context.json}. */
class TraceContextVectorTest {

    private static final String BASE = "https://app.lumoauth.dev";

    private JsonNode vector;
    private RecordingHttpClient http;

    @BeforeEach
    void load() {
        assumeTrue(ContractFiles.dir().isPresent(), "sdk-contract is not checked out");
        vector = ContractFiles.load("vectors/trace-context.json");
        http = new RecordingHttpClient();
    }

    private LumoAuth.Builder client() {
        return LumoAuth.builder().baseUrl(BASE).orgId("acme").apiKey("k").httpClient(http);
    }

    private static Scope span(JsonNode span) {
        return Span.wrap(SpanContext.create(span.get("trace_id").asText(), span.get("span_id").asText(),
            span.get("sampled").asBoolean() ? TraceFlags.getSampled() : TraceFlags.getDefault(), TraceState.getDefault()))
            .makeCurrent();
    }

    @Test
    void validValuesGiveTheirTraceIdAndAreSentInLowerCase() {
        assertThat(vector.get("header").asText()).isEqualTo(TraceContext.HEADER);
        for (JsonNode c : vector.get("valid")) {
            String value = c.get("value").asText();
            assertThat(TraceContext.isValid(value)).as(value).isTrue();
            assertThat(TraceContext.traceIdOf(value)).contains(c.get("trace_id").asText());
            String sentAs = c.has("sent_as") ? c.get("sent_as").asText() : value;
            assertThat(TraceContext.normalize(value)).isEqualTo(sentAs);
        }
    }

    @Test
    void invalidValuesAreNeverSent() {
        for (JsonNode c : vector.get("invalid")) {
            String value = c.asText();
            assertThat(TraceContext.isValid(value)).as(value).isFalse();
            assertThat(TraceContext.traceIdOf(value)).isEmpty();
            assertThat(TraceContext.normalize(value)).isNull();

            // As the call argument and as the provider's value: the request carries a new, valid header.
            RecordingHttpClient recorder = new RecordingHttpClient().queue(Reply.json(Map.of("allowed", true)));
            LumoAuth lumo = LumoAuth.builder().baseUrl(BASE).orgId("acme").apiKey("k").httpClient(recorder)
                .traceparentProvider(() -> value).build();
            lumo.agents().ask("files:read", null, value);
            String sent = recorder.only().header("traceparent");
            assertThat(sent).matches(vector.at("/started/pattern").asText());
            assertThat(recorder.only().headers().keySet()).noneMatch(name -> name.equalsIgnoreCase("X-Injected"));
        }
        assertThat(TraceContext.isValid(null)).isFalse();
    }

    @Test
    void aSpanBecomesAHeaderWithItsIdsAndItsSampledFlag() {
        for (JsonNode c : vector.get("from_span")) {
            String header = TraceContext.fromSpan(c.get("trace_id").asText(), c.get("span_id").asText(), c.get("sampled").asBoolean());
            if (c.get("header").isNull()) {
                assertThat(header).isNull();
            } else {
                assertThat(header).isEqualTo(c.get("header").asText());
            }
            // The same through the OpenTelemetry API, which the tests have on the class path.
            try (Scope ignored = span(c)) {
                assertThat(CurrentSpan.traceparent()).isEqualTo(c.get("header").isNull() ? null : c.get("header").asText());
            }
        }
        assertThat(CurrentSpan.openTelemetryPresent()).isTrue();
        assertThat(CurrentSpan.traceparent()).isNull();
    }

    @Test
    void aTraceThatTheSdkStartsIsRandomAndNotMarkedAsSampled() {
        Pattern pattern = Pattern.compile(vector.at("/started/pattern").asText());
        Set<String> ids = new HashSet<>();
        for (int i = 0; i < 50; i++) {
            String value = TraceContext.newTraceparent();
            assertThat(value).matches(pattern);
            ids.add(TraceContext.traceIdOf(value).orElseThrow());
        }
        assertThat(ids).hasSize(50);
    }

    @Test
    void theFirstSourceWithAValidValueDecides() {
        for (JsonNode c : vector.get("precedence_cases")) {
            http = new RecordingHttpClient().queue(Reply.json(Map.of("allowed", true)));
            String provided = c.get("provider").isNull() ? null : c.get("provider").asText();
            LumoAuth lumo = provided == null ? client().build() : client().traceparentProvider(() -> provided).build();
            String argument = c.get("call_argument").isNull() ? null : c.get("call_argument").asText();
            Scope scope = c.get("span").isNull() ? null : span(c.get("span"));
            try {
                lumo.agents().ask("files:read", null, argument);
            } finally {
                if (scope != null) {
                    scope.close();
                }
            }
            String sent = http.only().header("traceparent");
            assertThat(TraceContext.isValid(sent)).isTrue();
            String wanted = c.get("sent_trace_id").asText();
            if (wanted.equals("new")) {
                assertThat(sent).matches(vector.at("/started/pattern").asText());
            } else {
                assertThat(TraceContext.traceIdOf(sent)).contains(wanted);
            }
        }
    }

    @Test
    void aSourceThatFailsOrGivesNothingIsSkipped() {
        http.queue(Reply.json(Map.of("allowed", true)), Reply.json(Map.of("allowed", true)));
        client().traceparentProvider(() -> {
            throw new IllegalStateException("no tracer");
        }).build().agents().ask("files:read");
        client().traceparentProvider(() -> null).build().agents().ask("files:read");
        for (Sent sent : http.requests()) {
            assertThat(sent.header("traceparent")).matches(vector.at("/started/pattern").asText());
        }
    }

    @Test
    void everyRequestOfRequireCarriesOneTraceId() {
        http.queue(Reply.json(Map.of("approval_token", "tok", "status", "pending")),
            Reply.json(Map.of("status", "pending")), Reply.json(Map.of("status", "pending")),
            Reply.json(Map.of("status", "approved")), Reply.json(Map.of("redeemed", true, "use", 1)));
        client().build().approvals().require(
            ApprovalRequest.builder("wire-1", "Wire $4,500", "ada@acme.com").impact(ApprovalImpact.HIGH).build(),
            WaitOptions.of(Duration.ofMillis(2), Duration.ofSeconds(10)));
        // The create call, three status calls and the redemption.
        assertThat(http.requests()).hasSize(5);
        List<String> values = http.requests().stream().map(sent -> sent.header("traceparent")).toList();
        assertThat(values.stream().map(value -> TraceContext.traceIdOf(value).orElseThrow()).distinct()).hasSize(1);
        // Each request may carry its own parent id.
        assertThat(values.stream().distinct().count()).isGreaterThan(1);

        // Two calls are two traces.
        http.queue(Reply.json(Map.of("allowed", true)));
        client().build().agents().ask("files:read");
        assertThat(TraceContext.traceIdOf(http.last().header("traceparent")))
            .isNotEqualTo(TraceContext.traceIdOf(values.get(0)));
    }

    @Test
    void theRetryAfterADpopNonceKeepsTheTraceIdAndTheProofDoesNotCoverTheHeader() {
        http.queue(Reply.json(401, Map.of("error", "use_dpop_nonce")).header("DPoP-Nonce", "n-1")
                .header("WWW-Authenticate", "DPoP error=\"use_dpop_nonce\""),
            Reply.json(Map.of("allowed", true)));
        LumoAuth lumo = LumoAuth.builder().baseUrl(BASE).orgId("acme").tokenProvider(() -> "at-1")
            .dpop(DpopProofSigner.generate()).httpClient(http).build();
        lumo.agents().ask("files:read");
        assertThat(http.requests()).hasSize(2);
        assertThat(TraceContext.traceIdOf(http.requests().get(0).header("traceparent")))
            .isEqualTo(TraceContext.traceIdOf(http.requests().get(1).header("traceparent")));
        Map<String, Object> proof = io.lumoauth.jose.Jws.decode(http.last().header("DPoP")).claims();
        assertThat(proof.toString()).doesNotContain("traceparent");
    }

    @Test
    void aHeaderThatTheCallerSetIsKept() {
        String own = "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01";
        http.queue(Reply.json(Map.of("ok", true)), Reply.json(Map.of("ok", true)));
        // On the one request.
        LumoAuth lumo = client().traceparentProvider(TraceContext::newTraceparent).build();
        lumo.transport().sendNode("GET", "/orgs/acme/api/v1/userinfo", ApiRequest.empty().header("traceparent", own));
        assertThat(http.last().header("traceparent")).isEqualTo(own);
        // On every request of the client.
        client().header("Traceparent", own).build().transport().sendNode("GET", "/orgs/acme/api/v1/userinfo", ApiRequest.empty());
        assertThat(http.last().header("traceparent")).isEqualTo(own);
    }

    @Test
    void aRequestToAnotherServerCarriesNoHeader() {
        http.queue(Reply.json(Map.of("ok", true)));
        client().build().transport().sendNode("GET", "https://other.example/.well-known/x", ApiRequest.empty().external());
        assertThat(http.only().header("traceparent")).isNull();
    }

    @Test
    void theAgentClientAndItsTokenRequestCarryTheHeader() {
        http.queue(Reply.json(Map.of("access_token", "at-1", "token_type", "Bearer", "expires_in", 900)),
            Reply.json(Map.of("allowed", true)));
        String provided = "00-33333333333333333333333333333333-4444444444444444-01";
        LumoAgent agent = LumoAgent.builder().baseUrl(BASE).orgId("acme").clientId("agt_1").clientSecret("s")
            .httpClient(http).traceparentProvider(() -> provided).build();
        agent.ask("files:read");
        assertThat(http.requests()).hasSize(2);
        for (Sent sent : http.requests()) {
            assertThat(TraceContext.traceIdOf(sent.header("traceparent"))).contains("33333333333333333333333333333333");
        }
    }
}
