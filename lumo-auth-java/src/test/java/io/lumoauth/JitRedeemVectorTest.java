package io.lumoauth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.fasterxml.jackson.databind.JsonNode;
import io.lumoauth.errors.LumoAuthApiException;
import io.lumoauth.errors.LumoAuthLimitExceededException;
import io.lumoauth.errors.LumoAuthRateLimitException;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.internal.Json;
import io.lumoauth.jose.DpopProofSigner;
import io.lumoauth.model.JitRedemption;
import io.lumoauth.model.JitRedemptionRequest;
import io.lumoauth.support.ContractFiles;
import io.lumoauth.support.FakeServer.Reply;
import io.lumoauth.support.RecordingHttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

/** Runs {@code sdk-contract/vectors/jit-redeem.json}: every request case and every answer case of {@code jit().redeem}. */
class JitRedeemVectorTest {

    private static final String URL = "https://app.lumoauth.dev/orgs/acme/api/v1/jit/redeem";
    private static final String GRANT = "9e0c27d4a1b35f6c8d7e2f4a6b8c0d1e";

    private static JsonNode vector() {
        assumeTrue(ContractFiles.dir().isPresent(), "sdk-contract is not checked out");
        return ContractFiles.load("vectors/jit-redeem.json");
    }

    /** A client with its own access token and a DPoP signer: neither may go with a JIT token. */
    private static LumoAuth client(RecordingHttpClient http) {
        return LumoAuth.builder().baseUrl("https://app.lumoauth.dev").orgId("acme").apiKey(null)
            .tokenProvider(() -> "AGENT_ACCESS_TOKEN").dpop(DpopProofSigner.generate()).httpClient(http).build();
    }

    private static Map<String, Object> json(RecordingHttpClient.Sent sent) {
        return Json.toMap(Json.parse(sent.body().getBytes(StandardCharsets.UTF_8), "request"));
    }

    private static JitRedemptionRequest request(JsonNode input) {
        JitRedemptionRequest request = input.has("token")
            ? JitRedemptionRequest.withToken(input.get("token").asText())
            : JitRedemptionRequest.forGrant(input.has("grant_id") ? input.get("grant_id").asText() : null);
        if (input.has("call_sha256")) {
            request = request.callSha256(input.get("call_sha256").asText());
        }
        if (input.has("amount")) {
            request = request.amount(input.get("amount").asText(), input.has("currency") ? input.get("currency").asText() : null);
        }
        return request;
    }

    @TestFactory
    Stream<DynamicTest> everyRequestCase() {
        List<DynamicTest> tests = new ArrayList<>();
        for (JsonNode c : vector().get("request_cases")) {
            JsonNode input = c.get("input");
            if (input.has("amount") && input.get("amount").isNumber()) {
                // The amount parameter is a String: a number does not compile.
                continue;
            }
            tests.add(DynamicTest.dynamicTest(c.get("name").asText(), () -> {
                RecordingHttpClient http = new RecordingHttpClient().queue(Reply.json(200, Map.of("redeemed", true, "use", 1)));
                Throwable thrown = catchThrowable(() -> client(http).jit().redeem(request(input)));
                if (c.has("raises")) {
                    assertThat(thrown).isInstanceOf(LumoAuthValidationException.class);
                    assertThat(http.requests()).hasSize(c.get("requests").asInt());
                    return;
                }
                assertThat(thrown).isNull();
                RecordingHttpClient.Sent sent = http.only();
                assertThat(sent.method()).isEqualTo("POST");
                assertThat(sent.url()).isEqualTo(URL);
                assertThat(json(sent)).isEqualTo(Json.toMap(c.get("body")));
                if (input.has("token")) {
                    // The JIT token is the only credential: no token of the client and no DPoP proof.
                    assertThat(sent.header("Authorization")).isEqualTo(c.get("authorization").asText());
                    assertThat(sent.header("DPoP")).isNull();
                    assertThat(sent.header("X-API-Key")).isNull();
                    assertThat(sent.body()).doesNotContain("grant_id");
                } else {
                    assertThat(sent.header("Authorization")).isEqualTo("DPoP AGENT_ACCESS_TOKEN");
                    assertThat(sent.header("DPoP")).isNotNull();
                }
            }));
        }
        assertThat(tests).hasSize(4);
        return tests.stream();
    }

    @TestFactory
    Stream<DynamicTest> everyAnswerCase() {
        List<DynamicTest> tests = new ArrayList<>();
        JsonNode cases = vector().get("answer_cases");
        assertThat(cases).hasSize(14);
        int index = 0;
        for (JsonNode c : cases) {
            String name = (++index) + ": " + (c.has("status") ? c.get("status").asText() + " " + c.get("body") : "transport error");
            tests.add(DynamicTest.dynamicTest(name, () -> {
                Reply reply;
                if (c.path("transport_error").asBoolean(false)) {
                    reply = RecordingHttpClient.UNREACHABLE;
                } else {
                    reply = Reply.json(c.get("status").asInt(), Json.encodeToString(c.get("body")));
                    if (c.has("headers")) {
                        for (Map.Entry<String, JsonNode> header : c.get("headers").properties()) {
                            reply = reply.header(header.getKey(), header.getValue().asText());
                        }
                    }
                }
                RecordingHttpClient http = new RecordingHttpClient().queue(reply);
                AtomicReference<JitRedemption> returned = new AtomicReference<>();
                Throwable thrown = catchThrowable(() -> returned.set(
                    client(http).jit().redeem(JitRedemptionRequest.forGrant(GRANT))));
                // One request, whatever the answer: a second one could spend a second use.
                assertThat(http.requests()).hasSize(1);
                if (c.has("returns")) {
                    assertThat(thrown).isNull();
                    JitRedemption redemption = returned.get();
                    assertThat(redemption.use()).isEqualTo(c.at("/returns/use").asInt());
                    assertThat(redemption.maxUses()).isEqualTo(c.at("/returns/max_uses").asInt());
                    assertThat(redemption.usesRemaining()).isEqualTo(c.at("/returns/uses_remaining").asInt());
                    assertThat(redemption.grantId()).isEqualTo(GRANT);
                    assertThat(redemption.agentId()).isEqualTo("agt_0123456789abcdef");
                    assertThat(redemption.taskId()).isEqualTo("refund-8841");
                    assertThat(redemption.expiresAt()).isEqualTo("2026-12-24T10:10:00+00:00");
                    return;
                }
                assertThat(returned.get()).as("no redemption is returned").isNull();
                String raises = c.get("raises").asText();
                assertThat(thrown).isInstanceOf(
                    Class.forName("io.lumoauth.errors." + raises.substring(0, raises.length() - "Error".length()) + "Exception"));
                if (c.has("code")) {
                    assertThat(((LumoAuthApiException) thrown).code()).isEqualTo(c.get("code").asText());
                }
                if (c.at("/body/error_description").isTextual()) {
                    assertThat(thrown).hasMessage(c.at("/body/error_description").asText());
                }
                if (c.has("retry_after")) {
                    assertThat(((LumoAuthRateLimitException) thrown).retryAfter())
                        .contains(Duration.ofSeconds(c.get("retry_after").asLong()));
                    assertThat(((LumoAuthLimitExceededException) thrown).limit()).containsEntry("id", "lim_1")
                        .containsEntry("window", "day");
                }
            }));
        }
        return tests.stream();
    }

    @Test
    void wrongValuesNeverLeaveTheProcess() {
        RecordingHttpClient http = new RecordingHttpClient();
        LumoAuth lumo = client(http);
        String digest = CallDigest.of("create_refund", Map.of("order_id", "order_8841"));
        assertThatThrownBy(() -> lumo.jit().redeem(null)).isInstanceOf(LumoAuthValidationException.class);
        assertThatThrownBy(() -> lumo.jit().redeem(JitRedemptionRequest.forGrant(" ")))
            .isInstanceOf(LumoAuthValidationException.class);
        assertThatThrownBy(() -> lumo.jit().redeem(JitRedemptionRequest.withToken("")))
            .isInstanceOf(LumoAuthValidationException.class);
        assertThatThrownBy(() -> lumo.jit().redeem(new JitRedemptionRequest("JIT_TOKEN", GRANT, null, null, null)))
            .isInstanceOf(LumoAuthValidationException.class);
        assertThatThrownBy(() -> lumo.jit().redeem(JitRedemptionRequest.forGrant(GRANT).callSha256(digest.substring(1))))
            .isInstanceOf(LumoAuthValidationException.class);
        assertThatThrownBy(() -> lumo.jit().redeem(JitRedemptionRequest.forGrant(GRANT).amount("50.00", null)))
            .isInstanceOf(LumoAuthValidationException.class);
        assertThatThrownBy(() -> lumo.jit().redeem(JitRedemptionRequest.forGrant(GRANT).amount("50.00", "usd")))
            .isInstanceOf(LumoAuthValidationException.class);
        assertThatThrownBy(() -> lumo.jit().redeem(JitRedemptionRequest.forGrant(GRANT).amount(null, "USD")))
            .isInstanceOf(LumoAuthValidationException.class);
        assertThat(http.requests()).isEmpty();
    }

    @Test
    void theCallFormComputesTheDigest() {
        RecordingHttpClient http = new RecordingHttpClient().queue(Reply.json(200, Map.of("redeemed", true, "use", 2)));
        JitRedemption redemption = client(http).jit().redeem(
            JitRedemptionRequest.withToken("JIT_TOKEN").call("send_email", Map.of("to", "cfo@example.com", "subject", "Q4")));
        assertThat(redemption.use()).isEqualTo(2);
        assertThat(json(http.only())).isEqualTo(
            Map.of("call_sha256", "508c30d8b2802807a0dd2a6b372b8ed7b57b62639e2da54827fffc388e1bfe1f"));
    }

    @Test
    void theJitTokenIsNeverInTheDebugFormOrInAnError() {
        JitRedemptionRequest request = JitRedemptionRequest.withToken("JIT_TOKEN_SECRET_VALUE").callSha256("nope");
        assertThat(request.toString()).doesNotContain("JIT_TOKEN_SECRET_VALUE");
        assertThatThrownBy(request::toBody).satisfies(e -> assertThat(e.getMessage()).doesNotContain("JIT_TOKEN_SECRET_VALUE"));
        RecordingHttpClient http = new RecordingHttpClient().queue(Reply.json(401, Map.of("error", "invalid_token")));
        Throwable thrown = catchThrowable(() -> client(http).jit().redeem(JitRedemptionRequest.withToken("JIT_TOKEN_SECRET_VALUE")));
        assertThat(String.valueOf(thrown)).doesNotContain("JIT_TOKEN_SECRET_VALUE");
    }

    @Test
    void anAgentWithAnApiKeyRedeemsAGrantByItsId() {
        RecordingHttpClient http = new RecordingHttpClient().queue(Reply.json(200, Map.of("redeemed", true, "use", 1)));
        LumoAgent agent = LumoAgent.builder().baseUrl("https://app.lumoauth.dev").orgId("acme")
            .apiKey("agk_northwind_demo_0001").httpClient(http).build();
        assertThat(agent.jit().redeem(JitRedemptionRequest.forGrant(GRANT).amount("50.00", "USD")).use()).isEqualTo(1);
        assertThat(http.only().header("Authorization")).isEqualTo("Bearer agk_northwind_demo_0001");
        assertThat(http.only().url()).isEqualTo(URL);
        assertThat(json(http.only())).isEqualTo(Map.of("grant_id", GRANT, "amount", "50.00", "currency", "USD"));
    }
}
