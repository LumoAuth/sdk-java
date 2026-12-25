package io.lumoauth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.fasterxml.jackson.databind.JsonNode;
import io.lumoauth.errors.LumoAuthApiException;
import io.lumoauth.errors.LumoAuthLimitExceededException;
import io.lumoauth.errors.LumoAuthNetworkException;
import io.lumoauth.errors.LumoAuthRateLimitException;
import io.lumoauth.errors.LumoAuthTooManyPendingApprovalsException;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.internal.Json;
import io.lumoauth.model.ApprovalRequest;
import io.lumoauth.model.ApprovalResult;
import io.lumoauth.model.WaitOptions;
import io.lumoauth.support.ContractFiles;
import io.lumoauth.support.FakeServer.Reply;
import io.lumoauth.support.RecordingHttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

/**
 * The {@code call_cases} of the contract vector approval-require: an approval that is bound to one
 * call, the redemption that {@code require} makes before it returns, and the two limit errors.
 */
class ApprovalCallVectorTest {

    private static final WaitOptions FAST = WaitOptions.of(Duration.ofMillis(2), Duration.ofSeconds(10));
    private static final String REDEEMED = "{\"redeemed\":true,\"use\":1,\"max_uses\":1,\"uses_remaining\":0,"
        + "\"expires_at\":\"2026-12-24T15:20:00+00:00\"}";

    private static LumoAuth client(RecordingHttpClient http) {
        return LumoAuth.builder().baseUrl("https://app.lumoauth.dev").orgId("acme").apiKey(null)
            .tokenProvider(() -> "AGENT_ACCESS_TOKEN").httpClient(http).build();
    }

    private static Map<String, Object> json(RecordingHttpClient.Sent sent) {
        return Json.toMap(Json.parse(sent.body().getBytes(StandardCharsets.UTF_8), "request"));
    }

    private static ApprovalRequest request(JsonNode input) {
        ApprovalRequest.Builder builder = ApprovalRequest.builder(input.get("task_id").asText(), input.get("reason").asText());
        if (input.has("authorization_details")) {
            builder.authorizationDetails(Json.toMap(input.get("authorization_details")));
        }
        if (input.has("call")) {
            JsonNode call = input.get("call");
            String name = call.has("name_length") ? "n".repeat(call.get("name_length").asInt()) : call.get("name").asText();
            builder.call(name, Json.toMap(call.get("arguments")));
        }
        if (input.has("redeem")) {
            builder.redeem(input.get("redeem").asBoolean());
        }
        return builder.build();
    }

    private static Reply reply(JsonNode answer) {
        Reply reply = Reply.json(answer.get("status").asInt(), Json.encodeToString(answer.get("body")));
        if (answer.has("headers")) {
            for (Map.Entry<String, JsonNode> header : answer.get("headers").properties()) {
                reply = reply.header(header.getKey(), header.getValue().asText());
            }
        }
        return reply;
    }

    @TestFactory
    Stream<DynamicTest> everyCallCase() {
        assumeTrue(ContractFiles.dir().isPresent(), "sdk-contract is not checked out");
        JsonNode cases = ContractFiles.load("vectors/approval-require.json").get("call_cases");
        assertThat(cases).hasSize(10);
        List<DynamicTest> tests = new ArrayList<>();
        for (JsonNode c : cases) {
            tests.add(DynamicTest.dynamicTest(c.get("name").asText(), () -> check(c)));
        }
        return tests.stream();
    }

    private static void check(JsonNode c) {
        RecordingHttpClient http = new RecordingHttpClient();
        JsonNode input = c.has("input") ? c.get("input") : Json.mapper().createObjectNode().put("task_id", "t").put("reason", "r");
        if (c.has("create_answer")) {
            http.queue(reply(c.get("create_answer")));
        } else {
            http.queue(Reply.json(201, Map.of("approval_token", "tok_1", "status", "pending")),
                Reply.json(200, Map.of("status", "approved", "approval_token", "tok_1")));
            http.queue(c.has("redeem_answer") ? reply(c.get("redeem_answer")) : Reply.json(200, REDEEMED));
        }
        Map<String, Object> callerFacts = input.has("authorization_details") ? Json.toMap(input.get("authorization_details")) : null;
        AtomicReference<ApprovalResult> returned = new AtomicReference<>();
        Throwable thrown = catchThrowable(() -> returned.set(client(http).approvals().require(request(input), FAST)));

        if (c.has("raises")) {
            assertThat(returned.get()).as("no result is returned").isNull();
            String expected = c.get("raises").asText();
            Class<?> type = switch (expected) {
                case "LumoAuthValidationError" -> LumoAuthValidationException.class;
                case "LumoAuthTooManyPendingApprovalsError" -> LumoAuthTooManyPendingApprovalsException.class;
                case "LumoAuthLimitExceededError" -> LumoAuthLimitExceededException.class;
                default -> LumoAuthApiException.class;
            };
            assertThat(thrown).isInstanceOf(type);
            if (c.has("code")) {
                assertThat(((LumoAuthApiException) thrown).code()).isEqualTo(c.get("code").asText());
            }
            if (c.has("requests")) {
                assertThat(http.requests()).hasSize(c.get("requests").asInt());
            }
            if (c.has("retry_after")) {
                assertThat(((LumoAuthRateLimitException) thrown).retryAfter())
                    .contains(Duration.ofSeconds(c.get("retry_after").asLong()));
                assertThat(thrown).isInstanceOf(LumoAuthRateLimitException.class);
            }
            if (c.has("create_answer")) {
                assertThat(thrown).hasMessage(c.at("/create_answer/body/error_description").asText());
            }
            if (c.has("limit_id")) {
                assertThat(((LumoAuthLimitExceededException) thrown).limit()).containsEntry("limit_id", c.get("limit_id").asText());
            }
            if (thrown instanceof LumoAuthTooManyPendingApprovalsException pending) {
                assertThat(pending.scope()).isEqualTo("agent");
                assertThat(pending.maxPending()).isEqualTo(10);
                assertThat(pending.pending()).isEqualTo(10);
            }
            if (c.has("redeem_answer")) {
                // The refused redemption is the third request, and no new approval is asked for.
                assertThat(http.requests()).hasSize(3);
                assertThat(thrown).hasMessage(c.at("/redeem_answer/body/error_description").asText());
            }
            return;
        }

        assertThat(thrown).isNull();
        Map<String, Object> created = json(http.requests().get(0));
        if (c.has("create_body_authorization_details")) {
            JsonNode expected = c.get("create_body_authorization_details");
            if (expected.isNull()) {
                assertThat(created).doesNotContainKey("authorization_details");
            } else {
                assertThat(created.get("authorization_details")).isEqualTo(Json.toMap(expected));
            }
        }
        if (c.has("digest")) {
            assertThat(request(input).callSha256()).isEqualTo(c.get("digest").asText());
        }
        if (c.has("redeem_body")) {
            assertThat(http.requests()).hasSize(3);
            assertThat(http.last().url()).endsWith("/agents/me/approvals/tok_1/redeem");
            assertThat(json(http.last())).isEqualTo(Json.toMap(c.get("redeem_body")));
            assertThat(returned.get().redemption().use()).isEqualTo(1);
            assertThat(returned.get().redemption().maxUses()).isEqualTo(1);
            assertThat(returned.get().redemption().usesRemaining()).isZero();
            assertThat(returned.get().redemption().expiresAt()).isEqualTo("2026-12-24T15:20:00+00:00");
        }
        if (c.has("redeem_requests")) {
            assertThat(http.requests()).as("create and one status call, no redemption").hasSize(2);
            assertThat(returned.get().redemption()).isNull();
            assertThat(returned.get().redeemed()).isFalse();
        }
        // The caller's object is never changed.
        if (callerFacts != null) {
            assertThat(Json.toMap(input.get("authorization_details"))).isEqualTo(callerFacts);
        }
    }

    @Test
    void theCallersFactsAreNotChangedWhenTheDigestIsAdded() {
        Map<String, Object> facts = new LinkedHashMap<>();
        facts.put("type", "refunds");
        facts.put("amount", "50.00");
        facts.put("currency", "USD");
        RecordingHttpClient http = new RecordingHttpClient().queue(
            Reply.json(201, Map.of("approval_token", "tok_1", "status", "pending")),
            Reply.json(200, Map.of("status", "approved")), Reply.json(200, REDEEMED));
        ApprovalRequest request = ApprovalRequest.builder("refund-1", "Refund order 8841")
            .authorizationDetails(facts).call("create_refund", Map.of("order_id", "order_8841")).build();
        client(http).approvals().require(request, FAST);

        assertThat(facts).containsOnlyKeys("type", "amount", "currency");
        assertThat(request.authorizationDetails()).doesNotContainKey("call_sha256");
        String digest = CallDigest.of("create_refund", Map.of("order_id", "order_8841"));
        assertThat(json(http.requests().get(0)).get("authorization_details"))
            .isEqualTo(Map.of("type", "refunds", "amount", "50.00", "currency", "USD", "call_sha256", digest));
        // A request that is bound to a call redeems the call, not the amount.
        assertThat(json(http.last())).isEqualTo(Map.of("call_sha256", digest));
    }

    @Test
    void theCallersOwnDigestIsKeptWhenItIsTheDigestOfTheCall() {
        String digest = CallDigest.of("send_email", Map.of("to", "cfo@example.com"));
        ApprovalRequest request = ApprovalRequest.builder("t", "r")
            .authorizationDetails(Map.of("type", "mail", "call_sha256", digest)).call("send_email", Map.of("to", "cfo@example.com")).build();
        assertThat(request.sentAuthorizationDetails()).isEqualTo(Map.of("type", "mail", "call_sha256", digest));
    }

    @Test
    void aCallNameIsOneTo128CharactersAndIsNeverCut() {
        RecordingHttpClient http = new RecordingHttpClient();
        for (String name : new String[] {"", "n".repeat(129)}) {
            Throwable thrown = catchThrowable(() -> client(http).approvals()
                .require(ApprovalRequest.builder("t", "r").call(name, Map.of()).build(), FAST));
            assertThat(thrown).isInstanceOf(LumoAuthValidationException.class);
        }
        assertThat(http.requests()).isEmpty();

        String longest = "n".repeat(128);
        http.queue(Reply.json(201, Map.of("approval_token", "tok_1", "status", "pending")),
            Reply.json(200, Map.of("status", "approved")), Reply.json(200, REDEEMED));
        client(http).approvals().require(ApprovalRequest.builder("t", "r").call(longest, null).build(), FAST);
        assertThat(json(http.requests().get(0)).get("authorization_details"))
            .isEqualTo(Map.of("type", longest, "call_sha256", CallDigest.of(longest, null)));
    }

    @Test
    void requestAndWaitSendsTheDigestAndNeverRedeems() {
        RecordingHttpClient http = new RecordingHttpClient().queue(
            Reply.json(201, Map.of("approval_token", "tok_1", "status", "pending")), Reply.json(200, Map.of("status", "approved")));
        ApprovalResult outcome = client(http).approvals().requestAndWait(
            ApprovalRequest.builder("t", "r").call("send_email", Map.of("to", "cfo@example.com", "subject", "Q4")).build(), FAST);
        assertThat(outcome.approved()).isTrue();
        assertThat(outcome.redemption()).isNull();
        assertThat(http.requests()).hasSize(2);
        assertThat(json(http.requests().get(0)).get("authorization_details")).isEqualTo(Map.of("type", "send_email",
            "call_sha256", "508c30d8b2802807a0dd2a6b372b8ed7b57b62639e2da54827fffc388e1bfe1f"));
    }

    @Test
    void aFailedRedemptionStopsTheActionAndIsNotRepeated() {
        for (Reply failure : List.of(RecordingHttpClient.UNREACHABLE, Reply.json(429, Map.of("error", "rate_limit_exceeded")),
            Reply.json(200, Map.of("redeemed", "true")), Reply.json(201, Map.of("redeemed", true)), Reply.json(500, Map.of()))) {
            RecordingHttpClient http = new RecordingHttpClient().queue(
                Reply.json(201, Map.of("approval_token", "tok_1", "status", "pending")),
                Reply.json(200, Map.of("status", "approved")), failure);
            AtomicReference<ApprovalResult> returned = new AtomicReference<>();
            Throwable thrown = catchThrowable(() -> returned.set(
                client(http).approvals().require(ApprovalRequest.builder("t", "r").build(), FAST)));
            assertThat(returned.get()).isNull();
            assertThat(thrown).isNotNull();
            assertThat(http.requests()).hasSize(3);
            if (failure == RecordingHttpClient.UNREACHABLE) {
                assertThat(thrown).isInstanceOf(LumoAuthNetworkException.class);
            }
        }
    }

    @Test
    void theCreatedRequestIsGivenToTheCallerBeforeTheWait() {
        RecordingHttpClient http = new RecordingHttpClient().queue(
            Reply.json(201, Map.of("approval_token", "tok_1", "status", "pending",
                "approval_url", "https://app.lumoauth.dev/account/agent-actions/tok_1")),
            Reply.json(200, Map.of("status", "approved")), Reply.json(200, REDEEMED));
        List<String> seen = new ArrayList<>();
        client(http).approvals().require(ApprovalRequest.builder("t", "r").build(), FAST, created -> {
            seen.add(created.approvalUrl());
            assertThat(http.requests()).as("called before the first status call").hasSize(1);
        });
        assertThat(seen).containsExactly("https://app.lumoauth.dev/account/agent-actions/tok_1");
    }
}
