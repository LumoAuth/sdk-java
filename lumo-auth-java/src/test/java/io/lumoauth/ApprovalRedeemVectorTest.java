package io.lumoauth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.fasterxml.jackson.databind.JsonNode;
import io.lumoauth.errors.LumoAuthApiException;
import io.lumoauth.errors.LumoAuthApprovalDeniedException;
import io.lumoauth.errors.LumoAuthNetworkException;
import io.lumoauth.errors.LumoAuthRateLimitException;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.internal.Json;
import io.lumoauth.model.ApprovalImpact;
import io.lumoauth.model.ApprovalRedemption;
import io.lumoauth.model.ApprovalRedemptionRequest;
import io.lumoauth.model.ApprovalRequest;
import io.lumoauth.model.ApprovalResult;
import io.lumoauth.support.ContractFiles;
import io.lumoauth.support.RecordingHttpClient;
import io.lumoauth.support.FakeServer.Reply;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

/**
 * Owner approval, the facts of an action and the redeem call, driven by {@code create_cases} and
 * {@code redeem_cases} of the contract vector approval-require.
 */
class ApprovalRedeemVectorTest {

    private static final String API = "https://app.lumoauth.dev/orgs/acme/api/v1";

    private RecordingHttpClient http;
    private LumoAuth lumo;
    private JsonNode vector;

    @BeforeEach
    void start() {
        assumeTrue(ContractFiles.dir().isPresent(), "sdk-contract is not checked out");
        vector = ContractFiles.load("vectors/approval-require.json");
        http = new RecordingHttpClient();
        lumo = LumoAuth.builder().baseUrl("https://app.lumoauth.dev").orgId("acme").apiKey(null)
            .tokenProvider(() -> "AGENT_ACCESS_TOKEN").httpClient(http).build();
    }

    private static Map<String, Object> json(RecordingHttpClient.Sent sent) {
        return Json.toMap(Json.parse(sent.body().getBytes(StandardCharsets.UTF_8), "request"));
    }

    private static ApprovalRequest request(JsonNode input) {
        ApprovalRequest.Builder builder = ApprovalRequest.builder(input.get("task_id").asText(), input.get("reason").asText());
        if (input.has("impact")) {
            builder.impact(ApprovalImpact.valueOf(input.get("impact").asText().toUpperCase(java.util.Locale.ROOT)));
        }
        if (input.has("on_behalf_of")) {
            builder.onBehalfOf(input.get("on_behalf_of").asText());
        }
        if (input.has("expires_in")) {
            builder.expiresIn(input.get("expires_in").asInt());
        }
        if (input.has("authorization_details") && input.get("authorization_details").isObject()) {
            builder.authorizationDetails(Json.toMap(input.get("authorization_details")));
        }
        return builder.build();
    }

    @Test
    void theCreateStepSendsWhatTheCallerGaveAndExposesTheAnswer() {
        int ran = 0;
        for (JsonNode c : vector.get("create_cases")) {
            if (!c.has("body")) {
                continue;
            }
            ran++;
            http = new RecordingHttpClient();
            lumo = LumoAuth.builder().baseUrl("https://app.lumoauth.dev").orgId("acme").apiKey(null)
                .tokenProvider(() -> "AGENT_ACCESS_TOKEN").httpClient(http).build();
            Map<String, Object> answer = c.has("answer") ? Json.toMap(c.get("answer"))
                : Map.of("approval_token", "tok_1", "status", "pending");
            http.queue(Reply.json(c.has("answer_status") ? c.get("answer_status").asInt() : 201, answer));

            ApprovalResult result = lumo.approvals().create(request(c.get("input")));

            String name = c.get("name").asText();
            assertThat(http.only().url()).as(name).isEqualTo(API + "/agents/me/approvals");
            Map<String, Object> wanted = Json.toMap(c.get("body"));
            Map<String, Object> sent = json(http.only());
            if (!wanted.containsKey("impact")) {
                sent.remove("impact");
            }
            assertThat(sent).as(name).isEqualTo(wanted);
            if (c.has("result") && c.get("result").isObject()) {
                JsonNode r = c.get("result");
                assertThat(result.token()).as(name).isEqualTo(r.get("token").asText());
                assertThat(result.delivery()).as(name).isEqualTo(Json.convert(r.get("delivery"), List.class, "delivery"));
                assertThat(result.approvalUrl()).as(name).isEqualTo(r.get("approval_url").asText());
                assertThat(result.maxUses()).as(name).isEqualTo(r.get("max_uses").asInt());
                // The page address holds the approval token: the debug form does not show it.
                assertThat(result.toString()).doesNotContain("tok_1");
            }
        }
        assertThat(ran).isGreaterThanOrEqualTo(2);
    }

    @Test
    void ownerApprovalSendsNoUserAndAnEmptyUserIsRefused() {
        http.queue(Reply.json(201, Map.of("approval_token", "tok_1", "status", "pending")),
            Reply.json(Map.of("status", "approved", "max_uses", 1, "uses_remaining", 1, "redeemable_until", "2026-12-24T15:20:00+00:00")),
            Reply.json(Map.of("redeemed", true, "use", 1, "max_uses", 1, "uses_remaining", 0)));
        ApprovalResult approved = lumo.approvals().require(ApprovalRequest.builder("email-summary-doc-001", "Email the summary").build());
        assertThat(approved.redemption().usesRemaining()).isZero();
        assertThat(http.requests()).hasSize(3);
        assertThat(json(http.requests().get(2))).isEmpty();

        assertThat(json(http.requests().get(0))).doesNotContainKey("on_behalf_of").doesNotContainKey("authorization_details")
            .doesNotContainKey("expires_in");
        assertThat(approved.approved()).isTrue();
        assertThat(approved.maxUses()).isEqualTo(1);
        assertThat(approved.usesRemaining()).isEqualTo(1);
        assertThat(approved.redeemableUntil()).isEqualTo("2026-12-24T15:20:00+00:00");

        int before = http.requests().size();
        assertThatThrownBy(() -> lumo.approvals().create(ApprovalRequest.builder("t", "r", "").build()))
            .isInstanceOf(LumoAuthValidationException.class);
        assertThatThrownBy(() -> lumo.approvals().create(ApprovalRequest.builder("t", "r").expiresIn(0).build()))
            .isInstanceOf(LumoAuthValidationException.class);
        assertThat(http.requests()).hasSize(before);
        // The facts are sent as the caller wrote them: an amount stays text.
        http.queue(Reply.json(201, Map.of("approval_token", "tok_2", "status", "pending")));
        lumo.approvals().create(ApprovalRequest.builder("t", "r").authorizationDetails(Map.of("type", "refunds", "amount", "50.00")).build());
        assertThat(http.last().body()).contains("\"amount\":\"50.00\"");
    }

    @Test
    void redeemReturnsOnlyForARecordedUseAndIsSentOnce() {
        int ran = 0;
        for (JsonNode c : vector.get("redeem_cases")) {
            String name = c.get("name").asText();
            JsonNode input = c.get("input");
            if (input.has("amount") && !input.get("amount").isTextual()) {
                continue;   // The amount is a String in Java: a caller cannot pass a number.
            }
            ran++;
            http = new RecordingHttpClient();
            lumo = LumoAuth.builder().baseUrl("https://app.lumoauth.dev").orgId("acme").apiKey(null)
                .tokenProvider(() -> "AGENT_ACCESS_TOKEN").httpClient(http).build();
            ApprovalRedemptionRequest facts = new ApprovalRedemptionRequest(
                input.has("call_sha256") ? input.get("call_sha256").asText() : null,
                input.has("amount") ? input.get("amount").asText() : null,
                input.has("currency") ? input.get("currency").asText() : null);
            String token = c.get("token").asText();
            if (c.has("transport_error")) {
                http.queue(RecordingHttpClient.UNREACHABLE);
            } else if (c.has("answer_text")) {
                http.queue(Reply.text(c.get("answer_status").asInt(), c.get("answer_text").asText()));
            } else if (c.has("answer")) {
                Reply reply = Reply.json(c.get("answer_status").asInt(), Json.toMap(c.get("answer")));
                http.queue(c.at("/answer/retry_after").isNumber() ? reply.header("Retry-After", c.at("/answer/retry_after").asText()) : reply);
            }
            JsonNode expected = c.get("result");
            if (expected.isObject()) {
                ApprovalRedemption redemption = lumo.approvals().redeem(token, facts);
                assertThat(http.only().method()).as(name).isEqualTo(c.at("/request/method").asText());
                assertThat(http.only().url()).as(name).isEqualTo(API + c.at("/request/path_suffix").asText());
                assertThat(json(http.only())).as(name).isEqualTo(Json.toMap(c.at("/request/body")));
                assertThat(http.only().header("Authorization")).isEqualTo("Bearer AGENT_ACCESS_TOKEN");
                assertThat(redemption.use()).as(name).isEqualTo(expected.get("use").asInt());
                if (expected.has("max_uses")) {
                    assertThat(redemption.maxUses()).isEqualTo(expected.get("max_uses").asInt());
                    assertThat(redemption.usesRemaining()).isEqualTo(expected.get("uses_remaining").asInt());
                    assertThat(redemption.expiresAt()).isEqualTo(expected.get("expires_at").asText());
                    assertThat(redemption.amount()).isEqualTo(c.at("/answer/amount").asText());
                    assertThat(redemption.currency()).isEqualTo(c.at("/answer/currency").asText());
                    assertThat(redemption.callSha256()).isEqualTo(c.at("/answer/call_sha256").asText());
                }
                continue;
            }
            Throwable thrown = catchThrowable(() -> lumo.approvals().redeem(token, facts));
            String wanted = expected.asText();
            assertThat(thrown).as(name).isNotNull();
            if (wanted.contains("before any request")) {
                assertThat(thrown).as(name).isInstanceOf(LumoAuthValidationException.class);
                assertThat(http.requests()).as(name).isEmpty();
                continue;
            }
            // One request only: a second one would spend a second use.
            assertThat(http.requests()).as(name).hasSize(1);
            if (c.has("transport_error")) {
                assertThat(thrown).as(name).isInstanceOf(LumoAuthNetworkException.class);
            } else if (c.get("answer_status").asInt() == 200) {
                assertThat(thrown).as(name).isInstanceOfAny(LumoAuthApprovalDeniedException.class, LumoAuthValidationException.class);
            } else {
                assertThat(thrown).as(name).isInstanceOf(LumoAuthApiException.class);
                LumoAuthApiException api = (LumoAuthApiException) thrown;
                assertThat(api.statusCode()).as(name).isEqualTo(c.get("answer_status").asInt());
                assertThat(api.code()).as(name).isEqualTo(c.at("/answer/error").asText());
                if (wanted.contains("LumoAuthRateLimitError")) {
                    assertThat(thrown).as(name).isInstanceOf(LumoAuthRateLimitException.class);
                }
            }
        }
        assertThat(ran).isGreaterThanOrEqualTo(14);
    }

    @Test
    void anAnswerThatIsNot200IsNotARecordedUse() {
        http.queue(Reply.json(202, Map.of("redeemed", true, "use", 1)));
        assertThatThrownBy(() -> lumo.approvals().redeem("tok_1")).isInstanceOf(LumoAuthApprovalDeniedException.class);
        assertThatThrownBy(() -> lumo.approvals().redeem("tok_1", ApprovalRedemptionRequest.forAmount("", "USD")))
            .isInstanceOf(LumoAuthValidationException.class);
        assertThat(http.requests()).hasSize(1);
    }
}
