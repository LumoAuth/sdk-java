package io.lumoauth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.fasterxml.jackson.databind.JsonNode;
import io.lumoauth.errors.LumoAuthApprovalDeniedException;
import io.lumoauth.errors.LumoAuthApprovalNotDeliveredException;
import io.lumoauth.errors.LumoAuthApprovalTimeoutException;
import io.lumoauth.errors.LumoAuthException;
import io.lumoauth.errors.LumoAuthNetworkException;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.internal.Json;
import io.lumoauth.model.AbacCheck;
import io.lumoauth.model.ApprovalImpact;
import io.lumoauth.model.ApprovalRequest;
import io.lumoauth.model.ApprovalResult;
import io.lumoauth.model.PermissionBulkCheck;
import io.lumoauth.model.WaitOptions;
import io.lumoauth.support.ContractFiles;
import io.lumoauth.support.FakeServer.Reply;
import io.lumoauth.support.RecordingHttpClient;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;
import java.util.stream.Stream;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

/**
 * Runs {@code sdk-contract/vectors/approval-require.json}: what {@code approvals().require} and
 * {@code approvals().requestAndWait} return and throw, and what every yes/no helper makes of an answer.
 */
class ApprovalRequireVectorTest {

    private static final String BASE = "https://app.lumoauth.dev";
    private static final WaitOptions FAST = WaitOptions.of(Duration.ofMillis(2), Duration.ofSeconds(10));
    private static final WaitOptions SHORT = WaitOptions.of(Duration.ofMillis(2), Duration.ofMillis(40));
    private static final ApprovalRequest REQUEST =
        ApprovalRequest.builder("wire-1", "Wire $4,500 to vendor INV-7741", "ada@acme.com").impact(ApprovalImpact.HIGH).build();

    private static final String REDEEMED = "{\"redeemed\":true,\"use\":1,\"max_uses\":1,\"uses_remaining\":0,"
        + "\"expires_at\":\"2026-12-24T15:20:00+00:00\"}";

    private static JsonNode vector() {
        assumeTrue(ContractFiles.dir().isPresent(), "sdk-contract not found");
        return ContractFiles.load("vectors/approval-require.json");
    }

    private static LumoAuth client(RecordingHttpClient http) {
        return LumoAuth.builder().baseUrl(BASE).orgId("acme").apiKey("k").httpClient(http).build();
    }

    private static Reply reply(JsonNode answer) {
        if (answer.path("transport_error").asBoolean(false)) {
            return RecordingHttpClient.UNREACHABLE;
        }
        return Reply.json(answer.get("status").asInt(), Json.encodeToString(answer.get("body")));
    }

    /** Queues the create answer and the polls of a case. A wait that ends while pending gets the last poll many times. */
    private static RecordingHttpClient queued(JsonNode testCase) {
        RecordingHttpClient http = new RecordingHttpClient();
        http.queue(reply(testCase.get("create")));
        for (JsonNode poll : testCase.get("polls")) {
            http.queue(reply(poll));
        }
        if (testCase.path("wait_ends").asBoolean(false)) {
            JsonNode polls = testCase.get("polls");
            for (int i = 0; i < 200; i++) {
                http.queue(reply(polls.get(polls.size() - 1)));
            }
        }
        return http;
    }

    private static Class<?> errorClass(String contractName) throws ClassNotFoundException {
        String name = contractName.substring(0, contractName.length() - "Error".length()) + "Exception";
        return Class.forName("io.lumoauth.errors." + name);
    }

    @TestFactory
    Stream<DynamicTest> requireFollowsEveryCase() {
        List<DynamicTest> tests = new ArrayList<>();
        for (JsonNode testCase : vector().get("cases")) {
            String name = testCase.get("name").asText();
            tests.add(DynamicTest.dynamicTest("require: " + name, () -> check(testCase, "require")));
            tests.add(DynamicTest.dynamicTest("requestAndWait: " + name, () -> check(testCase, "requestAndWait")));
        }
        return tests.stream();
    }

    private static void check(JsonNode testCase, String method) throws Exception {
        RecordingHttpClient http = queued(testCase);
        LumoAuth lumo = client(http);
        WaitOptions wait = testCase.path("wait_ends").asBoolean(false) ? SHORT : FAST;
        JsonNode expected = testCase.get(method);
        // require redeems one use after an approval: the third request of the approved case.
        boolean redeems = "require".equals(method) && "approved".equals(testCase.get("name").asText());
        if (redeems) {
            http.queue(Reply.json(200, REDEEMED));
        }
        AtomicReference<ApprovalResult> returned = new AtomicReference<>();
        Throwable thrown = catchThrowable(() -> returned.set("require".equals(method)
            ? lumo.approvals().require(REQUEST, wait)
            : lumo.approvals().requestAndWait(REQUEST, wait)));

        if (expected.has("raises")) {
            assertThat(returned.get()).as("no result is returned").isNull();
            assertThat(thrown).isInstanceOf(errorClass(expected.get("raises").asText()));
            if (expected.has("reason")) {
                assertThat(((LumoAuthApprovalNotDeliveredException) thrown).reason()).isEqualTo(expected.get("reason").asText());
            }
        } else {
            assertThat(thrown).isNull();
            JsonNode returns = expected.get("returns");
            ApprovalResult result = returned.get();
            assertThat(result.status()).isEqualTo(returns.get("status").asText());
            if (returns.has("token")) {
                assertThat(result.token()).isEqualTo(returns.get("token").asText());
            }
            if (returns.has("task_id")) {
                assertThat(result.taskId()).isEqualTo(returns.get("task_id").asText());
            }
            if (returns.has("approved")) {
                assertThat(result.approved()).isEqualTo(returns.get("approved").asBoolean());
            }
            if ("require".equals(method)) {
                assertThat(result.approved()).as("require returns only an approved result").isTrue();
                assertThat(result.redemption()).as("require returns with the redemption").isNotNull();
                assertThat(result.redemption().use()).isEqualTo(1);
                assertThat(http.last().url()).endsWith("/agents/me/approvals/apt_1/redeem");
                assertThat(http.last().body()).isEqualTo("{}");
            } else {
                assertThat(result.redemption()).as("requestAndWait never redeems").isNull();
            }
        }
        if (!testCase.path("wait_ends").asBoolean(false)) {
            // Nothing is retried into a result, and nothing is polled after the last answer of the case.
            assertThat(http.requests()).hasSize(1 + testCase.get("polls").size() + (redeems ? 1 : 0));
        }
        if (testCase.get("polls").isEmpty()) {
            assertThat(http.requests()).as("no poll without an approval").hasSize(1);
        }
    }

    @Test
    void theErrorsOfRequireCarryTheLastResultAndNameTheStatus() {
        JsonNode cases = vector().get("cases");
        for (JsonNode testCase : cases) {
            String name = testCase.get("name").asText();
            Throwable thrown = catchThrowable(() -> client(queued(testCase)).approvals()
                .require(REQUEST, testCase.path("wait_ends").asBoolean(false) ? SHORT : FAST));
            switch (name) {
                case "denied" -> assertThat(((LumoAuthApprovalDeniedException) thrown).approval().denied()).isTrue();
                case "expired" -> assertThat(((LumoAuthApprovalTimeoutException) thrown).approval().expired()).isTrue();
                case "wait_ends_while_pending" -> assertThat(((LumoAuthApprovalTimeoutException) thrown).approval().pending()).isTrue();
                case "cancelled_status" -> assertThat(thrown).hasMessageContaining("\"cancelled\"");
                case "unknown_status" -> {
                    assertThat(thrown).hasMessageContaining("\"APPROVED\"");
                    assertThat(((LumoAuthApprovalDeniedException) thrown).approval().approved()).isFalse();
                }
                case "missing_status" -> assertThat(thrown).hasMessageContaining("no status");
                default -> { }
            }
        }
    }

    @Test
    void aStatusThatIsNotAStringIsNeverApproval() {
        for (String status : List.of("true", "1", "[\"approved\"]", "{\"value\":\"approved\"}", "null")) {
            RecordingHttpClient http = new RecordingHttpClient()
                .queue(Reply.json(201, Map.of("approval_token", "apt_1", "status", "pending")))
                .queue(Reply.json(200, "{\"status\":" + status + ",\"approval_token\":\"apt_1\"}"));
            assertThatThrownBy(() -> client(http).approvals().require(REQUEST, FAST)).as(status)
                .isInstanceOf(LumoAuthApprovalDeniedException.class).hasMessageContaining("no status");

            RecordingHttpClient again = new RecordingHttpClient()
                .queue(Reply.json(201, Map.of("approval_token", "apt_1", "status", "pending")))
                .queue(Reply.json(200, "{\"status\":" + status + "}"));
            assertThatThrownBy(() -> client(again).approvals().requestAndWait(REQUEST, FAST)).as(status)
                .isInstanceOf(LumoAuthValidationException.class);
        }
    }

    @Test
    void anAnswer202IsNotDeliveredWhateverItsBodySays() {
        RecordingHttpClient http = new RecordingHttpClient()
            .queue(Reply.json(202, Map.of("approval_token", "apt_1", "status", "approved", "task_id", "wire-1")));
        assertThatThrownBy(() -> client(http).approvals().require(REQUEST, FAST))
            .isInstanceOfSatisfying(LumoAuthApprovalNotDeliveredException.class,
                e -> assertThat(e.reason()).isEqualTo(LumoAuthApprovalNotDeliveredException.REASON_EMAIL_FALLBACK_SENT));
        assertThat(http.requests()).hasSize(1);

        RecordingHttpClient create = new RecordingHttpClient().queue(Reply.empty(202));
        ApprovalResult created = client(create).approvals().create(REQUEST);
        assertThat(created.emailFallbackSent()).isTrue();
        assertThat(created.token()).isNull();
        assertThat(created.approved()).isFalse();
    }

    @Test
    void theCreateStepValidatesBeforeAnyRequest() {
        RecordingHttpClient http = new RecordingHttpClient();
        LumoAuth lumo = client(http);
        for (ApprovalRequest bad : List.of(
            ApprovalRequest.builder("", "reason", "ada@acme.com").build(),
            ApprovalRequest.builder("task", " ", "ada@acme.com").build())) {
            assertThatThrownBy(() -> lumo.approvals().require(bad, FAST)).isInstanceOf(LumoAuthValidationException.class);
            assertThatThrownBy(() -> lumo.approvals().requestAndWait(bad, FAST)).isInstanceOf(LumoAuthValidationException.class);
        }
        assertThat(http.requests()).isEmpty();
    }

    @Test
    void anInterruptedWaitNeverReturnsAResult() throws Exception {
        RecordingHttpClient http = new RecordingHttpClient()
            .queue(Reply.json(201, Map.of("approval_token", "apt_1", "status", "pending")));
        for (int i = 0; i < 50; i++) {
            http.queue(Reply.json(200, Map.of("status", "pending")));
        }
        LumoAuth lumo = client(http);
        AtomicReference<Throwable> thrown = new AtomicReference<>();
        AtomicReference<ApprovalResult> returned = new AtomicReference<>();
        AtomicReference<Boolean> flag = new AtomicReference<>();
        Thread thread = new Thread(() -> {
            try {
                returned.set(lumo.approvals().require(REQUEST, WaitOptions.of(Duration.ofSeconds(30), Duration.ofSeconds(60))));
            } catch (Throwable t) {
                thrown.set(t);
            }
            flag.set(Thread.currentThread().isInterrupted());
        });
        thread.start();
        while (http.requests().isEmpty() || thread.getState() != Thread.State.TIMED_WAITING) {
            Thread.sleep(5);
        }
        thread.interrupt();
        thread.join(5_000);
        assertThat(returned.get()).isNull();
        assertThat(thrown.get()).isInstanceOf(LumoAuthApprovalTimeoutException.class).hasCauseInstanceOf(InterruptedException.class);
        assertThat(flag.get()).as("the interrupt flag is kept").isTrue();
    }

    // ── Yes/no helpers ────────────────────────────────────────────────

    /** Every helper of the SDK that reduces an answer to a boolean. */
    private static Map<String, Function<LumoAuth, Boolean>> helpers() {
        Map<String, Function<LumoAuth, Boolean>> helpers = new LinkedHashMap<>();
        helpers.put("agents().isAllowed", lumo -> lumo.agents().isAllowed("invoices:send"));
        helpers.put("agents().isAllowed with context", lumo -> lumo.agents().isAllowed("invoices:send", Map.of("amount", 5)));
        helpers.put("agents().ask().allowed", lumo -> lumo.agents().ask("invoices:send").allowed());
        helpers.put("agents().authorizeMcpTool().allowed", lumo -> lumo.agents().authorizeMcpTool("mcp_1", "search").allowed());
        helpers.put("mcp().authorizeTool().allowed", lumo -> lumo.mcp().authorizeTool("mcp_1", "user", "42", "search").allowed());
        helpers.put("permissions().check", lumo -> lumo.permissions().check("documents.read"));
        helpers.put("permissions().checkDetailed().allowed", lumo -> lumo.permissions().checkDetailed("documents.read", null).allowed());
        helpers.put("permissions().checkAny", lumo -> lumo.permissions().checkAny(List.of("a.b", "c.d")));
        helpers.put("permissions().checkAll", lumo -> lumo.permissions().checkAll(List.of("a.b", "c.d")));
        helpers.put("zanzibar().check", lumo -> lumo.zanzibar().check("document:1", "viewer", "user:42"));
        helpers.put("zanzibar().isOwner", lumo -> lumo.zanzibar().isOwner("document:1", "user:42"));
        helpers.put("abac().isAllowed", lumo -> lumo.abac().isAllowed(AbacCheck.of("document", "read")));
        helpers.put("abac().check().allowed", lumo -> lumo.abac().check(AbacCheck.of("document", "read")).allowed());
        return helpers;
    }

    @TestFactory
    Stream<DynamicTest> aYesNoHelperIsTrueOnlyForTheJsonBooleanTrue() {
        List<DynamicTest> tests = new ArrayList<>();
        JsonNode cases = vector().get("allowed_answers").get("cases");
        helpers().forEach((name, helper) -> {
            for (JsonNode answer : cases) {
                String label = name + " <- " + Json.encodeToString(answer);
                tests.add(DynamicTest.dynamicTest(label, () -> {
                    RecordingHttpClient http = new RecordingHttpClient().queue(reply(answer));
                    LumoAuth lumo = client(http);
                    AtomicReference<Boolean> result = new AtomicReference<>();
                    Throwable thrown = catchThrowable(() -> result.set(helper.apply(lumo)));
                    JsonNode expected = answer.get("helper");
                    if (expected.isBoolean() && expected.booleanValue()) {
                        assertThat(thrown).isNull();
                        assertThat(result.get()).isTrue();
                    } else if (expected.isBoolean()) {
                        // False, or an error where the helper returns a decoded decision: never true.
                        if (thrown != null) {
                            assertThat(thrown).isInstanceOf(LumoAuthException.class);
                        } else {
                            assertThat(result.get()).isFalse();
                        }
                    } else {
                        assertThat(result.get()).as("no value for a failed call").isNull();
                        assertThat(thrown).isInstanceOf(LumoAuthException.class);
                        if (answer.path("transport_error").asBoolean(false)) {
                            assertThat(thrown).isInstanceOf(LumoAuthNetworkException.class);
                        }
                    }
                    assertThat(http.requests()).as("one request, no retry into a result").hasSize(1);
                }));
            }
        });
        return tests.stream();
    }

    @Test
    void theBooleanHelpersAnswerFalseForEveryAnswerOfAnotherShape() {
        // The helpers that return a boolean return false, without an exception, for a 200 answer that is not a decision.
        for (String body : List.of("{\"allowed\":\"true\"}", "{\"allowed\":1}", "{}", "[]", "{\"allowed\":null}",
            "{\"allowed\":[true]}", "{\"allowed\":{\"value\":true}}", "{\"Allowed\":true}", "\"true\"", "true")) {
            Map<String, Function<LumoAuth, Boolean>> strict = new LinkedHashMap<>(helpers());
            strict.keySet().removeIf(name -> name.endsWith(".allowed"));
            strict.forEach((name, helper) -> {
                RecordingHttpClient http = new RecordingHttpClient().queue(Reply.json(200, body));
                assertThat(helper.apply(client(http))).as(name + " <- " + body).isFalse();
            });
        }
    }

    @Test
    void aBulkCheckCountsOnlyTheJsonBooleanTrue() {
        RecordingHttpClient http = new RecordingHttpClient().queue(Reply.json(200,
            "{\"results\":{\"a.b\":true,\"c.d\":\"true\",\"e.f\":1,\"g.h\":false}}"));
        PermissionBulkCheck bulk = client(http).permissions().checkBulk(List.of("a.b", "c.d", "e.f", "g.h"));
        assertThat(bulk.results().get("a.b")).isTrue();
        assertThat(Boolean.TRUE.equals(bulk.results().get("c.d"))).isFalse();
        assertThat(Boolean.TRUE.equals(bulk.results().get("e.f"))).isFalse();
        assertThat(Boolean.TRUE.equals(bulk.results().get("g.h"))).isFalse();
    }
}
