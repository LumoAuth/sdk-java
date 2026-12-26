package io.lumoauth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.fasterxml.jackson.databind.JsonNode;
import io.lumoauth.aauth.Jwks;
import io.lumoauth.errors.LumoAuthApiException;
import io.lumoauth.errors.LumoAuthApprovalDeniedException;
import io.lumoauth.errors.LumoAuthApprovalTimeoutException;
import io.lumoauth.errors.LumoAuthConfigException;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.internal.CanonicalJson;
import io.lumoauth.internal.Env;
import io.lumoauth.internal.Json;
import io.lumoauth.jose.ClientAssertionSigner;
import io.lumoauth.jose.DpopProofSigner;
import io.lumoauth.jose.Jws;
import io.lumoauth.jose.SigningKey;
import io.lumoauth.model.BackchannelAuthorization;
import io.lumoauth.model.ClientAuthentication;
import io.lumoauth.model.CreateTaskRequest;
import io.lumoauth.model.IdentityAssertion;
import io.lumoauth.model.IdentityAssertionRequest;
import io.lumoauth.model.JitTask;
import io.lumoauth.model.RedeemIdentityAssertionRequest;
import io.lumoauth.model.TokenResponse;
import io.lumoauth.model.ToolCallReceipt;
import io.lumoauth.model.TransactionToken;
import io.lumoauth.model.TransactionTokenRequest;
import io.lumoauth.model.UserAuthorizationPoll;
import io.lumoauth.model.UserAuthorizationRequest;
import io.lumoauth.model.UserAuthorizationToken;
import io.lumoauth.resources.AuthResource;
import io.lumoauth.support.ContractFiles;
import io.lumoauth.support.FakeServer.Reply;
import io.lumoauth.support.RecordingHttpClient;
import io.lumoauth.support.RecordingHttpClient.Sent;
import io.lumoauth.verify.AccessTokenVerifier;
import io.lumoauth.verify.IssuerKeys;
import io.lumoauth.verify.TokenVerificationException;
import io.lumoauth.verify.TransactionTokenClaims;
import io.lumoauth.verify.TransactionTokenVerifier;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * The helpers of the agent client and of the auth namespace, driven by the contract vectors
 * tool-call-receipts, usage-tracking, agent-ciba, transaction-tokens and identity-assertion.
 */
class AgentHelpersVectorTest {

    private static final String BASE = "https://app.lumoauth.dev";
    private static final String API = BASE + "/orgs/acme/api/v1";
    private static final Reply AGENT_TOKEN = Reply.json(Map.of("access_token", "AGENT_ACCESS_TOKEN", "token_type", "Bearer",
        "expires_in", 900));

    private RecordingHttpClient http;
    private Instant now = Instant.parse("2026-12-24T10:00:00Z");
    private final List<Duration> sleeps = new ArrayList<>();

    @BeforeEach
    void start() {
        assumeTrue(ContractFiles.dir().isPresent(), "sdk-contract is not checked out");
        http = new RecordingHttpClient();
        Env.readFrom(name -> null);
    }

    @AfterEach
    void restore() {
        Env.readFrom(null);
    }

    private final Clock clock = new Clock() {
        @Override
        public Instant instant() {
            return now;
        }

        @Override
        public java.time.ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }
    };

    private LumoAgent.Builder agent() {
        return LumoAgent.builder().baseUrl(BASE).orgId("acme").clientId("agt_report_bot").clientSecret("AGENT_SECRET")
            .httpClient(http).clock(clock).sleeper(duration -> {
                sleeps.add(duration);
                now = now.plus(duration);
            });
    }

    private LumoAuth app() {
        return LumoAuth.builder().baseUrl(BASE).orgId("acme").clientId("app_1").clientSecret("APP_SECRET").httpClient(http).build();
    }

    private static Map<String, Object> json(Sent sent) {
        return Json.toMap(Json.parse(sent.body().getBytes(StandardCharsets.UTF_8), "body"));
    }

    private static Object value(JsonNode node) {
        return Json.toValue(node);
    }

    // ── parent_task_id ────────────────────────────────────────────────

    @Test
    void aSubTaskSendsAndReturnsItsParentTask() {
        http.queue(Reply.json(Map.of("task_id", "task_child", "parent_task_id", "task_parent", "caep_session_id", "s1")),
            Reply.json(Map.of("task_id", "task_plain")));
        LumoAuth lumo = LumoAuth.builder().baseUrl(BASE).orgId("acme").apiKey("k").httpClient(http).build();
        JitTask child = lumo.jit().createTask(CreateTaskRequest.named("Summarize").parentTaskId("task_parent"));
        assertThat(json(http.last())).isEqualTo(Map.of("name", "Summarize", "parent_task_id", "task_parent"));
        assertThat(child.parentTaskId()).isEqualTo("task_parent");
        assertThat(child.taskId()).isEqualTo("task_child");

        JitTask plain = lumo.jit().createTask(CreateTaskRequest.named("Plain"));
        assertThat(json(http.last())).doesNotContainKey("parent_task_id");
        assertThat(plain.parentTaskId()).isNull();
        assertThat(new CreateTaskRequest("a", "b", "c").parentTaskId()).isNull();
    }

    @Test
    void theJitContextOpensASubTask() {
        // The JIT context builds its own HTTP client, so this test talks to a local server.
        try (io.lumoauth.support.FakeServer server = new io.lumoauth.support.FakeServer()) {
            server.on("/orgs/acme/api/v1/oauth/token", AGENT_TOKEN);
            server.on("/orgs/acme/api/v1/jit/task", Reply.json(Map.of("task_id", "task_child", "parent_task_id", "task_parent")));
            LumoAgent local = LumoAgent.builder().baseUrl(server.url()).orgId("acme").clientId("agt_report_bot")
                .clientSecret("AGENT_SECRET").build();
            JitContext jit = new JitContext(local);
            JitTask task = jit.createSubTask("task_parent", CreateTaskRequest.named("Summarize"));
            assertThat(server.last().path()).isEqualTo("/orgs/acme/api/v1/jit/task");
            assertThat(server.last().json()).containsEntry("parent_task_id", "task_parent").containsEntry("name", "Summarize");
            assertThat(task.parentTaskId()).isEqualTo("task_parent");
            assertThat(jit.taskId()).contains("task_child");
        }
    }

    // ── The agent API key ─────────────────────────────────────────────

    @Test
    void anApiKeyIsTheCredentialOfEveryRequestAndNoTokenIsRequested() {
        String key = "agk_3f0c9a";
        LumoAgent agent = LumoAgent.builder().baseUrl(BASE).orgId("acme").apiKey(key).httpClient(http).build();
        http.queue(Reply.json(Map.of("allowed", true)));

        assertThat(agent.isAllowed("files:read")).isTrue();

        assertThat(http.requests()).hasSize(1);
        assertThat(http.only().url()).isEqualTo(API + "/agents/ask");
        assertThat(http.only().header("Authorization")).isEqualTo("Bearer " + key);
        assertThat(http.only().header("DPoP")).isNull();
        // No public call returns the key: the calls that return a token say that this agent has none.
        for (org.assertj.core.api.ThrowableAssert.ThrowingCallable call : List.<org.assertj.core.api.ThrowableAssert.ThrowingCallable>of(
            agent::authenticate, agent::accessToken, () -> agent.authenticate("files:read"),
            () -> agent.client().transport().bearerToken(), () -> agent.client().apiClientConfig())) {
            assertThatThrownBy(call).isInstanceOf(LumoAuthConfigException.class).hasMessageContaining("no access token")
                .hasMessageNotContaining(key);
        }
        // The client id of such an agent would be the key, so the client authentication is not given out.
        assertThatThrownBy(agent::clientAuthentication).isInstanceOf(LumoAuthConfigException.class).hasMessageNotContaining(key);
        assertThatThrownBy(agent::accessToken).hasMessageContaining("ask").hasMessageContaining("approvals()")
            .hasMessageContaining("reportToolCalls");
        assertThat(agent.usesApiKey()).isTrue();
        assertThat(agent.tokenType()).isNull();
        assertThat(agent.tokenScopes()).isEmpty();
        assertThat(agent.clientSecret()).isNull();
        assertThat(agent.clientId()).isNull();
        assertThat(http.requests()).hasSize(1);
        // The key shows in no debug form, in no JSON form and in no error.
        assertThat(agent.toString()).doesNotContain(key);
        assertThat(agent.client().toString()).doesNotContain(key);
        assertThat(agent.client().transport().toString()).doesNotContain(key);
        assertThat(Json.encodeToString(agent)).doesNotContain(key);
        assertThatThrownBy(() -> new com.fasterxml.jackson.databind.ObjectMapper().writeValueAsString(agent))
            .satisfies(e -> assertThat(String.valueOf(e)).doesNotContain(key));
        assertThatThrownBy(agent::createClientAssertion).isInstanceOf(LumoAuthConfigException.class).hasMessageNotContaining(key);
    }

    @Test
    void theKeyHasTheFormOfTheContract() {
        for (JsonNode c : ContractFiles.load("vectors/agent-api-key.json").get("cases")) {
            String key = c.get("key").asText();
            Throwable thrown = org.assertj.core.api.Assertions.catchThrowable(
                () -> LumoAgent.builder().baseUrl(BASE).orgId("acme").apiKey(key).httpClient(http).build());
            if (c.get("valid").asBoolean()) {
                assertThat(thrown).as(key).isNull();
            } else {
                assertThat(thrown).as(key).isInstanceOf(LumoAuthConfigException.class);
                // The value is never shown: it may be another credential in the wrong place.
                // The message names the prefix "agk_" and nothing else of the value.
                if (key.strip().length() > 4) {
                    assertThat(thrown.getMessage()).doesNotContain(key.strip()).doesNotContain(key.strip().substring(4));
                }
            }
        }
        for (String key : new String[] {"agk_tab\tinside", "agk_line\nbreak", "agk_caf\u00e9", "agk_ok ", "AGK_upper"}) {
            assertThatThrownBy(() -> LumoAgent.builder().baseUrl(BASE).orgId("acme").apiKey(key).httpClient(http).build())
                .as(key).isInstanceOf(LumoAuthConfigException.class);
        }
        assertThat(http.requests()).isEmpty();
    }

    @Test
    void theCallsOfTheContractWorkWithAnApiKey() {
        String key = "agk_northwind_demo_0001";
        LumoAgent agent = LumoAgent.builder().baseUrl(BASE).orgId("acme").apiKey(key).httpClient(http).build();
        http.respondWith(sent -> {
            String url = sent.url();
            if (url.endsWith("/agents/ask")) {
                return Reply.json(Map.of("allowed", true));
            }
            if (url.endsWith("/redeem")) {
                return Reply.json(Map.of("redeemed", true, "use", 1));
            }
            if (url.endsWith("/status")) {
                return Reply.json(Map.of("status", "approved"));
            }
            if (url.endsWith("/approvals")) {
                return Reply.json(201, Map.of("approval_token", "tok_1", "status", "pending"));
            }
            if (url.endsWith("/jit/task")) {
                return Reply.json(201, Map.of("task_id", "task_1"));
            }
            if (url.endsWith("/jit/request")) {
                return Reply.json(Map.of("request_id", "req_1", "status", "pending"));
            }
            if (url.endsWith("/bc-authorize")) {
                return Reply.json(Map.of("auth_req_id", "arq_1", "expires_in", 120, "interval", 5));
            }
            return Reply.json(Map.of("accepted", 1, "capabilities", List.of("files:read"), "ok", true));
        });

        assertThat(agent.ask("files:read").allowed()).isTrue();
        assertThat(agent.isAllowed("files:read")).isTrue();
        agent.approvals().create(io.lumoauth.model.ApprovalRequest.builder("t", "r").build());
        agent.approvals().status("tok_1");
        agent.approvals().redeem("tok_1", io.lumoauth.model.ApprovalRedemptionRequest.empty());
        agent.jit().redeem(io.lumoauth.model.JitRedemptionRequest.forGrant("9e0c27d4a1b35f6c8d7e2f4a6b8c0d1e"));
        // The JIT context of such an agent uses the agent's own client for the task and request routes.
        JitContext jit = new JitContext(agent);
        jit.createTask(io.lumoauth.model.CreateTaskRequest.EMPTY);
        agent.jit().request(io.lumoauth.model.PermissionRequest.of("task_1", Map.of("type", "files", "actions", List.of("read"))));
        agent.startUserAuthorization(io.lumoauth.model.UserAuthorizationRequest.forUser("ada@acme.com",
            Map.of("type", "files", "actions", List.of("read"))));

        assertThat(http.requests()).hasSize(9);
        assertThat(http.requests()).allSatisfy(sent -> {
            assertThat(sent.url()).startsWith(BASE + "/");
            assertThat(sent.header("Authorization")).isEqualTo("Bearer " + key);
            assertThat(sent.header("DPoP")).isNull();
            // The key is in the header and in no other member.
            assertThat(sent.body() == null ? "" : sent.body()).doesNotContain(key);
            assertThat(sent.url()).doesNotContain(key);
        });
        // The calls that would hand the key to another party throw before any request.
        assertThatThrownBy(() -> jit.delegateOnBehalfOf("USER_TOKEN")).isInstanceOf(LumoAuthConfigException.class)
            .hasMessageNotContaining(key);
        assertThatThrownBy(() -> jit.callWithEscalation("GET", "https://api.example.com/files/1", null,
            JitContext.RequestOptions.DEFAULTS.allowedOrigins("https://api.example.com")))
            .isInstanceOf(LumoAuthConfigException.class).hasMessageNotContaining(key);
        assertThat(http.requests()).hasSize(9);
    }

    @Test
    void theCibaPollOfAnApiKeyAgentSendsTheKeyAsTheClientId() {
        JsonNode forms = ContractFiles.load("vectors/agent-ciba.json").get("poll_forms");
        JsonNode wanted = null;
        for (JsonNode form : forms) {
            if ("api_key".equals(form.get("credential").asText())) {
                wanted = form;
            }
        }
        assertThat(wanted).isNotNull();
        String key = wanted.at("/form/client_id").asText();
        LumoAgent agent = LumoAgent.builder().baseUrl(BASE).orgId("acme").apiKey(key).httpClient(http).build();
        http.queue(Reply.json(400, Map.of("error", "authorization_pending")));

        agent.pollUserAuthorization(wanted.at("/form/auth_req_id").asText());

        Map<String, String> sent = http.only().form();
        Map<String, String> expected = new java.util.TreeMap<>();
        wanted.get("form").fields().forEachRemaining(e -> expected.put(e.getKey(), e.getValue().asText()));
        assertThat(new java.util.TreeMap<>(sent)).isEqualTo(expected);
        assertThat(http.only().header("Authorization")).isNull();
        assertThat(http.only().header("DPoP")).isNull();
    }

    @Test
    void anAgentHasOneCredentialMethod() {
        String pem = SigningKey.generate("ES256").privateKeyPem();
        assertThatThrownBy(() -> LumoAgent.builder().baseUrl(BASE).orgId("acme").clientId("agt_1").clientSecret("s").apiKey("agk_secret1").build())
            .isInstanceOf(LumoAuthConfigException.class).hasMessageContaining("one of clientSecret, privateKey and apiKey")
            .hasMessageNotContaining("agk_secret1");
        assertThatThrownBy(() -> LumoAgent.builder().baseUrl(BASE).orgId("acme").clientId("agt_1").privateKeyPem(pem).keyId("k").apiKey("agk_secret1").build())
            .isInstanceOf(LumoAuthConfigException.class).hasMessageNotContaining("agk_secret1");
        assertThatThrownBy(() -> LumoAgent.builder().baseUrl(BASE).orgId("acme").apiKey("agk_secret1").dpop(DpopProofSigner.generate()).build())
            .isInstanceOf(LumoAuthConfigException.class).hasMessageContaining("DPoP").hasMessageNotContaining("agk_secret1");

        // From the environment: the key is read when no secret and no private key is set, and an
        // explicit key wins over a secret in the environment.
        Env.readFrom(Map.of("LUMOAUTH_AGENT_API_KEY", "agk_env")::get);
        LumoAgent fromEnv = LumoAgent.builder().baseUrl(BASE).orgId("acme").httpClient(http).build();
        assertThat(fromEnv.usesApiKey()).isTrue();
        Env.readFrom(Map.of("LUMOAUTH_AGENT_API_KEY", "agk_env", "LUMOAUTH_AGENT_CLIENT_ID", "agt_1", "LUMOAUTH_AGENT_CLIENT_SECRET", "s")::get);
        http.queue(AGENT_TOKEN);
        assertThat(LumoAgent.builder().baseUrl(BASE).orgId("acme").httpClient(http).build().accessToken()).isEqualTo("AGENT_ACCESS_TOKEN");
        assertThat(LumoAgent.builder().baseUrl(BASE).orgId("acme").apiKey("agk_code").httpClient(http).build().usesApiKey())
            .isTrue();
        assertThat(http.requests()).hasSize(1);
    }

    // ── Tool-call receipts ────────────────────────────────────────────

    @Test
    void theDigestOfTheArgumentsFollowsEveryCaseOfTheVector() throws Exception {
        JsonNode vector = ContractFiles.load("vectors/tool-call-receipts.json");
        int checked = 0;
        for (JsonNode c : vector.get("digest_cases")) {
            Object arguments = c.has("arguments_json")
                ? new com.fasterxml.jackson.databind.ObjectMapper().readValue(c.get("arguments_json").asText(), Object.class)
                : value(c.get("arguments"));
            assertThat(CanonicalJson.of(arguments)).isEqualTo(c.get("canonical").asText());
            assertThat(ToolCallReceipt.argumentsSha256(arguments)).isEqualTo(c.get("sha256").asText());
            checked++;
        }
        assertThat(checked).isEqualTo(10);

        // A value without a JSON form still gives a digest.
        Map<String, Object> cycle = new HashMap<>();
        cycle.put("self", cycle);
        for (Object odd : List.of(cycle, Double.NaN, Map.of("n", Double.POSITIVE_INFINITY), new Object())) {
            assertThat(CanonicalJson.of(odd)).isEqualTo(vector.at("/unserializable/canonical").asText());
            assertThat(ToolCallReceipt.argumentsSha256(odd)).isEqualTo(vector.at("/unserializable/sha256").asText());
        }
        // Numbers as ECMAScript writes them.
        assertThat(CanonicalJson.of(List.of(1.5, 1e21, 1e-7, 123456789012345680000.0, -0.0, 0.000001, 100L, 2.0f)))
            .isEqualTo("[1.5,1e+21,1e-7,123456789012345680000,0,0.000001,100,2]");
        record Args(String repo, int count) {
        }
        assertThat(CanonicalJson.of(new Args("acme/api", 2))).isEqualTo("{\"count\":2,\"repo\":\"acme/api\"}");
    }

    @Test
    void reportToolCallsSendsTheBodyOfTheVectorAndReturnsTheCount() {
        JsonNode c = ContractFiles.load("vectors/tool-call-receipts.json").get("body_case");
        http.queue(AGENT_TOKEN, Reply.json(Json.toMap(c.get("answer"))));
        JsonNode first = c.at("/input/0");
        ToolCallReceipt one = ToolCallReceipt.of(first.get("tool").asText(), first.get("decision").asText())
            .serverId(first.get("server_id").asText()).outcome(first.get("outcome").asText())
            .durationMs(first.get("duration_ms").asLong()).arguments(value(first.get("arguments")))
            .auditId(first.get("audit_id").asText()).occurredAt(Instant.parse(first.get("occurred_at").asText()));
        ToolCallReceipt two = ToolCallReceipt.of("shell__exec", ToolCallReceipt.BLOCKED).occurredAt("2026-12-24T10:00:01Z");

        int recorded = agent().build().reportToolCalls(one, two);

        assertThat(recorded).isEqualTo(c.get("result").asInt());
        assertThat(http.last().url()).isEqualTo(API + "/agents/me/tool-calls");
        assertThat(http.last().header("Authorization")).isEqualTo("Bearer AGENT_ACCESS_TOKEN");
        assertThat(json(http.last())).isEqualTo(Json.toMap(c.get("body")));
        assertThat(http.last().body()).doesNotContain("null").doesNotContain("acme/api").doesNotContain("\"arguments\"");
        // The receipt itself has no member for arguments or results.
        assertThat(one.toString()).doesNotContain("acme/api").doesNotContain("Bug");
        assertThat(ToolCallReceipt.of("t", "allowed").occurredAt()).matches("\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z");
    }

    @Test
    void aReceiptCarriesTheActionTheTaskAndTheTraceOfItsCall() {
        JsonNode c = ContractFiles.load("vectors/tool-call-receipts.json").get("linked_case");
        JsonNode in = c.at("/input/0");
        http.queue(AGENT_TOKEN, Reply.json(Map.of("recorded", 1)));
        ToolCallReceipt receipt = ToolCallReceipt.of(in.get("tool").asText(), in.get("decision").asText())
            .outcome(in.get("outcome").asText()).actionId(in.get("action_id").asText()).taskId(in.get("task_id").asText())
            .traceparent(in.get("traceparent").asText()).occurredAt(in.get("occurred_at").asText());

        assertThat(agent().build().reportToolCalls(receipt)).isEqualTo(1);

        assertThat(json(http.last())).isEqualTo(Json.toMap(c.get("body")));
        // A message about a value that has the wrong form never repeats the value.
        assertThatThrownBy(() -> ToolCallReceipt.of("t", "allowed").errorCode("it failed: disk full at /home/ada").toBody())
            .isInstanceOf(LumoAuthValidationException.class).hasMessageNotContaining("ada");
    }

    @Test
    void anInvalidReceiptIsRefusedBeforeAnyRequestAndALongListIsSplit() {
        JsonNode vector = ContractFiles.load("vectors/tool-call-receipts.json");
        LumoAgent agent = agent().build();
        for (JsonNode c : vector.get("invalid_receipts")) {
            JsonNode r = c.get("receipt");
            ToolCallReceipt receipt = ToolCallReceipt.of(r.get("tool").asText(), r.get("decision").asText());
            if (r.has("outcome")) {
                receipt = receipt.outcome(r.get("outcome").asText());
            }
            if (r.has("duration_ms")) {
                receipt = receipt.durationMs(r.get("duration_ms").asLong());
            }
            if (r.has("arguments_sha256")) {
                receipt = receipt.withArgumentsSha256(r.get("arguments_sha256").asText());
            }
            if (r.has("audit_id")) {
                receipt = receipt.auditId(r.get("audit_id").asText());
            }
            if (r.has("action_id")) {
                receipt = receipt.actionId(r.get("action_id").asText());
            }
            if (r.has("task_id")) {
                receipt = receipt.taskId(r.get("task_id").asText());
            }
            if (r.has("traceparent")) {
                receipt = receipt.traceparent(r.get("traceparent").asText());
            }
            if (r.has("error_code")) {
                receipt = receipt.errorCode(r.get("error_code").asText());
            }
            java.util.Set<String> known = java.util.Set.of("tool", "decision", "outcome", "duration_ms", "arguments_sha256",
                "audit_id", "action_id", "task_id", "traceparent", "error_code");
            r.fieldNames().forEachRemaining(name -> assertThat(known).as("the test sets every member of the case").contains(name));
            ToolCallReceipt invalid = receipt;
            assertThatThrownBy(() -> agent.reportToolCalls(ToolCallReceipt.of("ok", "allowed"), invalid))
                .as(c.get("why").asText()).isInstanceOf(LumoAuthValidationException.class);
        }
        assertThat(agent.reportToolCalls(List.of())).isZero();
        assertThat(http.requests()).isEmpty();

        JsonNode chunking = vector.get("chunking");
        http.queue(AGENT_TOKEN);
        for (JsonNode answer : chunking.get("answers")) {
            http.queue(Reply.json(Json.toMap(answer)));
        }
        List<ToolCallReceipt> many = new ArrayList<>();
        for (int i = 0; i < chunking.get("receipts").asInt(); i++) {
            many.add(ToolCallReceipt.of("tool_" + i, "allowed"));
        }
        assertThat(agent.reportToolCalls(many)).isEqualTo(chunking.get("result").asInt());
        List<Integer> sizes = http.requests().stream().skip(1).map(sent -> ((List<?>) json(sent).get("calls")).size()).toList();
        assertThat(sizes).containsExactly(50, 50, 20);
        assertThat(((Map<?, ?>) ((List<?>) json(http.requests().get(2)).get("calls")).get(0)).get("tool")).isEqualTo("tool_50");

        // An error of a request is thrown, and nothing is sent again.
        http.queue(Reply.json(500, Map.of("error", "server_error")));
        int before = http.requests().size();
        assertThatThrownBy(() -> agent.reportToolCalls(ToolCallReceipt.of("t", "allowed"))).isInstanceOf(LumoAuthApiException.class);
        assertThat(http.requests()).hasSize(before + 1);
    }

    // ── Usage tracking ────────────────────────────────────────────────

    @Test
    void tokensFromReadsTheFormsOfTheVector() {
        JsonNode vector = ContractFiles.load("vectors/usage-tracking.json");
        for (JsonNode c : vector.get("tokens_from_cases")) {
            long wanted = c.get("tokens").asLong();
            assertThat(UsageTracker.tokensFrom(value(c.get("answer")))).as(c.get("answer").toString()).isEqualTo(wanted);
            assertThat(UsageTracker.tokensFrom(c.get("answer").isNull() ? null : c.get("answer"))).isEqualTo(wanted);
        }
        // The objects of a model SDK: accessor methods, with or without Optional.
        record Usage(long inputTokens, long outputTokens) {
        }
        record Message(Usage usage) {
        }
        record OpenAiUsage(long totalTokens) {
        }
        record Completion(Optional<OpenAiUsage> usage) {
        }
        assertThat(UsageTracker.tokensFrom(new Message(new Usage(900, 120)))).isEqualTo(1020);
        assertThat(UsageTracker.tokensFrom(new Completion(Optional.of(new OpenAiUsage(77))))).isEqualTo(77);
        assertThat(UsageTracker.tokensFrom(new Completion(Optional.empty()))).isZero();
        assertThat(UsageTracker.tokensFrom("usage")).isZero();
    }

    @Test
    void trackingIsOffByDefaultAndTheSwitchFollowsTheVector() {
        JsonNode sw = ContractFiles.load("vectors/usage-tracking.json").get("switch");
        assertThat(sw.get("env").asText()).isEqualTo("LUMOAUTH_REPORT_USAGE");
        LumoAgent off = agent().build();
        assertThat(off.reportsUsage()).isFalse();
        off.trackUsage(150_000);
        off.trackUsage(Map.of("usage", Map.of("total_tokens", 5)));
        assertThat(off.flushUsage()).isEmpty();
        assertThat(http.requests()).isEmpty();
        // A negative value is a mistake that shows, also with the switch off.
        assertThatThrownBy(() -> off.trackUsage(-1)).isInstanceOf(LumoAuthValidationException.class);
        assertThatThrownBy(() -> off.trackUsage(1, -0.5)).isInstanceOf(LumoAuthValidationException.class);

        for (JsonNode on : sw.get("env_values_on")) {
            Env.readFrom(Map.of("LUMOAUTH_REPORT_USAGE", on.asText())::get);
            assertThat(agent().build().reportsUsage()).as(on.asText()).isTrue();
        }
        for (JsonNode value : sw.get("env_values_off")) {
            Env.readFrom(Map.of("LUMOAUTH_REPORT_USAGE", value.asText())::get);
            assertThat(agent().build().reportsUsage()).as(value.asText()).isFalse();
        }
        // The option wins over the environment.
        Env.readFrom(Map.of("LUMOAUTH_REPORT_USAGE", "1")::get);
        assertThat(agent().reportUsage(false).build().reportsUsage()).isFalse();
        Env.readFrom(name -> null);
        assertThat(agent().reportUsage(true).build().reportsUsage()).isTrue();
    }

    @Test
    void theSequenceOfTheVectorGivesItsRequestsAndPendingTotals() throws Exception {
        JsonNode steps = ContractFiles.load("vectors/usage-tracking.json").at("/sequence/steps");
        LumoAgent agent = agent().reportUsage(true).build();
        java.lang.reflect.Field field = LumoAgent.class.getDeclaredField("usage");
        field.setAccessible(true);
        UsageTracker tracker = (UsageTracker) field.get(agent);
        Instant start = now;
        boolean signedIn = false;
        for (JsonNode step : steps) {
            now = start.plusSeconds(step.get("t").asLong());
            boolean expectsRequest = !step.get("request").isNull();
            if (expectsRequest) {
                if (!signedIn) {
                    http.queue(AGENT_TOKEN);
                    signedIn = true;
                }
                int status = step.get("answer_status").asInt();
                http.queue(status == 200
                    ? Reply.json(Map.of("recorded", Map.of("tokens", 1, "cost_usd", 0), "budget", Map.of("exhausted", false)))
                    : Reply.json(status, Map.of("error", "temporarily_unavailable")));
            }
            int before = http.requests().size();
            String call = step.get("call").asText();
            if (call.startsWith("track(")) {
                agent.trackUsage(Long.parseLong(call.substring(6, call.length() - 1)));
            } else if (step.path("answer_status").asInt(200) == 200) {
                assertThat(agent.flushUsage().isPresent()).isEqualTo(expectsRequest);
            } else {
                assertThatThrownBy(agent::flushUsage).isInstanceOf(LumoAuthApiException.class);
            }
            List<Sent> reports = http.requests().subList(before, http.requests().size()).stream()
                .filter(sent -> sent.url().endsWith("/agents/me/usage")).toList();
            if (expectsRequest) {
                assertThat(reports).as(call).hasSize(1);
                Map<String, Object> body = json(reports.get(0));
                assertThat(((Number) body.get("tokens")).longValue()).isEqualTo(step.at("/request/tokens").asLong());
                assertThat(((Number) body.get("cost_usd")).doubleValue()).isEqualTo(step.at("/request/cost_usd").asDouble());
            } else {
                assertThat(reports).as(call).isEmpty();
            }
            assertThat(tracker.pendingTokens()).as(call).isEqualTo(step.get("pending_tokens").asLong());
        }
    }

    @Test
    void aFailedReportIsKeptAndNotTriedAgainForAMinuteAndA400IsDropped() {
        LumoAgent agent = agent().reportUsage(true).build();
        http.queue(AGENT_TOKEN, Reply.json(Map.of("sub", "agent_1")), Reply.json(503, Map.of("error", "temporarily_unavailable")));
        assertThat(agent.budget().exhausted()).isFalse();
        agent.trackUsage(100_000, 0.25);           // the threshold: one report, which fails without an exception
        assertThat(http.requests()).hasSize(3);
        now = now.plusSeconds(30);
        agent.trackUsage(10);                      // within a minute of the failure: no request
        assertThat(http.requests()).hasSize(3);
        now = now.plusSeconds(31);
        http.queue(Reply.json(Map.of("recorded", Map.of("tokens", 100_010, "cost_usd", 0.25), "budget", Map.of("exhausted", true))));
        agent.trackUsage(5);
        assertThat(json(http.last())).containsEntry("tokens", 100_015);
        assertThat(((Number) json(http.last()).get("cost_usd")).doubleValue()).isEqualTo(0.25);
        // The budget of the answer is the agent's budget from now on.
        assertThat(agent.budget().exhausted()).isTrue();

        // Never tokens 0 and cost 0.
        int before = http.requests().size();
        agent.trackUsage(0);
        assertThat(agent.flushUsage()).isEmpty();
        assertThat(http.requests()).hasSize(before);

        // After a 400 answer the same body would be refused again: the total is dropped.
        http.queue(Reply.json(400, Map.of("error", "invalid_request")));
        agent.trackUsage(7);
        assertThatThrownBy(agent::flushUsage).isInstanceOf(LumoAuthApiException.class);
        assertThat(agent.flushUsage()).isEmpty();
    }

    // ── Agent CIBA ────────────────────────────────────────────────────

    private UserAuthorizationRequest cibaRequest(JsonNode input) {
        Map<String, Object> detail = Json.toMap(input.get("authorization_details"));
        return UserAuthorizationRequest.forUser(input.get("login_hint").asText(), detail)
            .bindingMessage(input.get("binding_message").asText())
            .requestedExpiry(input.get("requested_expiry").asInt()).requestedTtl(input.get("requested_ttl").asInt());
    }

    @Test
    void startUserAuthorizationSendsTheFormOfTheVectorWithTheAgentsToken() {
        JsonNode c = ContractFiles.load("vectors/agent-ciba.json").get("start_case");
        http.queue(AGENT_TOKEN, Reply.json(Json.toMap(c.get("answer"))));
        BackchannelAuthorization started = agent().build().startUserAuthorization(cibaRequest(c.get("input")));

        Sent sent = http.last();
        assertThat(sent.url()).isEqualTo(API + "/oauth/bc-authorize");
        assertThat(sent.header("Authorization")).isEqualTo(c.get("authorization_header").asText());
        Map<String, String> form = new LinkedHashMap<>(sent.form());
        Map<String, Object> wanted = Json.toMap(c.get("form"));
        assertThat(Json.toMap(Json.parse(form.remove("authorization_details").getBytes(StandardCharsets.UTF_8), "details")))
            .isEqualTo(Json.toMap(Json.parse(((String) wanted.remove("authorization_details")).getBytes(StandardCharsets.UTF_8), "d")));
        assertThat(form).isEqualTo(wanted);
        assertThat(form).doesNotContainKeys("client_id", "client_secret", "agent_id", "scope");
        assertThat(started.authReqId()).isEqualTo("9d1c5f2e6b");
        assertThat(started.expiresIn()).isEqualTo(300);
        assertThat(started.interval()).isEqualTo(5);

        // An answer without the two numbers gets the defaults; one without auth_req_id is not a success.
        http.queue(Reply.json(Map.of("auth_req_id", "x")), Reply.json(Map.of("expires_in", 300)));
        LumoAgent agent = agent().build();
        http.queue(AGENT_TOKEN);
        RecordingHttpClient second = new RecordingHttpClient().queue(AGENT_TOKEN, Reply.json(Map.of("auth_req_id", "x")),
            Reply.json(Map.of("expires_in", 300)));
        LumoAgent other = agent().httpClient(second).build();
        BackchannelAuthorization defaults = other.startUserAuthorization(cibaRequest(c.get("input")));
        assertThat(defaults.expiresIn()).isEqualTo(300);
        assertThat(defaults.interval()).isEqualTo(5);
        assertThatThrownBy(() -> other.startUserAuthorization(cibaRequest(c.get("input"))))
            .isInstanceOf(LumoAuthValidationException.class);
        assertThat(agent).isNotNull();
    }

    @Test
    void anInvalidStartInputIsRefusedBeforeAnyRequest() {
        JsonNode vector = ContractFiles.load("vectors/agent-ciba.json");
        LumoAgent agent = agent().build();
        Map<String, Object> good = Map.of("type", "email_access");
        for (JsonNode c : vector.get("invalid_start_inputs")) {
            String login = c.path("login_hint").isTextual() ? c.get("login_hint").asText() : null;
            String idToken = c.path("id_token_hint").isTextual() ? c.get("id_token_hint").asText() : null;
            List<Map<String, Object>> details;
            if (!c.has("authorization_details")) {
                details = List.of(good);
            } else if (c.get("authorization_details").isNull()) {
                details = null;
            } else if (c.get("authorization_details").isArray()) {
                details = new ArrayList<>();
                for (JsonNode d : c.get("authorization_details")) {
                    details.add(Json.toMap(d));
                }
            } else {
                details = List.of(Json.toMap(c.get("authorization_details")));
            }
            UserAuthorizationRequest request = new UserAuthorizationRequest(login, idToken, details, null, 0, 0);
            assertThatThrownBy(() -> agent.startUserAuthorization(request)).as(c.get("why").asText())
                .isInstanceOf(LumoAuthValidationException.class);
        }
        assertThatThrownBy(() -> agent.startUserAuthorization(
            UserAuthorizationRequest.forUser("ada@acme.com", good).bindingMessage("m".repeat(256))))
            .isInstanceOf(LumoAuthValidationException.class);
        assertThat(http.requests()).isEmpty();
    }

    @Test
    void aPollAuthenticatesAsTheAgentAuthenticatesItsTokenRequests() {
        JsonNode forms = ContractFiles.load("vectors/agent-ciba.json").get("poll_forms");
        Reply pending = Reply.json(400, Map.of("error", "authorization_pending", "error_description", "Waiting for the user."));

        http.queue(pending);
        UserAuthorizationPoll poll = agent().build().pollUserAuthorization("9d1c5f2e6b");
        assertThat(poll.status()).isEqualTo(UserAuthorizationPoll.Status.PENDING);
        assertThat(poll.description()).isEqualTo("Waiting for the user.");
        assertThat(http.only().url()).isEqualTo(API + "/oauth/token");
        assertThat(http.only().form()).isEqualTo(Json.toMap(forms.at("/0/form")));
        assertThat(http.only().header("Authorization")).isNull();

        http = new RecordingHttpClient().queue(pending);
        LumoAgent keyed = LumoAgent.builder().baseUrl(BASE).orgId("acme").clientId("agt_report_bot")
            .privateKey(ClientAssertionSigner.generate("ES256", "k1")).dpop(DpopProofSigner.generate()).httpClient(http).build();
        keyed.pollUserAuthorization("9d1c5f2e6b");
        Map<String, String> form = http.only().form();
        assertThat(form).containsEntry("grant_type", "urn:openid:params:grant-type:ciba").containsEntry("auth_req_id", "9d1c5f2e6b")
            .containsEntry("client_id", "agt_report_bot")
            .containsEntry("client_assertion_type", forms.at("/1/form/client_assertion_type").asText())
            .doesNotContainKey("client_secret");
        assertThat(Jws.decode(form.get("client_assertion")).claims()).containsEntry("aud", API);
        assertThat(http.only().header("DPoP")).isNotBlank();
        assertThat(http.only().header("Authorization")).isNull();
    }

    @Test
    void everyPollCaseOfTheVectorGivesTheStatedValueOrError() {
        JsonNode vector = ContractFiles.load("vectors/agent-ciba.json");
        int checked = 0;
        for (JsonNode c : vector.get("poll_cases")) {
            http = new RecordingHttpClient().queue(Reply.json(c.get("status").asInt(), Json.toMap(c.get("body"))));
            LumoAgent agent = agent().build();
            String wanted = c.get("poll").asText();
            Throwable thrown = catchThrowable(() -> agent.pollUserAuthorization("9d1c5f2e6b"));
            if (wanted.startsWith("pending")) {
                assertThat(thrown).isNull();
            } else if (wanted.contains("Denied")) {
                assertThat(thrown).isInstanceOf(LumoAuthApprovalDeniedException.class);
            } else if (wanted.contains("Timeout")) {
                assertThat(thrown).isInstanceOf(LumoAuthApprovalTimeoutException.class);
            } else if (wanted.contains("LumoAuthApiError")) {
                assertThat(thrown).isInstanceOf(LumoAuthApiException.class).isNotInstanceOf(LumoAuthApprovalDeniedException.class);
            } else if (wanted.contains("Validation")) {
                assertThat(thrown).isInstanceOf(LumoAuthValidationException.class);
            } else {
                assertThat(thrown).isNull();
            }
            checked++;
        }
        assertThat(checked).isEqualTo(7);
    }

    @Test
    void requireUserAuthorizationWaitsAndReturnsOnlyAToken() {
        JsonNode vector = ContractFiles.load("vectors/agent-ciba.json");
        JsonNode input = vector.at("/start_case/input");
        Map<String, Object> token = null;
        for (JsonNode c : vector.get("poll_cases")) {
            if (c.get("status").asInt() == 200 && c.get("body").has("access_token")) {
                token = Json.toMap(c.get("body"));
            }
        }
        http.queue(AGENT_TOKEN, Reply.json(Json.toMap(vector.at("/start_case/answer"))),
            Reply.json(400, Map.of("error", "authorization_pending", "error_description", "Waiting for the user.")),
            Reply.json(400, Map.of("error", "slow_down")),
            Reply.json(400, Map.of("error", "authorization_pending", "error_description", "Waiting for a reviewer.")),
            Reply.json(token));
        List<String> progress = new ArrayList<>();

        UserAuthorizationToken result = agent().build().requireUserAuthorization(cibaRequest(input), progress::add);

        assertThat(result.accessToken()).isEqualTo("JIT.TOKEN.VALUE");
        assertThat(result.tokenType()).isEqualTo("Bearer");
        assertThat(result.expiresIn()).isEqualTo(300);
        assertThat(result.jitRequestId()).isEqualTo("jit_5f2e");
        assertThat(result.taskId()).isEqualTo("task_ab12");
        assertThat(result.authorizationDetails()).hasSize(1);
        assertThat(result.authorizationDetails().get(0)).containsEntry("type", "email_access");
        assertThat(result.toString()).doesNotContain("JIT.TOKEN.VALUE");
        assertThat(progress).containsExactly("Waiting for the user.", "Waiting for a reviewer.");
        assertThat(sleeps).containsExactly(Duration.ofSeconds(5), Duration.ofSeconds(5), Duration.ofSeconds(10), Duration.ofSeconds(10));
        // One trace id for the start and the polls; the sign-in before it is part of the same call.
        assertThat(http.requests().stream().map(sent -> TraceContext.traceIdOf(sent.header("traceparent")).orElseThrow()).distinct())
            .hasSize(1);
        // Never a poll after the token answer.
        assertThat(http.requests()).hasSize(6);
    }

    @Test
    void requireUserAuthorizationNeverReturnsWithoutAToken() {
        JsonNode vector = ContractFiles.load("vectors/agent-ciba.json");
        JsonNode input = vector.at("/start_case/input");
        Reply started = Reply.json(Json.toMap(vector.at("/start_case/answer")));

        http.queue(AGENT_TOKEN, started, Reply.json(400, Map.of("error", "access_denied")));
        assertThatThrownBy(() -> agent().build().requireUserAuthorization(cibaRequest(input)))
            .isInstanceOf(LumoAuthApprovalDeniedException.class);

        http = new RecordingHttpClient().queue(AGENT_TOKEN, started, Reply.json(400, Map.of("error", "expired_token")));
        assertThatThrownBy(() -> agent().build().requireUserAuthorization(cibaRequest(input)))
            .isInstanceOf(LumoAuthApprovalTimeoutException.class);

        http = new RecordingHttpClient().queue(AGENT_TOKEN, started, Reply.json(Map.of("token_type", "Bearer")));
        assertThatThrownBy(() -> agent().build().requireUserAuthorization(cibaRequest(input)))
            .isInstanceOf(LumoAuthValidationException.class);

        http = new RecordingHttpClient().queue(AGENT_TOKEN, started, Reply.json(400, Map.of("error", "invalid_grant")));
        assertThatThrownBy(() -> agent().build().requireUserAuthorization(cibaRequest(input)))
            .isInstanceOf(LumoAuthApiException.class);

        // The time of the request passes: a timeout, after expires_in seconds of polls.
        http = new RecordingHttpClient().respondWith(sent -> sent.url().endsWith("/bc-authorize") ? started
            : sent.form().containsKey("auth_req_id") ? Reply.json(400, Map.of("error", "authorization_pending")) : AGENT_TOKEN);
        sleeps.clear();
        assertThatThrownBy(() -> agent().build().requireUserAuthorization(cibaRequest(input)))
            .isInstanceOf(LumoAuthApprovalTimeoutException.class);
        assertThat(sleeps).hasSize(60);
    }

    // ── Transaction tokens ────────────────────────────────────────────

    @Test
    void theConstantsOfTheNewTokenKindsFollowTheVectors() {
        JsonNode txn = ContractFiles.load("vectors/transaction-tokens.json").get("constants");
        assertThat(AuthResource.TRANSACTION_TOKEN_TYPE).isEqualTo(txn.at("/token_type/value").asText());
        assertThat(AuthResource.TRANSACTION_TOKEN_TYP).isEqualTo(txn.at("/typ/value").asText());
        assertThat(AuthResource.TRANSACTION_TOKEN_AUDIENCE_SUFFIX).isEqualTo(txn.at("/audience_suffix/value").asText());
        JsonNode jag = ContractFiles.load("vectors/identity-assertion.json").get("constants");
        assertThat(AuthResource.IDENTITY_ASSERTION_TOKEN_TYPE).isEqualTo(jag.at("/token_type/value").asText());
        assertThat(AuthResource.IDENTITY_ASSERTION_TYP).isEqualTo(jag.at("/assertion_type/value").asText());
        assertThat(AuthResource.JWT_BEARER_GRANT).isEqualTo(jag.at("/grant_type/value").asText());
        assertThat(AuthResource.IDENTITY_ASSERTION_GRANT_PROFILE).isEqualTo(jag.at("/grant_profile/value").asText());
    }

    private static Map<String, String> withoutClient(Map<String, String> form) {
        Map<String, String> copy = new LinkedHashMap<>(form);
        copy.keySet().removeAll(List.of("client_id", "client_secret", "client_assertion", "client_assertion_type"));
        return copy;
    }

    @Test
    void requestTransactionTokenSendsTheFormsOfTheVector() {
        JsonNode cases = ContractFiles.load("vectors/transaction-tokens.json").get("cases");
        Reply answer = Reply.json(Json.toMap(cases.at("/request/answer")));
        http.queue(answer, answer, answer);
        LumoAuth lumo = app();

        TransactionToken token = lumo.auth().requestTransactionToken(
            TransactionTokenRequest.of("USER_ACCESS_TOKEN").purpose("schedule-meeting").scopes("calendar:read"));
        assertThat(token.token()).isEqualTo("TXN.TOKEN.VALUE");
        assertThat(token.expiresIn()).isEqualTo(300);
        assertThat(token.issuedTokenType()).isEqualTo(AuthResource.TRANSACTION_TOKEN_TYPE);
        assertThat(token.toString()).doesNotContain("TXN.TOKEN.VALUE");
        Map<String, String> form = http.last().form();
        assertThat(form).containsEntry("client_id", "app_1").containsEntry("client_secret", "APP_SECRET");
        Map<String, String> sent = withoutClient(form);
        Map<String, Object> wanted = Json.toMap(cases.at("/request/form"));
        assertThat(Json.toMap(Json.parse(sent.remove("azd").getBytes(StandardCharsets.UTF_8), "azd")))
            .isEqualTo(Map.of("scope", "calendar:read"));
        wanted.remove("azd");
        assertThat(sent).isEqualTo(wanted);
        assertThat(http.last().header("Authorization")).isNull();

        lumo.auth().requestTransactionToken("USER_ACCESS_TOKEN");
        assertThat(withoutClient(http.last().form())).isEqualTo(Json.toMap(cases.at("/request_minimal/form")));

        lumo.auth().requestTransactionToken(TransactionTokenRequest.of("USER_ACCESS_TOKEN").scopes("calendar:read", "mail:send"));
        assertThat(Json.toMap(Json.parse(http.last().form().get("azd").getBytes(StandardCharsets.UTF_8), "azd")))
            .isEqualTo(Json.toMap(cases.at("/request_two_scopes/azd")));
        for (Sent request : http.requests()) {
            assertThat(request.form()).doesNotContainKeys("resource", "audience", "actor_token", "scope", "requested_token_lifetime");
        }
    }

    @Test
    void aTransactionTokenRequestIsCheckedBeforeItIsSentAndItsAnswerAfter() {
        JsonNode cases = ContractFiles.load("vectors/transaction-tokens.json").get("cases");
        LumoAuth lumo = app();
        assertThatThrownBy(() -> lumo.auth().requestTransactionToken("")).isInstanceOf(LumoAuthValidationException.class);
        assertThatThrownBy(() -> lumo.auth().requestTransactionToken(
            TransactionTokenRequest.of("t").subjectTokenType(AuthResource.TOKEN_TYPE_REFRESH_TOKEN)))
            .isInstanceOf(LumoAuthValidationException.class);
        for (String purpose : List.of("", "two words", "p".repeat(65), "caf\u00e9", "tab\there")) {
            assertThatThrownBy(() -> lumo.auth().requestTransactionToken(TransactionTokenRequest.of("t").purpose(purpose)))
                .as(purpose).isInstanceOf(LumoAuthValidationException.class);
        }
        LumoAuth noClient = LumoAuth.builder().baseUrl(BASE).orgId("acme").apiKey("k").httpClient(http).build();
        assertThatThrownBy(() -> noClient.auth().requestTransactionToken("t")).isInstanceOf(LumoAuthConfigException.class)
            .hasMessageContaining("LUMOAUTH_CLIENT_ID");
        assertThat(http.requests()).isEmpty();

        http.queue(Reply.json(Json.toMap(cases.at("/wrong_issued_type/answer"))));
        assertThatThrownBy(() -> lumo.auth().requestTransactionToken("USER_ACCESS_TOKEN"))
            .isInstanceOf(LumoAuthValidationException.class).hasMessageNotContaining("SOME.ACCESS.TOKEN");
    }

    @Test
    void theAgentRequestsATransactionTokenAsItself() {
        JsonNode cases = ContractFiles.load("vectors/transaction-tokens.json").get("cases");
        http.queue(Reply.json(Json.toMap(cases.at("/request/answer"))));
        TransactionToken token = agent().build().requestTransactionToken(
            TransactionTokenRequest.of("USER_ACCESS_TOKEN").subjectTokenType(AuthResource.TOKEN_TYPE_ID_TOKEN));
        assertThat(token.token()).isEqualTo("TXN.TOKEN.VALUE");
        assertThat(http.only().form()).containsEntry("client_id", "agt_report_bot").containsEntry("client_secret", "AGENT_SECRET")
            .containsEntry("subject_token_type", AuthResource.TOKEN_TYPE_ID_TOKEN);
    }

    @Test
    void theVerifierAcceptsAGoodTransactionTokenAndRefusesEveryCaseOfTheVector() {
        JsonNode v = ContractFiles.load("vectors/transaction-tokens.json").get("verify_cases");
        String issuer = v.get("issuer").asText();
        SigningKey key = SigningKey.generate("ES256", "key-1");
        TransactionTokenVerifier verifier = TransactionTokenVerifier.builder().issuer(issuer)
            .keys(IssuerKeys.fixed(issuer, Jwks.of(key.publicJwk()))).clock(clock).build();
        long t = now.getEpochSecond();
        Map<String, Object> header = Json.toMap(v.get("good_header"));
        Map<String, Object> claims = new LinkedHashMap<>(Json.toMap(v.get("good_claims")));
        claims.put("iat", t);
        claims.put("exp", t + 300);
        ((Map<String, Object>) claims.computeIfPresent("req_ctx", (k, old) -> new LinkedHashMap<>((Map<String, Object>) old)))
            .put("req_ip", "203.0.113.7");

        TransactionTokenClaims good = verifier.verify(key.sign(header, claims));
        assertThat(good.transactionId()).isEqualTo("9f6c1c9e2a");
        assertThat(good.subject()).isEqualTo("0195f3c2-0000-7000-8000-000000000001");
        assertThat(good.purpose()).isEqualTo("schedule-meeting");
        assertThat(good.scopes()).containsExactly("calendar:read");
        assertThat(good.requestingWorkload()).isEqualTo("gateway-client");
        assertThat(good.requestIp()).isEqualTo("203.0.113.7");
        assertThat(good.issuedAt()).isEqualTo(t);
        assertThat(good.expiresAt()).isEqualTo(t + 300);
        assertThat(verifier.issuer() + AuthResource.TRANSACTION_TOKEN_AUDIENCE_SUFFIX).isEqualTo(v.get("audience").asText());

        int checked = 0;
        for (JsonNode c : v.get("refused")) {
            Map<String, Object> h = new LinkedHashMap<>(header);
            Map<String, Object> cl = new LinkedHashMap<>(claims);
            SigningKey signer = key;
            var fields = c.get("change").fields();
            while (fields.hasNext()) {
                var change = fields.next();
                Object value = change.getValue().isTextual() && change.getValue().asText().equals("<now - 120>")
                    ? Long.valueOf(t - 120) : value(change.getValue());
                if (change.getKey().startsWith("header.")) {
                    h.put(change.getKey().substring(7), value);
                } else if (change.getKey().startsWith("claims.")) {
                    cl.put(change.getKey().substring(7), value);
                } else {
                    signer = SigningKey.generate("ES256", "key-1");
                }
            }
            String token;
            String alg = String.valueOf(h.get("alg"));
            if (alg.equals("none") || alg.startsWith("HS")) {
                token = Jws.b64url(Json.encode(h)) + "." + Jws.b64url(Json.encode(cl)) + "."
                    + (alg.equals("none") ? "" : Jws.b64url("0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8)));
            } else {
                token = signer.sign(h, cl);
            }
            String candidate = token;
            assertThatThrownBy(() -> verifier.verify(candidate)).as(c.get("why").asText())
                .isInstanceOf(TokenVerificationException.class);
            checked++;
        }
        assertThat(checked).isEqualTo(9);
        for (String broken : List.of("", "a.b", "not a token")) {
            assertThatThrownBy(() -> verifier.verify(broken)).isInstanceOf(TokenVerificationException.class);
        }
        claims.put("iat", t + 600);
        assertThatThrownBy(() -> verifier.verify(key.sign(header, claims))).isInstanceOf(TokenVerificationException.class);

        // A transaction token is not an access token.
        claims.put("iat", t);
        AccessTokenVerifier access = AccessTokenVerifier.builder(issuer + "/txn").issuer(issuer)
            .keys(IssuerKeys.fixed(issuer, Jwks.of(key.publicJwk()))).clock(clock).build();
        assertThatThrownBy(() -> access.verify(key.sign(header, claims))).isInstanceOf(TokenVerificationException.class);
    }

    // ── Identity assertions (ID-JAG) ──────────────────────────────────

    @Test
    void requestIdentityAssertionSendsTheFormsOfTheVector() {
        JsonNode cases = ContractFiles.load("vectors/identity-assertion.json").get("cases");
        http.queue(Reply.json(Json.toMap(cases.at("/request/answer"))), Reply.json(Json.toMap(cases.at("/request/answer"))));
        LumoAuth lumo = app();

        IdentityAssertion assertion = lumo.auth().requestIdentityAssertion(IdentityAssertionRequest
            .of("USER.ID.TOKEN", "https://auth.wiki-app.example.com").scopes("mcp:read", "mcp:write"));
        assertThat(withoutClient(http.last().form())).isEqualTo(Json.toMap(cases.at("/request/form")));
        assertThat(http.last().form()).containsEntry("client_id", "app_1").containsEntry("client_secret", "APP_SECRET");
        assertThat(http.last().header("Authorization")).isNull();
        JsonNode result = cases.at("/request/result");
        assertThat(assertion.assertion()).isEqualTo(result.get("assertion").asText());
        assertThat(assertion.expiresIn()).isEqualTo(result.get("expires_in").asInt());
        assertThat(assertion.scope()).isEqualTo(result.get("scope").asText());
        assertThat(assertion.audience()).isEqualTo(result.get("audience").asText());
        assertThat(assertion.toString()).doesNotContain("ID.JAG.VALUE");

        // The trailing slash of the audience is kept.
        JsonNode input = cases.at("/request_with_resource/input");
        IdentityAssertion second = lumo.auth().requestIdentityAssertion(IdentityAssertionRequest
            .of(input.get("id_token").asText(), input.get("audience").asText()).resource(input.get("resource").asText()));
        assertThat(withoutClient(http.last().form())).isEqualTo(Json.toMap(cases.at("/request_with_resource/form")));
        assertThat(second.audience()).isEqualTo("https://auth.wiki-app.example.com/");

        http.queue(Reply.json(Json.toMap(cases.at("/request_wrong_issued_type/answer"))));
        assertThatThrownBy(() -> lumo.auth().requestIdentityAssertion("USER.ID.TOKEN", "https://auth.wiki-app.example.com"))
            .isInstanceOf(LumoAuthValidationException.class).hasMessageNotContaining("SOME.ACCESS.TOKEN");
    }

    @Test
    void redeemIdentityAssertionSendsTheFormsOfTheVectorAndReturnsTheTokenAnswer() {
        JsonNode cases = ContractFiles.load("vectors/identity-assertion.json").get("cases");
        http.queue(Reply.json(Json.toMap(cases.at("/redeem/answer"))), Reply.json(Json.toMap(cases.at("/redeem/answer"))));
        LumoAuth lumo = app();

        TokenResponse token = lumo.auth().redeemIdentityAssertion("ID.JAG.VALUE");
        assertThat(withoutClient(http.last().form())).isEqualTo(Json.toMap(cases.at("/redeem/form")));
        assertThat(http.last().form()).containsEntry("client_id", "app_1");
        assertThat(token.accessToken()).isEqualTo("ACCESS.TOKEN.VALUE");
        assertThat(token.tokenType()).isEqualTo("Bearer");
        assertThat(token.expiresIn()).isEqualTo(3600);
        assertThat(token.scope()).isEqualTo("mcp:read");
        assertThat(token.refreshToken()).isNull();

        lumo.auth().redeemIdentityAssertion(RedeemIdentityAssertionRequest.of("ID.JAG.VALUE").scopes("mcp:read"));
        assertThat(withoutClient(http.last().form())).isEqualTo(Json.toMap(cases.at("/redeem_narrowed/form")));
        for (Sent sent : http.requests()) {
            assertThat(sent.form()).doesNotContainKeys("resource", "audience");
        }
    }

    @Test
    void redeemWithADpopSignerSendsAProofAndRetriesOnceForANonce() {
        JsonNode cases = ContractFiles.load("vectors/identity-assertion.json").get("cases");
        http.queue(Reply.json(400, Map.of("error", "use_dpop_nonce")).header("DPoP-Nonce", "n-1"),
            Reply.json(Json.toMap(cases.at("/redeem/answer"))));
        LumoAuth lumo = LumoAuth.builder().baseUrl(BASE).orgId("acme").withoutCredential().dpop(DpopProofSigner.generate())
            .httpClient(http).build();
        TokenResponse token = lumo.auth().redeemIdentityAssertion(RedeemIdentityAssertionRequest.of("ID.JAG.VALUE")
            .client(ClientAuthentication.secretPost("app_1", "APP_SECRET")));
        assertThat(token.accessToken()).isEqualTo("ACCESS.TOKEN.VALUE");
        assertThat(http.requests()).hasSize(2);
        for (Sent sent : http.requests()) {
            assertThat(sent.header("DPoP")).isNotBlank();
            assertThat(sent.form()).containsEntry("assertion", "ID.JAG.VALUE");
        }
        assertThat(Jws.decode(http.last().header("DPoP")).claims()).containsEntry("nonce", "n-1");
    }

    @Test
    void anIdentityAssertionCallIsCheckedBeforeAnyRequest() {
        JsonNode vector = ContractFiles.load("vectors/identity-assertion.json");
        LumoAuth lumo = app();
        for (JsonNode c : vector.get("invalid_inputs")) {
            JsonNode input = c.get("input");
            if (c.get("call").asText().equals("request")) {
                assertThatThrownBy(() -> lumo.auth().requestIdentityAssertion(input.get("id_token").asText(),
                    input.get("audience").asText())).as(c.get("why").asText()).isInstanceOf(LumoAuthValidationException.class);
            } else {
                assertThatThrownBy(() -> lumo.auth().redeemIdentityAssertion(input.get("assertion").asText()))
                    .as(c.get("why").asText()).isInstanceOf(LumoAuthValidationException.class);
            }
        }
        LumoAuth noClient = LumoAuth.builder().baseUrl(BASE).orgId("acme").apiKey("k").httpClient(http).build();
        assertThatThrownBy(() -> noClient.auth().requestIdentityAssertion("USER.ID.TOKEN", "https://auth.wiki-app.example.com"))
            .isInstanceOf(LumoAuthConfigException.class);
        assertThatThrownBy(() -> noClient.auth().redeemIdentityAssertion("ID.JAG.VALUE")).isInstanceOf(LumoAuthConfigException.class);
        assertThat(http.requests()).isEmpty();
    }
}
