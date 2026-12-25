package io.lumoauth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.fasterxml.jackson.databind.JsonNode;
import io.lumoauth.aauth.Jwk;
import io.lumoauth.errors.LumoAuthApiException;
import io.lumoauth.errors.LumoAuthApprovalDeniedException;
import io.lumoauth.errors.LumoAuthApprovalTimeoutException;
import io.lumoauth.errors.LumoAuthConfigException;
import io.lumoauth.errors.LumoAuthRateLimitException;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.internal.EnrollmentStore;
import io.lumoauth.internal.Env;
import io.lumoauth.internal.Json;
import io.lumoauth.jose.Jws;
import io.lumoauth.jose.SigningKey;
import io.lumoauth.model.EnrollmentCapability;
import io.lumoauth.model.EnrollmentCode;
import io.lumoauth.model.EnrollmentPoll;
import io.lumoauth.model.EnrollmentRequest;
import io.lumoauth.model.EnrollmentStart;
import io.lumoauth.support.ContractFiles;
import io.lumoauth.support.FakeServer.Reply;
import io.lumoauth.support.RecordingHttpClient;
import io.lumoauth.support.RecordingHttpClient.Sent;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;

/** Enrollment by code, driven by {@code sdk-contract/vectors/agent-enrollment.json}. */
class AgentEnrollmentVectorTest {

    private static final String BASE = "https://app.lumoauth.dev";
    private static final String START = BASE + "/orgs/acme/api/v1/agents/enrollments";
    private static final String POLL = BASE + "/orgs/acme/api/v1/agents/enrollments/token";
    private static final String TOKEN = BASE + "/orgs/acme/api/v1/oauth/token";
    private static final String SECRET_CODE = "ENROLLMENT_CODE_SECRET";

    @TempDir
    Path home;

    private JsonNode vector;
    private RecordingHttpClient http;
    private final Deque<Reply> polls = new ArrayDeque<>();
    private final List<Duration> sleeps = new ArrayList<>();
    private MutableClock clock;
    private String answerFingerprint;

    @BeforeEach
    void load() {
        assumeTrue(ContractFiles.dir().isPresent(), "sdk-contract is not checked out");
        vector = ContractFiles.load("vectors/agent-enrollment.json");
        clock = new MutableClock(Instant.parse("2026-12-24T10:00:00Z"));
        http = new RecordingHttpClient().respondWith(this::answer);
        Env.readFrom(name -> null);
    }

    @AfterEach
    void restore() {
        Env.readFrom(null);
    }

    /** The server of the vector: it registers the key that was sent and answers the polls in order. */
    private Reply answer(Sent sent) {
        if (sent.url().equals(START)) {
            Map<String, Object> answer = Json.toMap(vector.at("/start_request/answer"));
            String kid = Json.parse(sent.body().getBytes(StandardCharsets.UTF_8), "start").at("/jwks/keys/0/kid").asText();
            answer.put("key_fingerprint", answerFingerprint != null ? answerFingerprint : EnrollmentStore.fingerprint(kid));
            return Reply.json(201, answer);
        }
        if (sent.url().equals(POLL)) {
            Reply next = polls.size() > 1 ? polls.poll() : polls.peek();
            if (next == null) {
                throw new AssertionError("no poll answer was prepared");
            }
            return next;
        }
        if (sent.url().equals(TOKEN)) {
            return Reply.json(Map.of("access_token", "at-1", "token_type", "DPoP", "expires_in", 900));
        }
        return Reply.json(Map.of("allowed", true, "action", "invoices:read"));
    }

    private Reply approved() {
        JsonNode body = null;
        for (JsonNode c : vector.get("poll_cases")) {
            if (c.path("status").asInt() == 200 && c.path("body").has("token_endpoint")) {
                body = c.get("body");
            }
        }
        Map<String, Object> answer = Json.toMap(body);
        answer.remove("key_id");   // the server names the kid that was sent; the vector's value belongs to its own key
        return Reply.json(answer);
    }

    private static Reply error(String code) {
        return Reply.json(400, Map.of("error", code));
    }

    private EnrollOptions options() {
        return EnrollOptions.capabilities("invoices:read")
            .baseUrl(BASE).orgId("acme").home(home).httpClient(http)
            .clock(clock).sleeper(duration -> {
                sleeps.add(duration);
                clock.advance(duration);
            })
            .output(new PrintStream(new ByteArrayOutputStream()));
    }

    private List<Sent> sentTo(String url) {
        return http.requests().stream().filter(sent -> sent.url().equals(url)).toList();
    }

    // ── The start request ─────────────────────────────────────────────

    @Test
    void theThumbprintAndTheFingerprintFollowTheVector() {
        JsonNode jwk = vector.at("/start_request/public_jwk");
        Jwk key = new Jwk(jwk.get("kty").asText(), jwk.get("crv").asText(), jwk.get("x").asText(), jwk.get("y").asText(),
            null, null, null, null, null);
        assertThat(key.thumbprint()).isEqualTo(vector.at("/start_request/thumbprint").asText());
        assertThat(EnrollmentStore.fingerprint(key.thumbprint())).isEqualTo(vector.at("/start_request/fingerprint").asText());
    }

    @Test
    void theStartRequestHasTheBodyOfTheVectorAndCarriesNoCredential() {
        SigningKey key = SigningKey.generate("ES256");
        LumoAuth lumo = LumoAuth.builder().baseUrl(BASE).orgId("acme").apiKey("lmk_never_sent").httpClient(http).build();
        JsonNode input = vector.at("/start_request/input");
        EnrollmentStart start = lumo.agents().startEnrollment(new EnrollmentRequest(input.get("name").asText(), null,
            input.get("host_label").asText(), key.bareJwk(),
            List.of(EnrollmentCapability.of("invoices:read"),
                new EnrollmentCapability("invoices:send", "external", "Send invoices by email", false)), false));

        Sent sent = http.only();
        assertThat(sent.method()).isEqualTo("POST");
        assertThat(sent.header("Authorization")).isNull();
        assertThat(sent.header("X-API-Key")).isNull();
        assertThat(sent.body()).doesNotContain("lmk_never_sent").doesNotContain("\"d\"");

        Map<String, Object> expected = Json.toMap(vector.at("/start_request/body"));
        Jwk bare = key.bareJwk();
        Map<String, Object> jwk = new LinkedHashMap<>();
        jwk.put("kty", "EC");
        jwk.put("crv", "P-256");
        jwk.put("x", bare.x());
        jwk.put("y", bare.y());
        jwk.put("kid", key.thumbprint());
        jwk.put("use", "sig");
        jwk.put("alg", "ES256");
        expected.put("jwks", Map.of("keys", List.of(jwk)));
        assertThat(Json.toMap(Json.parse(sent.body().getBytes(StandardCharsets.UTF_8), "body"))).isEqualTo(expected);

        assertThat(start.enrollmentCode()).isEqualTo(SECRET_CODE);
        assertThat(start.preTicked()).isEqualTo(1);
        assertThat(start.toString()).doesNotContain(SECRET_CODE);
        JsonNode shown = vector.at("/start_request/shown");
        assertThat(start.code()).isEqualTo(new EnrollmentCode(shown.get("user_code").asText(),
            shown.get("verification_uri").asText(), shown.get("verification_uri_complete").asText(),
            start.keyFingerprint(), shown.get("expires_in").asLong()));
        assertThat(start.code().toString()).doesNotContain(SECRET_CODE);
    }

    @Test
    void capabilitiesAreValidatedBeforeAnyRequest() {
        LumoAuth lumo = LumoAuth.builder().baseUrl(BASE).orgId("acme").withoutCredential().httpClient(http).build();
        Jwk key = SigningKey.generate("ES256").bareJwk();
        List<EnrollmentCapability> many = new ArrayList<>();
        for (int i = 0; i < 201; i++) {
            many.add(EnrollmentCapability.of("files:read" + i));
        }
        List<List<EnrollmentCapability>> invalid = List.of(
            List.of(),
            many,
            List.of(EnrollmentCapability.of("files:read"), EnrollmentCapability.of("files:read")),
            List.of(EnrollmentCapability.of("files.read")),
            List.of(EnrollmentCapability.of(" ")));
        for (List<EnrollmentCapability> capabilities : invalid) {
            assertThatThrownBy(() -> lumo.agents().startEnrollment(
                new EnrollmentRequest("bot", null, null, key, capabilities, false)))
                .isInstanceOf(LumoAuthValidationException.class);
        }
        assertThatThrownBy(() -> lumo.agents().startEnrollment(EnrollmentRequest.of("bot", key, "a:b").host("laptop")))
            .isInstanceOf(LumoAuthValidationException.class);
        assertThatThrownBy(() -> lumo.agents().startEnrollment(EnrollmentRequest.of("n".repeat(101), key, "a:b")))
            .isInstanceOf(LumoAuthValidationException.class);
        assertThatThrownBy(() -> LumoAgent.enroll(options().capability(EnrollmentCapability.of("invoices.send"))))
            .isInstanceOf(LumoAuthValidationException.class).hasMessageContaining("invoices:send");
        assertThat(http.requests()).isEmpty();
    }

    // ── One poll ──────────────────────────────────────────────────────

    @Test
    void everyPollCaseOfTheVectorGivesTheStatedValueOrError() {
        LumoAuth lumo = LumoAuth.builder().baseUrl(BASE).orgId("acme").apiKey("lmk_never_sent").httpClient(http).build();
        int checked = 0;
        for (JsonNode c : vector.get("poll_cases")) {
            if (c.path("transport_error").asBoolean()) {
                continue;
            }
            polls.clear();
            polls.add(Reply.json(c.get("status").asInt(), Json.toMap(c.get("body"))));
            String action = c.get("action").asText();
            Throwable thrown = catchThrowable(() -> lumo.agents().pollEnrollment(SECRET_CODE));
            if (action.startsWith("wait")) {
                assertThat(thrown).isNull();
                assertThat(lumo.agents().pollEnrollment(SECRET_CODE).status()).isEqualTo(EnrollmentPoll.Status.PENDING);
            } else if (action.startsWith("interval += 5")) {
                assertThat(lumo.agents().pollEnrollment(SECRET_CODE).status()).isEqualTo(EnrollmentPoll.Status.SLOW_DOWN);
            } else if (action.contains("LumoAuthApprovalDeniedError")) {
                assertThat(thrown).isInstanceOf(LumoAuthApprovalDeniedException.class);
            } else if (action.contains("LumoAuthApprovalTimeoutError")) {
                assertThat(thrown).isInstanceOf(LumoAuthApprovalTimeoutException.class);
            } else if (action.contains("LumoAuthRateLimitError")) {
                assertThat(thrown).isInstanceOf(LumoAuthRateLimitException.class);
            } else if (action.contains("LumoAuthApiError")) {
                assertThat(thrown).isInstanceOf(LumoAuthApiException.class)
                    .isNotInstanceOf(LumoAuthApprovalDeniedException.class);
            } else if (action.contains("LumoAuthValidationError")) {
                assertThat(thrown).isInstanceOf(LumoAuthValidationException.class);
            } else {
                assertThat(thrown).isNull();
                EnrollmentPoll poll = lumo.agents().pollEnrollment(SECRET_CODE);
                assertThat(poll.approved()).isTrue();
                assertThat(poll.result().agentId()).isEqualTo("agt_0123456789abcdef");
                assertThat(poll.result().capabilities()).containsExactly("invoices:read");
            }
            if (thrown != null) {
                assertThat(thrown.toString()).doesNotContain(SECRET_CODE);
            }
            checked++;
        }
        assertThat(checked).isEqualTo(8);
        for (Sent sent : http.requests()) {
            assertThat(sent.header("Authorization")).isNull();
            assertThat(sent.header("X-API-Key")).isNull();
            assertThat(Json.toMap(Json.parse(sent.body().getBytes(StandardCharsets.UTF_8), "poll")))
                .isEqualTo(Map.of("enrollment_code", SECRET_CODE));
        }
    }

    // ── The whole flow ────────────────────────────────────────────────

    @Test
    void enrollShowsTheCodeWaitsStoresAndReturnsAReadyAgent() throws Exception {
        polls.addAll(List.of(error("authorization_pending"), error("slow_down"), RecordingHttpClient.UNREACHABLE, approved()));
        AtomicReference<EnrollmentCode> shown = new AtomicReference<>();

        LumoAgent agent = LumoAgent.enroll(options().name("invoice-bot on build-7").hostLabel("build-7").onCode(shown::set));

        // The values for the person: every member of the vector's `shown`, and no enrollment code.
        JsonNode expected = vector.at("/start_request/shown");
        assertThat(shown.get().userCode()).isEqualTo(expected.get("user_code").asText());
        assertThat(shown.get().verificationUri()).isEqualTo(expected.get("verification_uri").asText());
        assertThat(shown.get().verificationUriComplete()).isEqualTo(expected.get("verification_uri_complete").asText());
        assertThat(shown.get().expiresIn()).isEqualTo(900);
        assertThat(shown.get().keyFingerprint()).matches("[A-Za-z0-9_-]{4}(-[A-Za-z0-9_-]{4}){3}");
        assertThat(shown.get().toString()).doesNotContain(SECRET_CODE);

        // Pending: the interval. slow_down: five seconds more. A failed connection: the next poll at the same interval.
        assertThat(sleeps).containsExactly(Duration.ofSeconds(5), Duration.ofSeconds(5), Duration.ofSeconds(10), Duration.ofSeconds(10));
        assertThat(sentTo(POLL)).hasSize(4);
        assertThat(sentTo(START)).hasSize(1);

        // The files: mode 0700 for each directory, 0600 for each file, and no temporary file left.
        Path directory = home.resolve("agents/app.lumoauth.dev/acme");
        Path json = directory.resolve("default.json");
        Path key = directory.resolve("default.key.pem");
        for (Path created : List.of(home.resolve("agents"), home.resolve("agents/app.lumoauth.dev"), directory)) {
            assertThat(PosixFilePermissions.toString(Files.getPosixFilePermissions(created))).isEqualTo("rwx------");
        }
        assertThat(PosixFilePermissions.toString(Files.getPosixFilePermissions(json))).isEqualTo("rw-------");
        assertThat(PosixFilePermissions.toString(Files.getPosixFilePermissions(key))).isEqualTo("rw-------");
        try (Stream<Path> files = Files.list(directory)) {
            assertThat(files.map(path -> path.getFileName().toString())).containsExactlyInAnyOrder("default.json", "default.key.pem");
        }
        String pem = Files.readString(key);
        assertThat(pem).startsWith("-----BEGIN PRIVATE KEY-----");
        SigningKey stored = SigningKey.fromPem(pem);

        // The JSON file: the members of the vector's `stored_enrollment`, and no secret.
        String text = Files.readString(json);
        Map<String, Object> file = Json.toMap(Json.parse(text.getBytes(StandardCharsets.UTF_8), "stored"));
        Map<String, Object> wanted = Json.toMap(vector.get("stored_enrollment"));
        wanted.put("key_id", stored.thumbprint());
        wanted.put("enrolled_at", "2026-12-24T10:00:30Z");
        assertThat(file).isEqualTo(wanted);
        List<String> order = new ArrayList<>();
        new com.fasterxml.jackson.databind.ObjectMapper().readTree(text).fieldNames().forEachRemaining(order::add);
        List<String> vectorOrder = new ArrayList<>();
        vector.get("stored_enrollment").fieldNames().forEachRemaining(vectorOrder::add);
        assertThat(order).isEqualTo(vectorOrder);
        assertThat(text).contains("\"custom_domain\" : null");
        assertThat(text).doesNotContain(SECRET_CODE).doesNotContain("PRIVATE KEY");
        assertThat(shown.get().keyFingerprint()).isEqualTo(EnrollmentStore.fingerprint(stored.thumbprint()));

        // The private key was in no request, and the enrollment code only in the polls.
        String d = Json.toMap(Json.mapper().valueToTree(privateJwk(stored))).toString();
        for (Sent sent : http.requests()) {
            assertThat(sent.body()).doesNotContain("\"d\"").doesNotContain("PRIVATE KEY");
            assertThat(sent.header("Authorization")).isNull();
            assertThat(sent.url().equals(POLL) || !sent.body().contains(SECRET_CODE)).isTrue();
        }
        assertThat(d).isNotEmpty();

        // The agent that comes back signs in with the stored key and a DPoP proof.
        assertThat(agent.clientId()).isEqualTo("agt_0123456789abcdef");
        assertThat(agent.enrollment()).isPresent();
        assertThat(agent.toString()).doesNotContain(SECRET_CODE).doesNotContain("PRIVATE KEY");
        agent.ask("invoices:read");
        Sent token = sentTo(TOKEN).get(0);
        Map<String, String> form = token.form();
        assertThat(form).containsEntry("grant_type", "client_credentials").containsEntry("client_id", "agt_0123456789abcdef")
            .doesNotContainKey("client_secret");
        Jws.Decoded assertion = Jws.decode(form.get("client_assertion"));
        assertThat(assertion.header()).containsEntry("kid", stored.thumbprint()).containsEntry("alg", "ES256");
        assertThat(assertion.claims()).containsEntry("aud", "https://app.lumoauth.dev/orgs/acme/api/v1")
            .containsEntry("iss", "agt_0123456789abcdef").containsEntry("sub", "agt_0123456789abcdef");
        assertThat(token.header("DPoP")).isNotBlank();
        assertThat(http.last().header("Authorization")).isEqualTo("DPoP at-1");
        assertThat(http.last().header("DPoP")).isNotBlank();
    }

    private static Map<String, Object> privateJwk(SigningKey key) {
        return key.bareJwk().toMap();
    }

    @Test
    void theRequestsOfOneEnrollmentShareOneTraceId() {
        polls.addAll(List.of(error("authorization_pending"), approved()));
        LumoAgent.enroll(options());
        List<String> ids = http.requests().stream()
            .map(sent -> TraceContext.traceIdOf(sent.header("traceparent")).orElseThrow()).distinct().toList();
        assertThat(http.requests()).hasSize(3);
        assertThat(ids).hasSize(1);
    }

    @Test
    void withoutACallbackThreeLinesGoToTheOutput() {
        polls.add(approved());
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        LumoAgent.enroll(options().output(new PrintStream(bytes, true, StandardCharsets.UTF_8)));
        String[] lines = bytes.toString(StandardCharsets.UTF_8).strip().split("\\R");
        assertThat(lines).hasSize(3);
        assertThat(lines[0]).contains("https://app.lumoauth.dev/orgs/acme/portal/agents/enroll?code=BCDF-GHJK");
        assertThat(lines[1]).contains("BCDF-GHJK");
        assertThat(lines[2]).contains("fingerprint").contains("Approve only when the page shows the same fingerprint");
        assertThat(bytes.toString(StandardCharsets.UTF_8)).doesNotContain(SECRET_CODE);
    }

    @Test
    void theDefaultNameIsTheProgramAndTheMachineAndTheHostIsOther() {
        polls.add(approved());
        LumoAgent.enroll(options());
        Map<String, Object> body = Json.toMap(Json.parse(sentTo(START).get(0).body().getBytes(StandardCharsets.UTF_8), "start"));
        assertThat((String) body.get("name")).contains(" on ").hasSizeLessThanOrEqualTo(100);
        assertThat(body).containsEntry("host", "other").containsEntry("delegation", false).containsKey("host_label");
        assertThat(body.get("capabilities")).isEqualTo(List.of(
            Map.of("scope", "invoices:read", "risk", "read", "label", "invoices:read", "checked", true)));
    }

    @Test
    void aStoredEnrollmentIsLoadedWithoutARequestAndReplacedOnlyOnDemand() throws Exception {
        polls.add(approved());
        LumoAgent first = LumoAgent.enroll(options());
        int requests = http.requests().size();
        String key = Files.readString(home.resolve("agents/app.lumoauth.dev/acme/default.key.pem"));

        LumoAgent second = LumoAgent.enroll(options());
        assertThat(http.requests()).hasSize(requests);
        assertThat(second.clientId()).isEqualTo(first.clientId());
        assertThat(Files.readString(home.resolve("agents/app.lumoauth.dev/acme/default.key.pem"))).isEqualTo(key);

        LumoAgent.enroll(options().replace(true));
        assertThat(http.requests().size()).isGreaterThan(requests);
        assertThat(Files.readString(home.resolve("agents/app.lumoauth.dev/acme/default.key.pem"))).isNotEqualTo(key);
    }

    @Test
    void aDenialAnExpiryAndTheEndOfTheTimeRaiseAndStoreNothing() {
        polls.add(error("access_denied"));
        assertThatThrownBy(() -> LumoAgent.enroll(options())).isInstanceOf(LumoAuthApprovalDeniedException.class);
        polls.clear();
        polls.add(error("expired_token"));
        assertThatThrownBy(() -> LumoAgent.enroll(options())).isInstanceOf(LumoAuthApprovalTimeoutException.class);
        polls.clear();
        polls.add(error("authorization_pending"));
        Throwable late = catchThrowable(() -> LumoAgent.enroll(options()));
        assertThat(late).isInstanceOf(LumoAuthApprovalTimeoutException.class);
        assertThat(late.toString()).doesNotContain(SECRET_CODE);
        // A connection that fails every time ends the same way: when the time is over.
        polls.clear();
        polls.add(RecordingHttpClient.UNREACHABLE);
        assertThatThrownBy(() -> LumoAgent.enroll(options())).isInstanceOf(LumoAuthApprovalTimeoutException.class);
        assertThat(home.resolve("agents")).doesNotExist();
    }

    @Test
    void aFingerprintThatDiffersStopsTheFlowBeforeAnyPoll() {
        answerFingerprint = vector.at("/fingerprint_mismatch/answer_key_fingerprint").asText();
        polls.add(approved());
        assertThatThrownBy(() -> LumoAgent.enroll(options())).isInstanceOf(LumoAuthValidationException.class)
            .hasMessageNotContaining(SECRET_CODE);
        assertThat(sentTo(POLL)).isEmpty();
        assertThat(home.resolve("agents")).doesNotExist();
    }

    @Test
    void anApprovedAnswerWithoutAnAgentIdStoresNothing() {
        polls.add(Reply.json(Map.of("agent_id", "", "issuer", "https://app.lumoauth.dev/orgs/acme/api/v1")));
        assertThatThrownBy(() -> LumoAgent.enroll(options())).isInstanceOf(LumoAuthValidationException.class);
        assertThat(home.resolve("agents")).doesNotExist();
    }

    // ── The store ─────────────────────────────────────────────────────

    @Test
    void theFilesAreWhereTheVectorSaysTheyAre() {
        for (JsonNode c : vector.get("store_paths")) {
            String customDomain = c.path("custom_domain").isTextual() ? c.get("custom_domain").asText() : null;
            String baseUrl = c.path("base_url").isTextual() ? c.get("base_url").asText() : null;
            String orgId = c.path("org_id").isTextual() ? c.get("org_id").asText() : null;
            EnrollmentStore.Location location = EnrollmentStore.locate(Path.of(c.get("home").asText()), baseUrl, orgId,
                customDomain, c.get("profile").asText());
            assertThat(location.json()).isEqualTo(Path.of(c.get("json").asText()));
            assertThat(location.key()).isEqualTo(Path.of(c.get("key").asText()));
        }
    }

    @Test
    void anInvalidProfileNameIsAConfigurationError() {
        for (JsonNode name : vector.get("invalid_profiles")) {
            assertThatThrownBy(() -> EnrollmentStore.profile(name.asText())).isInstanceOf(LumoAuthConfigException.class);
            assertThatThrownBy(() -> LumoAgent.enroll(options().profile(name.asText()))).isInstanceOf(LumoAuthConfigException.class);
        }
        assertThat(EnrollmentStore.profile("billing-2")).isEqualTo("billing-2");
        assertThat(http.requests()).isEmpty();
    }

    @Test
    void theHomeAndTheProfileComeFromTheEnvironment() {
        Path other = home.resolve("state");
        Env.readFrom(Map.of("LUMOAUTH_HOME", other.toString(), "LUMOAUTH_AGENT_PROFILE", "billing",
            "LUMOAUTH_ORG_ID", "acme", "LUMOAUTH_URL", BASE)::get);
        polls.add(approved());
        LumoAgent.enroll(EnrollOptions.capabilities("invoices:read").httpClient(http).clock(clock)
            .sleeper(duration -> clock.advance(duration)).output(new PrintStream(new ByteArrayOutputStream())));
        assertThat(other.resolve("agents/app.lumoauth.dev/acme/billing.json")).exists();
        assertThat(other.resolve("agents/app.lumoauth.dev/acme/billing.key.pem")).exists();

        // The agent client with no credential finds it by the same values.
        LumoAgent agent = LumoAgent.builder().httpClient(http).build();
        assertThat(agent.clientId()).isEqualTo("agt_0123456789abcdef");
        assertThat(agent.enrollment().orElseThrow().profile()).isEqualTo("billing");
    }

    // ── Loading ───────────────────────────────────────────────────────

    private void enrollOnce() {
        polls.clear();
        polls.add(approved());
        LumoAgent.enroll(options());
    }

    @Test
    void anAgentWithoutACredentialLoadsTheOneStoredEnrollmentOfTheMachine() {
        enrollOnce();
        Env.readFrom(Map.of("LUMOAUTH_HOME", home.toString())::get);
        LumoAgent agent = LumoAgent.builder().httpClient(http).build();
        assertThat(agent.clientId()).isEqualTo("agt_0123456789abcdef");
        assertThat(agent.orgId()).isEqualTo("acme");
        assertThat(agent.issuer()).isEqualTo("https://app.lumoauth.dev/orgs/acme/api/v1");
        assertThat(agent.dpop()).isNotNull();
        assertThat(agent.clientSecret()).isNull();
    }

    @Test
    void twoStoredEnrollmentsWithoutAnOrganizationAreAConfigurationError() {
        enrollOnce();
        polls.clear();
        polls.add(approved());
        RecordingHttpClient second = new RecordingHttpClient().respondWith(sent -> answer(
            new Sent(sent.method(), sent.url().replace("/orgs/other/", "/orgs/acme/"), sent.headers(), sent.body())));
        LumoAgent.enroll(options().orgId("other").httpClient(second));
        assertThatThrownBy(() -> LumoAgent.builder().home(home).httpClient(http).build())
            .isInstanceOf(LumoAuthConfigException.class)
            .hasMessageContaining("LUMOAUTH_ORG_ID")
            .hasMessageContaining(home.resolve("agents/app.lumoauth.dev/acme/default.json").toString())
            .hasMessageContaining(home.resolve("agents/app.lumoauth.dev/other/default.json").toString());
        assertThat(LumoAgent.builder().home(home).orgId("other").baseUrl(BASE).httpClient(http).build().orgId()).isEqualTo("other");
    }

    @Test
    void aConfiguredClientIdThatDiffersIsAConfigurationError() {
        enrollOnce();
        assertThatThrownBy(() -> LumoAgent.builder().home(home).baseUrl(BASE).orgId("acme").clientId("agt_another").build())
            .isInstanceOf(LumoAuthConfigException.class).hasMessageContaining("agt_0123456789abcdef");
        assertThat(LumoAgent.builder().home(home).baseUrl(BASE).orgId("acme").clientId("agt_0123456789abcdef").build().clientId())
            .isEqualTo("agt_0123456789abcdef");
    }

    @Test
    void aKeyFileThatOthersCanReadIsRefusedAndTheMessageNamesOnlyTheFile() throws Exception {
        enrollOnce();
        Path key = home.resolve("agents/app.lumoauth.dev/acme/default.key.pem");
        String pem = Files.readString(key);
        String body = pem.replace("-----BEGIN PRIVATE KEY-----", "").replace("-----END PRIVATE KEY-----", "").strip().split("\\R")[0];
        for (String mode : List.of("rw-r--r--", "rw-rw----", "rw----r--", "rw---x---")) {
            Files.setPosixFilePermissions(key, PosixFilePermissions.fromString(mode));
            Throwable refused = catchThrowable(() -> LumoAgent.builder().home(home).baseUrl(BASE).orgId("acme").build());
            assertThat(refused).as(mode).isInstanceOf(LumoAuthConfigException.class)
                .hasMessageContaining(key.toString()).hasMessageContaining("chmod 600");
            assertThat(refused.toString()).doesNotContain(body);
        }
        Files.setPosixFilePermissions(key, PosixFilePermissions.fromString("rw-------"));
        assertThat(LumoAgent.builder().home(home).baseUrl(BASE).orgId("acme").build().clientId()).isEqualTo("agt_0123456789abcdef");
        Files.setPosixFilePermissions(key, PosixFilePermissions.fromString("r--------"));
        assertThat(LumoAgent.builder().home(home).baseUrl(BASE).orgId("acme").build().clientId()).isEqualTo("agt_0123456789abcdef");
    }

    @Test
    void aStoredEnrollmentThatCannotBeUsedIsAConfigurationErrorAndNeverAFallback() throws Exception {
        enrollOnce();
        Path directory = home.resolve("agents/app.lumoauth.dev/acme");
        Path json = directory.resolve("default.json");
        Path key = directory.resolve("default.key.pem");
        String good = Files.readString(json);
        String pem = Files.readString(key);
        LumoAgent.Builder builder = LumoAgent.builder().home(home).baseUrl(BASE).orgId("acme");

        Files.writeString(json, "{ not json");
        assertThatThrownBy(builder::build).isInstanceOf(LumoAuthConfigException.class).hasMessageContaining(json.toString());

        Files.writeString(json, good.replace("\"version\" : 1", "\"version\" : 2"));
        assertThatThrownBy(builder::build).isInstanceOf(LumoAuthConfigException.class).hasMessageContaining("version");

        Files.writeString(json, good.replace("\"default.key.pem\"", "\"../acme/default.key.pem\""));
        assertThatThrownBy(builder::build).isInstanceOf(LumoAuthConfigException.class).hasMessageContaining("key_file");

        // Another key in the key file: key_id no longer fits.
        Files.writeString(json, good);
        Files.writeString(key, SigningKey.generate("ES256").privateKeyPem());
        Throwable mismatch = catchThrowable(builder::build);
        assertThat(mismatch).isInstanceOf(LumoAuthConfigException.class).hasMessageContaining("key_id");

        Files.writeString(key, "-----BEGIN PRIVATE KEY-----\nTk9UIEEgS0VZ\n-----END PRIVATE KEY-----\n");
        Throwable unreadable = catchThrowable(builder::build);
        assertThat(unreadable).isInstanceOf(LumoAuthConfigException.class).hasMessageContaining(key.toString());
        assertThat(unreadable.toString()).doesNotContain("Tk9UIEEgS0VZ");
        assertThat(unreadable.getCause()).isNull();

        Files.writeString(key, pem);
        Files.delete(json);
        assertThatThrownBy(builder::build).isInstanceOf(LumoAuthConfigException.class).hasMessageContaining("not complete");
        // A secret in the environment is a credential that was given: it is used, and the files are not read.
        Env.readFrom(Map.of("LUMOAUTH_AGENT_CLIENT_ID", "agt_env", "LUMOAUTH_AGENT_CLIENT_SECRET", "s3cret")::get);
        assertThat(builder.build().clientSecret()).isEqualTo("s3cret");
    }

    @Test
    void withNoCredentialAndNoEnrollmentTheFirstCallThatNeedsATokenSaysWhatToDo() {
        LumoAgent agent = LumoAgent.builder().home(home).baseUrl(BASE).orgId("acme").httpClient(http).build();
        Throwable thrown = catchThrowable(() -> agent.ask("invoices:read"));
        assertThat(thrown).isInstanceOf(LumoAuthConfigException.class)
            .hasMessageContaining("LUMOAUTH_AGENT_CLIENT_SECRET")
            .hasMessageContaining("LUMOAUTH_AGENT_PRIVATE_KEY")
            .hasMessageContaining("LumoAgent.enroll")
            .hasMessageContaining(home.resolve("agents").toString());
        assertThat(thrown.getMessage()).doesNotContain(" AGENT_CLIENT_SECRET");
        assertThatThrownBy(agent::accessToken).isInstanceOf(LumoAuthConfigException.class);
        // It starts no enrollment by itself, and it makes no request.
        assertThat(http.requests()).isEmpty();
    }

    /** A clock that the test moves. */
    private static final class MutableClock extends Clock {
        private Instant now;

        MutableClock(Instant start) {
            this.now = start;
        }

        void advance(Duration duration) {
            now = now.plus(duration);
        }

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
    }
}
