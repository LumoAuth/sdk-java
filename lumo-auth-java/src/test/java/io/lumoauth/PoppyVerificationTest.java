package io.lumoauth;

import com.fasterxml.jackson.databind.JsonNode;
import io.lumoauth.errors.LumoAuthApiException;
import io.lumoauth.errors.LumoAuthConfigException;
import io.lumoauth.errors.LumoAuthException;
import io.lumoauth.errors.LumoAuthNetworkException;
import io.lumoauth.errors.LumoAuthRateLimitException;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.internal.Json;
import io.lumoauth.model.PoppyAccount;
import io.lumoauth.model.PoppyRelayResponse;
import io.lumoauth.model.PoppyRequest;
import io.lumoauth.model.PoppySessionStatus;
import io.lumoauth.model.PoppyVerification;
import io.lumoauth.model.PoppyVerifyOptions;
import io.lumoauth.resources.PoppyResource;
import io.lumoauth.support.ContractFiles;
import io.lumoauth.support.FakeServer;
import io.lumoauth.support.FakeServer.Reply;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.AbstractMap;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * {@code lumo.poppy()}: Personal Agent Protocol Session verification. The vector tests run every
 * case of {@code sdk-contract/vectors/poppy-verification.json} against the SDK, with LumoAuth
 * replaced by a local server. The other tests run without the contract checkout.
 */
class PoppyVerificationTest {

    private static final String VERIFY_PATH = "/orgs/acme/api/v1/poppy/sessions/verify";
    private static final String STATUS_PATH = "/orgs/acme/api/v1/poppy/sessions/status";
    private static final String END_PATH = "/orgs/acme/api/v1/poppy/sessions/end";

    private static final String CLIENT_ID = "shop-api";
    /** Characters that percent-encoding would change: the SDK must send them raw. */
    private static final String CLIENT_SECRET = "s3cr3t:with/odd+chars %&é";
    private static final String BASIC = "Basic " + Base64.getEncoder()
        .encodeToString((CLIENT_ID + ":" + CLIENT_SECRET).getBytes(StandardCharsets.UTF_8));

    private static final String AGENT = "https://agent.example/agent.json";
    private static final String SID = "Yx2b7Qd_Kp8mR3vT1nWc4A";

    private final FakeServer server = new FakeServer();
    /** The client also holds an API key and a bearer token. Neither may go out on a Poppy call. */
    private final LumoAuth lumo = LumoAuth.builder().baseUrl(server.url()).orgId("acme")
        .apiKey("lmk_must_not_leave").accessToken("BEARER_MUST_NOT_LEAVE")
        .clientId(CLIENT_ID).clientSecret(CLIENT_SECRET).build();

    @AfterEach
    void stop() {
        server.close();
    }

    // ── The contract vector ───────────────────────────────────────────

    private static JsonNode vector() {
        assumeTrue(ContractFiles.dir().isPresent(), "sdk-contract not found (set LUMO_SDK_CONTRACT)");
        return ContractFiles.load("vectors/poppy-verification.json");
    }

    @Test
    void forwardedHeadersMatchTheVector() {
        List<String> expected = new ArrayList<>();
        vector().get("forwarded_headers").forEach(n -> expected.add(n.asText()));
        assertThat(PoppyResource.FORWARDED_HEADERS).containsExactlyElementsOf(expected);
    }

    @Test
    void vectorRequestCases() {
        JsonNode cases = vector().get("request_cases");
        assertThat(cases).isNotEmpty();
        server.on(VERIFY_PATH, Reply.json(verifiedBody(false)));
        for (JsonNode c : cases) {
            String name = c.get("name").asText();
            String origin = c.get("public_origin").asText();
            String method = c.get("incoming").get("method").asText();
            String target = c.get("incoming").get("target").asText();
            List<Map.Entry<String, String>> headers = new ArrayList<>();
            for (JsonNode pair : c.get("incoming").get("headers")) {
                headers.add(new AbstractMap.SimpleImmutableEntry<>(pair.get(0).asText(), pair.get(1).asText()));
            }
            PoppyVerifyOptions options = options(c.get("options"));
            Map<String, Object> expected = Json.toMap(c.get("expected_body"));

            // The pure builder.
            assertThat(PoppyResource.buildVerifyBody(origin, method, target, headers, options))
                .as("buildVerifyBody: %s", name).isEqualTo(expected);

            // The same request through verifyRequest: what goes on the wire.
            server.reset();
            PoppyVerification who = lumo.poppy()
                .verifyRequest(PoppyResource.incomingRequest(origin, method, target, headers), options);
            assertThat(who.active()).as(name).isTrue();
            FakeServer.Recorded sent = assertPoppyCall(name, VERIFY_PATH);
            assertThat(sent.json()).as("wire body: %s", name).isEqualTo(expected);
        }
    }

    @Test
    void vectorAnswerCases() {
        JsonNode cases = vector().get("answer_cases");
        assertThat(cases).isNotEmpty();
        PoppyRequest incoming = PoppyRequest.of("GET", "https://shop.example.com/api/orders",
            Map.of("Poppy-Session", "session.jwt", "Poppy-Version", "1.0"));
        for (JsonNode c : cases) {
            String name = c.get("name").asText();
            JsonNode expect = c.get("expect");
            server.reset();
            server.on(VERIFY_PATH, reply(c.get("answer")));

            switch (expect.get("outcome").asText()) {
                case "verified" -> {
                    PoppyVerification who = lumo.poppy().verifyRequest(incoming, PoppyVerifyOptions.of("orders:read"));
                    assertThat(who.active()).as(name).isTrue();
                    assertThat(who.clientId()).as(name).isEqualTo(expect.get("client_id").asText());
                    assertThat(who.clientName()).as(name).isEqualTo(expect.get("client_name").asText());
                    assertThat(who.userId()).as(name).isEqualTo(expect.get("user_id").asText());
                    assertThat(who.agentId()).as(name).isEqualTo(textOrNull(expect.get("agent_id")));
                    assertThat(who.session().id()).as(name).isEqualTo(expect.get("session_id").asLong());
                    assertThat(who.session().sid()).as(name).isEqualTo(expect.get("sid").asText());
                    assertThat(who.session().isNew()).as(name).isEqualTo(expect.get("session_new").asBoolean());
                    assertThat(who.session().startedAt()).as(name).isEqualTo(expect.get("started_at").asText());
                    assertThat(who.session().startedAtInstant()).as(name).isPresent();
                    assertThat(who.signedIn()).as(name).isEqualTo(expect.get("signed_in").asBoolean());
                    JsonNode account = expect.get("account");
                    if (account.isNull()) {
                        assertThat(who.account()).as(name).isNull();
                    } else {
                        PoppyAccount got = who.account();
                        assertThat(got.sub()).as(name).isEqualTo(account.get("sub").asText());
                        assertThat(got.scope()).as(name).isEqualTo(account.get("scope").asText());
                        assertThat(got.scopes()).as(name).isEqualTo(texts(account.get("scopes")));
                        assertThat(got.aud()).as(name).isEqualTo(texts(account.get("aud")));
                        assertThat(got.exp()).as(name).isEqualTo(account.get("exp").asLong());
                        assertThat(got.tokenType()).as(name).isEqualTo(account.get("token_type").asText());
                    }
                    assertThat(who.version()).as(name).isEqualTo(expect.get("version").asText());
                    assertThat(who.extensions()).as(name).isEqualTo(Json.toMap(expect.get("extensions")));
                    assertThat(who.error()).as(name).isNull();
                    assertThat(who.response()).as(name).isNull();
                    assertThat(who.raw()).as(name).isEqualTo(Json.toMap(c.get("answer").get("body")));
                }
                case "refused" -> {
                    PoppyVerification who = lumo.poppy().verifyRequest(incoming, PoppyVerifyOptions.of("orders:read"));
                    assertThat(who.active()).as(name).isFalse();
                    assertThat(who.error()).as(name).isEqualTo(expect.get("error").asText());
                    assertThat(who.errorDescription()).as(name).isEqualTo(expect.get("error_description").asText());
                    assertThat(who.scope()).as(name).isEqualTo(textOrNull(expect.get("scope")));
                    assertThat(who.session()).as(name).isNull();
                    assertThat(who.account()).as(name).isNull();
                    assertThat(who.signedIn()).as(name).isFalse();

                    JsonNode relay = expect.get("relay");
                    PoppyRelayResponse response = who.response();
                    assertThat(response.status()).as(name).isEqualTo(relay.get("status").asInt());
                    assertThat(response.headers()).as(name).isEqualTo(Json.toMap(relay.get("headers")));
                    if (relay.get("body").isNull()) {
                        assertThat(relay.get("content_type").isNull()).as(name).isTrue();
                        assertThat(response.hasBody()).as(name).isFalse();
                        assertThat(response.body()).as(name).isNull();
                        assertThat(response.bodyJson()).as(name).isNull();
                    } else {
                        assertThat(relay.get("content_type").asText()).as(name).isEqualTo("application/json");
                        assertThat(response.hasBody()).as(name).isTrue();
                        assertThat(response.body()).as(name).isEqualTo(Json.toMap(relay.get("body")));
                        assertThat(Json.parse(response.bodyJson().getBytes(StandardCharsets.UTF_8), name))
                            .as(name).isEqualTo(relay.get("body"));
                    }
                }
                case "error" -> {
                    Class<?> errorClass = javaErrorClass(expect.get("error_class").asText());
                    assertThatThrownBy(() -> lumo.poppy().verifyRequest(incoming, PoppyVerifyOptions.of("orders:read")))
                        .as(name)
                        .isInstanceOf(errorClass)
                        .satisfies(e -> {
                            int status = c.get("answer").get("status").asInt();
                            if (status != 200) {
                                assertThat(e).as(name).isExactlyInstanceOf(errorClass);
                                assertThat(((LumoAuthApiException) e).statusCode()).as(name).isEqualTo(status);
                            } else {
                                assertThat(e).as(name).isNotInstanceOf(LumoAuthApiException.class);
                            }
                            if (expect.has("retry_after")) {
                                assertThat(((LumoAuthRateLimitException) e).retryAfter()).as(name)
                                    .contains(Duration.ofSeconds(expect.get("retry_after").asLong()));
                            }
                        });
                }
                default -> throw new AssertionError("unknown outcome in " + name);
            }
            assertPoppyCall(name, VERIFY_PATH);
        }
    }

    @Test
    void vectorSessionStatusCases() {
        JsonNode cases = vector().get("session_status_cases");
        assertThat(cases).isNotEmpty();
        for (JsonNode c : cases) {
            String name = c.get("name").asText();
            JsonNode expect = c.get("expect");
            server.reset();
            server.on(STATUS_PATH, reply(c.get("answer")));
            PoppySessionStatus status = lumo.poppy().getSessionStatus(
                c.get("request").get("personal_agent").asText(), c.get("request").get("sid").asText());
            assertThat(status.status()).as(name).isEqualTo(expect.get("status").asText());
            assertThat(status.isActive()).as(name).isEqualTo("active".equals(expect.get("status").asText()));
            assertThat(status.userId()).as(name).isEqualTo(textOrNull(expect.get("user_id")));
            assertThat(status.agentId()).as(name).isEqualTo(textOrNull(expect.get("agent_id")));
            assertThat(status.account()).as(name).isEqualTo(textOrNull(expect.get("account")));
            assertThat(status.signedIn()).as(name).isEqualTo(expect.get("signed_in").asBoolean());
            assertThat(status.lastSeenAt()).as(name).isEqualTo(textOrNull(expect.get("last_seen_at")));
            assertThat(status.lastSeenAtInstant().isPresent()).as(name).isEqualTo(!expect.get("last_seen_at").isNull());
            assertThat(status.raw()).as(name).isEqualTo(Json.toMap(c.get("answer").get("body")));
            FakeServer.Recorded sent = assertPoppyCall(name, STATUS_PATH);
            assertThat(sent.json()).as(name).isEqualTo(Json.toMap(c.get("request")));
        }
    }

    @Test
    void vectorEndSessionCases() {
        JsonNode cases = vector().get("end_session_cases");
        assertThat(cases).isNotEmpty();
        for (JsonNode c : cases) {
            String name = c.get("name").asText();
            JsonNode expect = c.get("expect");
            String personalAgent = c.get("request").get("personal_agent").asText();
            String sid = c.get("request").get("sid").asText();
            server.reset();
            server.on(END_PATH, reply(c.get("answer")));
            if (expect.has("error_class")) {
                assertThatThrownBy(() -> lumo.poppy().endSession(personalAgent, sid)).as(name)
                    .isExactlyInstanceOf(javaErrorClass(expect.get("error_class").asText()));
            } else {
                assertThat(lumo.poppy().endSession(personalAgent, sid)).as(name).isEqualTo(expect.get("ended").asBoolean());
            }
            FakeServer.Recorded sent = assertPoppyCall(name, END_PATH);
            assertThat(sent.json()).as(name).isEqualTo(Json.toMap(c.get("request")));
        }
    }

    // ── The request ───────────────────────────────────────────────────

    @Test
    void verifyRequestSendsOnlyTheProtocolHeaders() {
        server.on(VERIFY_PATH, Reply.json(verifiedBody(false)));
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Host", "internal-7.shop.svc.cluster.local");
        headers.put("Cookie", "sid=abc");
        headers.put("X-Api-Key", "must-not-leave");
        headers.put("POPPY-SESSION", "session.jwt");
        headers.put("Poppy-Version", "1.0");
        headers.put("authorization", "Bearer access.token");
        PoppyVerification who = lumo.poppy().verifyRequest(
            PoppyRequest.of("get", "https://shop.example.com/api/orders?page=2#top", headers));
        assertThat(who.active()).isTrue();

        FakeServer.Recorded sent = assertPoppyCall("all headers", VERIFY_PATH);
        assertThat(sent.json()).isEqualTo(Map.of(
            "method", "GET",
            "url", "https://shop.example.com/api/orders",
            "headers", Map.of("poppy-session", "session.jwt", "poppy-version", "1.0", "authorization", "Bearer access.token")));
        assertThat(sent.body()).doesNotContain("must-not-leave", "sid=abc", "svc.cluster.local");
    }

    @Test
    void multiValueHeadersAreJoined() {
        Map<String, Object> body = PoppyResource.buildVerifyBody(
            PoppyRequest.ofMultiValue("GET", "https://shop.example.com/", Map.of(
                "Poppy-Extensions", List.of("a;v=\"1.0\"", "", "b;v=\"2.0\""),
                "Poppy-Version", List.of("1.0"),
                "Cookie", List.of("sid=abc"))),
            PoppyVerifyOptions.of("orders:read orders:write", " ", "cart:read").resource(" ").allowReplay(false));
        assertThat(body).isEqualTo(Map.of(
            "method", "GET",
            "url", "https://shop.example.com/",
            "headers", Map.of("poppy-extensions", "a;v=\"1.0\", b;v=\"2.0\"", "poppy-version", "1.0"),
            "required_scope", "orders:read orders:write cart:read"));
    }

    @Test
    void requestToStringHidesHeaderValues() {
        PoppyRequest request = PoppyRequest.of("GET", "https://shop.example.com/",
            Map.of("Authorization", "Bearer access.token", "Poppy-Session", "session.jwt"));
        assertThat(request.toString()).contains("Authorization", "Poppy-Session").doesNotContain("access.token", "session.jwt");
    }

    @Test
    void badArgumentsAreRefusedBeforeAnyCall() {
        List<Runnable> bad = List.of(
            () -> lumo.poppy().verifyRequest(null),
            () -> lumo.poppy().verifyRequest(PoppyRequest.of("", "https://shop.example.com/", Map.of())),
            () -> lumo.poppy().verifyRequest(PoppyRequest.of("GET", " ", Map.of())),
            () -> lumo.poppy().getSessionStatus("", SID),
            () -> lumo.poppy().getSessionStatus(null, SID),
            () -> lumo.poppy().getSessionStatus(AGENT, ""),
            () -> lumo.poppy().getSessionStatus(AGENT, null),
            () -> lumo.poppy().endSession(" ", SID),
            () -> lumo.poppy().endSession(AGENT, " "));
        for (Runnable r : bad) {
            assertThatThrownBy(r::run).isInstanceOf(LumoAuthValidationException.class);
        }
        assertThatThrownBy(() -> PoppyResource.buildVerifyBody("", "GET", "/", List.of(), null))
            .isInstanceOf(LumoAuthConfigException.class).hasMessageContaining("publicOrigin");
        assertThat(server.requests()).isEmpty();
    }

    @Test
    void publicOriginIsCheckedForConfiguration() {
        assertThat(PoppyResource.requirePublicOrigin("https://shop.example.com/")).isEqualTo("https://shop.example.com");
        assertThat(PoppyResource.requirePublicOrigin(" https://example.com/shop// ")).isEqualTo("https://example.com/shop");
        assertThat(PoppyResource.requirePublicOrigin("http://localhost:8787")).isEqualTo("http://localhost:8787");
        for (String bad : new String[] {null, "", " ", "shop.example.com", "/shop", "ftp://shop.example.com",
            "https://shop.example.com/?a=1", "https://shop.example.com/#top", "https://user:pw@shop.example.com", "https://"}) {
            assertThatThrownBy(() -> PoppyResource.requirePublicOrigin(bad)).as("%s", bad)
                .isInstanceOf(LumoAuthConfigException.class).hasMessageContaining("publicOrigin");
        }
    }

    // ── Credentials ───────────────────────────────────────────────────

    @Test
    void missingCredentialsFailBeforeAnyCall() {
        PoppyRequest incoming = PoppyRequest.of("GET", "https://shop.example.com/", Map.of());
        for (String[] pair : new String[][] {{null, null}, {CLIENT_ID, null}, {null, CLIENT_SECRET}, {" ", CLIENT_SECRET}, {CLIENT_ID, ""}}) {
            LumoAuth client = LumoAuth.builder().baseUrl(server.url()).orgId("acme").apiKey("lmk_key")
                .clientId(pair[0]).clientSecret(pair[1]).build();
            assertThat(client.poppy().hasCredentials()).isFalse();
            List<Runnable> calls = List.of(
                () -> client.poppy().verifyRequest(incoming),
                () -> client.poppy().getSessionStatus(AGENT, SID),
                () -> client.poppy().endSession(AGENT, SID));
            for (Runnable call : calls) {
                assertThatThrownBy(call::run).isInstanceOf(LumoAuthConfigException.class)
                    .hasMessageContaining("poppy:verify").hasMessageContaining("clientId");
            }
        }
        assertThat(server.requests()).isEmpty();
    }

    @Test
    void clientCredentialsAloneBuildAClient() {
        LumoAuth client = LumoAuth.builder().baseUrl(server.url()).orgId("acme").apiKey(null)
            .clientId(CLIENT_ID).clientSecret(CLIENT_SECRET).build();
        assertThat(client.poppy().hasCredentials()).isTrue();
        server.on(END_PATH, Reply.json(Map.of("ended", true)));
        assertThat(client.poppy().endSession(AGENT, SID)).isTrue();
        assertPoppyCall("client credentials only", END_PATH);
    }

    @Test
    void aMissingOrgIdIsAConfigurationError() {
        LumoAuth client = LumoAuth.builder().baseUrl(server.url()).orgId(null).apiKey(null)
            .clientId(CLIENT_ID).clientSecret(CLIENT_SECRET).build();
        assumeTrue(client.orgId().isEmpty(), "LUMOAUTH_ORG_ID is set in this environment");
        assertThatThrownBy(() -> client.poppy().endSession(AGENT, SID)).isInstanceOf(LumoAuthConfigException.class);
        assertThat(server.requests()).isEmpty();
    }

    // ── Answers: fail closed ──────────────────────────────────────────

    @Test
    void anAnswerOfAnyOtherShapeIsNeverVerified() {
        Map<String, Object> session = Map.of("id", 4821, "sid", SID, "new", false, "started_at", "2026-11-26T10:15:00+00:00");
        Map<String, Object> relay = Map.of("status", 400, "headers", Map.of("Cache-Control", "no-store"),
            "body", Map.of("error", "invalid_session"));
        List<Object> answers = new ArrayList<>(List.of(
            "",
            "not json",
            "[]",
            "\"active\"",
            "null",
            Map.of("active", 1),
            Map.of("active", "false", "error", "invalid_session", "response", relay),
            // Verified, but a member has the wrong type or is missing.
            Map.of("active", true, "client_id", AGENT, "user_id", "usr_1", "session", "4821"),
            Map.of("active", true, "client_id", AGENT, "user_id", "usr_1", "session", Map.of("id", "4821", "sid", SID)),
            Map.of("active", true, "client_id", AGENT, "user_id", "usr_1", "session", Map.of("id", 48.5, "sid", SID)),
            Map.of("active", true, "client_id", AGENT, "user_id", "usr_1", "session", Map.of("id", 4821)),
            Map.of("active", true, "client_id", AGENT, "user_id", "usr_1", "session", Map.of("id", 4821, "sid", SID, "new", "no")),
            Map.of("active", true, "user_id", "usr_1", "session", session),
            Map.of("active", true, "client_id", "", "user_id", "usr_1", "session", session),
            Map.of("active", true, "client_id", AGENT, "session", session),
            Map.of("active", true, "client_id", AGENT, "user_id", 7, "session", session),
            Map.of("active", true, "client_id", AGENT, "user_id", "usr_1", "session", session, "signed_in", "true"),
            Map.of("active", true, "client_id", AGENT, "user_id", "usr_1", "session", session, "signed_in", true),
            Map.of("active", true, "client_id", AGENT, "user_id", "usr_1", "session", session, "signed_in", false,
                "account", Map.of("sub", "u-1")),
            Map.of("active", true, "client_id", AGENT, "user_id", "usr_1", "session", session, "account", "u-1"),
            Map.of("active", true, "client_id", AGENT, "user_id", "usr_1", "session", session, "account", Map.of("scope", "a")),
            Map.of("active", true, "client_id", AGENT, "user_id", "usr_1", "session", session,
                "account", Map.of("sub", "u-1", "exp", "soon")),
            Map.of("active", true, "client_id", AGENT, "user_id", "usr_1", "session", session,
                "account", Map.of("sub", "u-1", "aud", List.of(1))),
            // Refused, but there is no well-formed response to relay.
            Map.of("active", false, "response", relay),
            Map.of("active", false, "error", "invalid_session", "response", "400"),
            Map.of("active", false, "error", "invalid_session", "response", Map.of("headers", Map.of(), "body", Map.of())),
            Map.of("active", false, "error", "invalid_session", "response", Map.of("status", "400")),
            Map.of("active", false, "error", "invalid_session", "response", Map.of("status", 200)),
            Map.of("active", false, "error", "invalid_session", "response", Map.of("status", 302)),
            Map.of("active", false, "error", "invalid_session", "response", Map.of("status", 600)),
            Map.of("active", false, "error", "invalid_session", "response", Map.of("status", 400, "headers", "no-store")),
            Map.of("active", false, "error", "invalid_session", "response", Map.of("status", 400, "headers", Map.of("Retry-After", 42))),
            Map.of("active", false, "error", "invalid_session", "response", Map.of("status", 400, "body", "invalid_session")),
            Map.of("active", false, "error", "invalid_session", "response", Map.of("status", 400, "body", List.of()))));
        PoppyRequest incoming = PoppyRequest.of("GET", "https://shop.example.com/", Map.of("Poppy-Session", "session.jwt"));
        for (Object answer : answers) {
            server.on(VERIFY_PATH, Reply.json(200, answer));
            assertThatThrownBy(() -> lumo.poppy().verifyRequest(incoming)).as("%s", answer)
                .isInstanceOf(LumoAuthException.class)
                .isNotInstanceOf(LumoAuthApiException.class);
        }
    }

    @Test
    void lenientMembersOfAGoodAnswer() {
        // An account without scope, aud and exp; "aud" as one string; a refusal without headers and body.
        Map<String, Object> session = Map.of("id", 9007199254740993L, "sid", SID);
        server.queue(VERIFY_PATH,
            Reply.json(Map.of("active", true, "client_id", AGENT, "user_id", "usr_1", "session", session,
                "account", Map.of("sub", "u-1", "aud", "https://shop.example.com"))),
            Reply.json(Map.of("active", false, "error", "invalid_session", "response", Map.of("status", 400, "headers", List.of()))));
        PoppyRequest incoming = PoppyRequest.of("GET", "https://shop.example.com/", Map.of());

        PoppyVerification who = lumo.poppy().verifyRequest(incoming);
        assertThat(who.session().id()).isEqualTo(9007199254740993L);
        assertThat(who.session().isNew()).isFalse();
        assertThat(who.session().startedAtInstant()).isEmpty();
        assertThat(who.signedIn()).isTrue();
        assertThat(who.account().scope()).isEmpty();
        assertThat(who.account().scopes()).isEmpty();
        assertThat(who.account().aud()).containsExactly("https://shop.example.com");
        assertThat(who.account().exp()).isZero();
        assertThat(who.account().expiresAt()).isEmpty();
        assertThat(who.clientName()).isNull();
        assertThat(who.extensions()).isEmpty();

        PoppyVerification refusal = lumo.poppy().verifyRequest(incoming);
        assertThat(refusal.active()).isFalse();
        assertThat(refusal.errorDescription()).isNull();
        assertThat(refusal.response().status()).isEqualTo(400);
        assertThat(refusal.response().headers()).isEmpty();
        assertThat(refusal.response().hasBody()).isFalse();
    }

    @Test
    void theRelayBodyKeepsNullMembers() {
        server.on(VERIFY_PATH, Reply.json(200,
            "{\"active\":false,\"error\":\"invalid_session\",\"response\":{\"status\":400,\"headers\":{},"
                + "\"body\":{\"error\":\"invalid_session\",\"error_description\":null,\"detail\":{\"n\":1,\"list\":[true,null]}}}}"));
        PoppyVerification refusal = lumo.poppy().verifyRequest(PoppyRequest.of("GET", "https://shop.example.com/", Map.of()));
        assertThat(refusal.response().bodyJson())
            .isEqualTo("{\"error\":\"invalid_session\",\"error_description\":null,\"detail\":{\"n\":1,\"list\":[true,null]}}");
    }

    @Test
    void statusAndEndAnswersAreReadStrictly() {
        for (Object answer : new Object[] {"", "[]", Map.of(), Map.of("status", 1), Map.of("status", "active", "signed_in", "true"),
            Map.of("status", "active", "account", 7)}) {
            server.on(STATUS_PATH, Reply.json(200, answer));
            assertThatThrownBy(() -> lumo.poppy().getSessionStatus(AGENT, SID)).as("%s", answer)
                .isInstanceOf(LumoAuthValidationException.class);
        }
        for (Object answer : new Object[] {"", "true", Map.of(), Map.of("ended", "true"), Map.of("ended", 1)}) {
            server.on(END_PATH, Reply.json(200, answer));
            assertThatThrownBy(() -> lumo.poppy().endSession(AGENT, SID)).as("%s", answer)
                .isInstanceOf(LumoAuthValidationException.class);
        }
    }

    @Test
    void aStatusOtherThan200IsAnApiException() {
        PoppyRequest incoming = PoppyRequest.of("GET", "https://shop.example.com/", Map.of());
        // A 2xx that is not 200 is not an answer either, even when its body reads as verified.
        for (int status : new int[] {201, 202, 400, 500, 503}) {
            server.on(VERIFY_PATH, Reply.json(status, verifiedBody(false)));
            assertThatThrownBy(() -> lumo.poppy().verifyRequest(incoming)).as("%d", status)
                .isInstanceOf(LumoAuthApiException.class)
                .satisfies(e -> assertThat(((LumoAuthApiException) e).statusCode()).isEqualTo(status));
        }
    }

    @Test
    void anUnreachableServerIsANetworkException() {
        LumoAuth unreachable = LumoAuth.builder().baseUrl("http://127.0.0.1:1").orgId("acme").apiKey(null)
            .clientId(CLIENT_ID).clientSecret(CLIENT_SECRET).timeout(Duration.ofSeconds(5)).build();
        assertThatThrownBy(() -> unreachable.poppy().verifyRequest(PoppyRequest.of("GET", "https://shop.example.com/", Map.of())))
            .isInstanceOf(LumoAuthNetworkException.class);
    }

    // ── Helpers ───────────────────────────────────────────────────────

    /** Asserts the one recorded call: HTTP Basic, no other credential, a JSON body without credentials. */
    private FakeServer.Recorded assertPoppyCall(String name, String path) {
        FakeServer.Recorded sent = server.only();
        assertThat(sent.method()).as(name).isEqualTo("POST");
        assertThat(sent.path()).as(name).isEqualTo(path);
        assertThat(sent.header("Authorization")).as("%s: HTTP Basic", name).isEqualTo(BASIC);
        assertThat(sent.header("X-API-Key")).as("%s: no API key", name).isNull();
        assertThat(sent.header("Content-Type")).as(name).isEqualTo("application/json");
        assertThat(sent.headers().toString()).as("%s: no bearer token, no API key", name)
            .doesNotContain("BEARER_MUST_NOT_LEAVE", "lmk_must_not_leave");
        assertThat(sent.json()).as("%s: no credentials in the body", name).doesNotContainKeys("client_id", "client_secret");
        assertThat(sent.body()).as(name).doesNotContain(CLIENT_SECRET, "BEARER_MUST_NOT_LEAVE", "lmk_must_not_leave");
        return sent;
    }

    private static Map<String, Object> verifiedBody(boolean signedIn) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("active", true);
        body.put("client_id", AGENT);
        body.put("client_name", "Example Agent");
        body.put("user_id", "usr_Q7c1vK");
        body.put("session", Map.of("id", 4821, "sid", SID, "new", true, "started_at", "2026-11-26T10:15:00+00:00"));
        body.put("signed_in", signedIn);
        if (signedIn) {
            body.put("account", Map.of("sub", "u-1", "scope", "orders:read", "aud", List.of(AGENT), "exp", 1795000000, "token_type", "Bearer"));
        }
        body.put("version", "1.0");
        body.put("extensions", Map.of());
        return body;
    }

    private static Reply reply(JsonNode answer) {
        Reply reply = Reply.json(answer.get("status").asInt(), answer.get("body").toString());
        if (answer.has("headers")) {
            for (Map.Entry<String, JsonNode> header : answer.get("headers").properties()) {
                reply = reply.header(header.getKey(), header.getValue().asText());
            }
        }
        return reply;
    }

    private static PoppyVerifyOptions options(JsonNode node) {
        List<String> scopes = new ArrayList<>();
        JsonNode scope = node.get("required_scope");
        if (scope != null && scope.isArray()) {
            scope.forEach(s -> scopes.add(s.asText()));
        } else if (scope != null) {
            scopes.add(scope.asText());
        }
        return new PoppyVerifyOptions(scopes, node.has("resource") ? node.get("resource").asText() : null,
            node.has("allow_replay") && node.get("allow_replay").asBoolean());
    }

    /** The Java class of a contract error name, from the {@code java} column of errors.json. */
    private static Class<?> javaErrorClass(String contractName) {
        for (JsonNode error : ContractFiles.load("errors.json").get("errors")) {
            if (error.get("name").asText().equals(contractName)) {
                try {
                    return Class.forName("io.lumoauth.errors." + error.get("java").asText());
                } catch (ClassNotFoundException e) {
                    throw new AssertionError(e);
                }
            }
        }
        throw new AssertionError("errors.json has no " + contractName);
    }

    private static String textOrNull(JsonNode node) {
        return node == null || node.isNull() ? null : node.asText();
    }

    private static List<String> texts(JsonNode array) {
        List<String> out = new ArrayList<>();
        array.forEach(n -> out.add(n.asText()));
        return out;
    }
}
