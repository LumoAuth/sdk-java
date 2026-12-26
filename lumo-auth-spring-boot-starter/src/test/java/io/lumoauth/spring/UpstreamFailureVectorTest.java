package io.lumoauth.spring;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.fasterxml.jackson.databind.JsonNode;
import io.lumoauth.internal.Json;
import io.lumoauth.spring.guardapp.GuardedApplication;
import io.lumoauth.spring.support.ContractFiles;
import io.lumoauth.spring.support.FakeServer;
import io.lumoauth.spring.support.FakeServer.Reply;
import io.lumoauth.spring.support.TestIssuer;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import org.slf4j.LoggerFactory;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.env.SystemEnvironmentPropertySource;

/**
 * Runs the cases of {@code sdk-contract/vectors/upstream-failure.json} against a real application on a real
 * port. Each case runs on four guards: {@code @RequirePermission}, {@code @PreAuthorize("@lumo...")}, the
 * permission evaluator and a rule of the application's own filter chain.
 */
class UpstreamFailureVectorTest {

    private static final String CHECK = "/api/v1/authz/check";
    private static final String AUDIENCE = "https://api.acme.test";
    private static final String API_KEY = "lmk_test_4f1c9a7e2b6d";
    /** Words that only LumoAuth's answers hold: they must never reach the caller. */
    private static final String UPSTREAM_WORDS = "upstream-words-7f3a";
    private static final List<String> GUARDS = List.of("/annotation", "/expression", "/evaluator", "/chain");
    private static final HttpClient HTTP = HttpClient.newHttpClient();

    private static FakeServer lumo;
    private static TestIssuer issuer;
    private static JsonNode vector;
    private static ConfigurableApplicationContext app;
    private static final ListAppender<ILoggingEvent> log = new ListAppender<>();

    @BeforeAll
    static void start() {
        assumeTrue(ContractFiles.dir().isPresent(), "sdk-contract not found");
        vector = ContractFiles.load("vectors/upstream-failure.json");
        lumo = new FakeServer();
        issuer = TestIssuer.platform(lumo, "acme");
        app = new SpringApplicationBuilder(GuardedApplication.class)
            .web(WebApplicationType.SERVLET)
            .initializers(context -> context.getEnvironment().getPropertySources().replace("systemEnvironment",
                new SystemEnvironmentPropertySource("systemEnvironment", new HashMap<>())))
            .run("--server.port=0", "--lumoauth.url=" + lumo.url(), "--lumoauth.org-id=acme", "--lumoauth.api-key=" + API_KEY,
                "--lumoauth.audience=" + AUDIENCE, "--lumoauth.timeout=2s", "--spring.main.banner-mode=off",
                "--logging.level.root=WARN");
        log.start();
        ((Logger) LoggerFactory.getLogger(LumoAuthorization.class)).addAppender(log);
    }

    @AfterAll
    static void stop() {
        if (app != null) {
            app.close();
        }
        if (lumo != null) {
            lumo.close();
        }
    }

    private static HttpResponse<String> get(String path, String token) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(
                "http://127.0.0.1:" + app.getEnvironment().getProperty("local.server.port") + path))
            .header("Authorization", "Bearer " + token).GET().build();
        return HTTP.send(request, HttpResponse.BodyHandlers.ofString());
    }

    /** A token for this API only: the check then runs with the application's API key. */
    private static String tokenForThisApi() {
        return issuer.token(AUDIENCE, "u1", "orders:read");
    }

    /** A token that also names LumoAuth's API: the check then runs as the caller. */
    private static String tokenForBothApis() {
        return issuer.token(List.of(AUDIENCE, issuer.issuer), "u1", "orders:read");
    }

    /** Sets LumoAuth's answer for the case. The returned latch ends the wait of a case without an answer. */
    private static CountDownLatch upstream(JsonNode upstream) {
        CountDownLatch release = new CountDownLatch(1);
        if (upstream.path("network_error").asBoolean()) {
            lumo.on(CHECK, Reply.drop());
            return release;
        }
        if (upstream.path("timeout").asBoolean()) {
            lumo.on(CHECK, request -> {
                try {
                    release.await(20, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                // An answer that comes too late must not be used.
                return Reply.json(Map.of("allowed", true));
            });
            return release;
        }
        int status = upstream.get("status").asInt();
        JsonNode body = upstream.get("body");
        String text;
        if (body != null && body.isTextual()) {
            text = body.asText();
        } else {
            Map<String, Object> members = new LinkedHashMap<>(body == null ? Map.of() : Json.toMap(body));
            if (status >= 400) {
                members.put("error_description", UPSTREAM_WORDS);
            }
            text = Json.encodeToString(members);
        }
        Reply reply = Reply.json(status, text);
        JsonNode headers = upstream.get("headers");
        if (headers != null) {
            for (Map.Entry<String, JsonNode> header : headers.properties()) {
                reply = reply.header(header.getKey(), header.getValue().asText());
            }
        }
        lumo.on(CHECK, reply);
        return release;
    }

    @TestFactory
    Stream<DynamicTest> everyGuardFollowsEveryCase() {
        assumeTrue(vector != null);
        List<DynamicTest> tests = new ArrayList<>();
        for (JsonNode testCase : vector.get("cases")) {
            for (String guard : GUARDS) {
                tests.add(DynamicTest.dynamicTest(testCase.get("name").asText() + " on " + guard, () -> run(testCase, guard)));
            }
        }
        return tests.stream();
    }

    private static void run(JsonNode testCase, String guard) throws Exception {
        boolean asCaller = "caller".equals(testCase.get("credential").asText());
        String token = asCaller ? tokenForBothApis() : tokenForThisApi();
        // The key set is read before the case, so that the case counts only the check.
        assertThat(get("/unguarded", token).statusCode()).isEqualTo(200);
        CountDownLatch release = upstream(testCase.get("upstream"));
        lumo.reset();
        log.list.clear();
        int runsBefore = GuardedApplication.HANDLER_RUNS.get();

        HttpResponse<String> answer;
        try {
            answer = get(guard, token);
        } finally {
            release.countDown();
        }

        // One request to LumoAuth, with the credential of the case.
        assertThat(lumo.requests()).hasSize(1);
        FakeServer.Recorded check = lumo.only();
        assertThat(check.path()).isEqualTo(CHECK);
        if (asCaller) {
            assertThat(check.header("Authorization")).isEqualTo("Bearer " + token);
            assertThat(check.header("X-API-Key")).isNull();
        } else {
            assertThat(check.header("X-API-Key")).isEqualTo(API_KEY);
            assertThat(check.header("Authorization")).isNull();
            assertThat(check.json()).containsEntry("subject", Map.of("type", "user", "id", "u1"));
        }

        int status = answer.statusCode();
        JsonNode expected = testCase.get("caller_status");
        if (expected != null && expected.isTextual()) {
            assertThat(expected.asText()).isEqualTo("pass");
            assertThat(status).isEqualTo(200);
            assertThat(answer.body()).isEqualTo("ran");
            assertThat(GuardedApplication.HANDLER_RUNS.get()).isEqualTo(runsBefore + 1);
            return;
        }
        if (expected != null) {
            assertThat(status).isEqualTo(expected.asInt());
        } else {
            List<Integer> allowed = new ArrayList<>();
            testCase.get("caller_status_one_of").forEach(value -> allowed.add(value.asInt()));
            assertThat(allowed).contains(status);
        }
        // The handler did not run, and nothing of LumoAuth's answer reached the caller.
        assertThat(GuardedApplication.HANDLER_RUNS.get()).isEqualTo(runsBefore);
        assertThat(answer.body()).doesNotContain(UPSTREAM_WORDS).doesNotContain("the application's own error page");
        assertThat(answer.headers().map().toString()).doesNotContain(UPSTREAM_WORDS);

        if (status == 503 || status == 502) {
            assertThat(Json.toMap(Json.parse(answer.body().getBytes(), "answer")))
                .isEqualTo(Json.toMap(vector.get("error_bodies").get(Integer.toString(status))));
            assertThat(answer.headers().firstValue("Cache-Control")).contains("no-store");
            assertThat(answer.headers().firstValue("WWW-Authenticate")).isEmpty();
            // The reason is in the log once, as a warning, without a credential.
            List<ILoggingEvent> warnings = log.list.stream().filter(event -> event.getLevel().isGreaterOrEqual(Level.WARN)).toList();
            assertThat(warnings).hasSize(1);
            assertThat(warnings.get(0).getFormattedMessage()).contains("doc.edit").doesNotContain(API_KEY).doesNotContain(token);
        }
        if (status == 401) {
            assertThat(answer.headers().firstValue("WWW-Authenticate")).isPresent();
        }
        JsonNode headers = testCase.get("caller_headers");
        if (headers != null) {
            for (Map.Entry<String, JsonNode> header : headers.properties()) {
                assertThat(answer.headers().firstValue(header.getKey())).contains(header.getValue().asText());
            }
        } else {
            assertThat(answer.headers().firstValue("Retry-After")).isEmpty();
        }
    }

    @Test
    void twoEqualChecksAreTwoRequestsToLumoAuth() throws Exception {
        assumeTrue(vector != null);
        String token = tokenForThisApi();
        assertThat(get("/unguarded", token).statusCode()).isEqualTo(200);
        lumo.on(CHECK, Reply.json(Map.of("allowed", true)));
        lumo.reset();
        assertThat(get("/annotation", token).statusCode()).isEqualTo(200);
        // The permission is taken away: the next request is refused, because no answer is kept.
        lumo.on(CHECK, Reply.json(Map.of("allowed", false)));
        assertThat(get("/annotation", token).statusCode()).isEqualTo(403);
        assertThat(lumo.requests()).hasSize(2);
    }

    @Test
    void springsOwnResourceServerSupportGets503WhileTheKeySetCannotBeRead() throws Exception {
        assumeTrue(vector != null);
        try (FakeServer broken = new FakeServer()) {
            TestIssuer other = TestIssuer.platform(broken, "acme");
            broken.on("/orgs/acme/api/v1/.well-known/jwks.json", Reply.json(500, Map.of("error_description", UPSTREAM_WORDS)));
            try (ConfigurableApplicationContext second = new SpringApplicationBuilder(GuardedApplication.class)
                .web(WebApplicationType.SERVLET)
                .initializers(context -> context.getEnvironment().getPropertySources().replace("systemEnvironment",
                    new SystemEnvironmentPropertySource("systemEnvironment", new HashMap<>())))
                .run("--server.port=0", "--lumoauth.url=" + broken.url(), "--lumoauth.org-id=acme", "--lumoauth.api-key=" + API_KEY,
                    "--lumoauth.audience=" + AUDIENCE, "--lumoauth.timeout=2s", "--spring.main.banner-mode=off",
                    "--logging.level.root=WARN")) {
                URI address = URI.create("http://127.0.0.1:" + second.getEnvironment().getProperty("local.server.port") + "/opaque/ping");
                HttpRequest request = HttpRequest.newBuilder(address)
                    .header("Authorization", "Bearer " + other.token(AUDIENCE, "u1", "orders:read")).GET().build();
                HttpResponse<String> answer = HTTP.send(request, HttpResponse.BodyHandlers.ofString());
                assertThat(answer.statusCode()).isEqualTo(503);
                assertThat(answer.body()).isEqualTo("{\"error\":\"temporarily_unavailable\"}");
                assertThat(answer.headers().firstValue("WWW-Authenticate")).isEmpty();
                // The key set is readable again: the same token passes, so the 503 was not a verdict about it.
                broken.on("/orgs/acme/api/v1/.well-known/jwks.json", Reply.json(io.lumoauth.aauth.Jwks.of(other.key.publicJwk())));
                // A failed fetch is remembered for 30 seconds. The test does not wait for that.
                ((io.lumoauth.verify.IssuerKeys) org.springframework.test.util.ReflectionTestUtils.getField(
                    second.getBean(io.lumoauth.verify.AccessTokenVerifier.class), "keys")).clear();
                assertThat(HTTP.send(request, HttpResponse.BodyHandlers.ofString()).body()).isEqualTo("open");
            }
        }
    }

    @Test
    void anApplicationCanWriteItsOwnAnswerWithTheSameStatus() throws Exception {
        assumeTrue(vector != null);
        LumoAuthNoDecisionException failure = LumoAuthNoDecisionException.unavailable(java.time.Duration.ofSeconds(7),
            new IllegalStateException(UPSTREAM_WORDS));
        assertThat(failure.status()).isEqualTo(503);
        assertThat(failure.error()).isEqualTo("temporarily_unavailable");
        assertThat(failure.retryAfterSeconds()).hasValue(7);
        assertThat(failure.getMessage()).doesNotContain(UPSTREAM_WORDS);
        LumoAuthNoDecisionException refused = LumoAuthNoDecisionException.refused(new IllegalStateException(UPSTREAM_WORDS));
        assertThat(refused.status()).isEqualTo(502);
        assertThat(refused.error()).isEqualTo("server_error");
        assertThat(refused.retryAfterSeconds()).isEmpty();
        assertThat(refused.getMessage()).doesNotContain(UPSTREAM_WORDS);
        // Found inside the exception that a servlet container builds around it.
        assertThat(LumoAuthNoDecisionException.find(new jakarta.servlet.ServletException("failed", new RuntimeException(refused))))
            .isSameAs(refused);
        assertThat(LumoAuthNoDecisionException.find(new RuntimeException("another error"))).isNull();
        // The beans that answer it are in the application.
        assertThat(app.getBeansOfType(LumoAuthNoDecisionHandler.class)).hasSize(1);
        assertThat(app.getBeansOfType(LumoAuthNoDecisionFilter.class)).hasSize(1);
        assertThat(app.getBean(LumoAuthNoDecisionFilter.class).getOrder()).isEqualTo(-101);
        assertThat(app.getBeansOfType(LumoAuthNoDecisionExceptionResolver.class)).hasSize(1);
    }
}
