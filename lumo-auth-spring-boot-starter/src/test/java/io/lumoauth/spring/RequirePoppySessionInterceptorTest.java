package io.lumoauth.spring;

import com.fasterxml.jackson.databind.JsonNode;
import io.lumoauth.LumoAuth;
import io.lumoauth.errors.LumoAuthConfigException;
import io.lumoauth.errors.LumoAuthNetworkException;
import io.lumoauth.internal.Json;
import io.lumoauth.model.PoppyVerification;
import io.lumoauth.resources.PoppyResource;
import io.lumoauth.spring.support.ContractFiles;
import io.lumoauth.spring.support.FakeServer;
import io.lumoauth.spring.support.FakeServer.Reply;
import jakarta.servlet.http.HttpServletRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.core.annotation.AnnotationUtils;
import org.springframework.http.HttpMethod;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.asyncDispatch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.request;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * {@link RequirePoppySessionInterceptor}, {@link PoppyVerificationArgumentResolver},
 * {@link ServletRequests#toPoppyRequest} and {@link PoppyRelay} without a Spring Boot application:
 * the request cases of the contract vector, and the cases that need no real server.
 */
class RequirePoppySessionInterceptorTest {

    private static final String VERIFY_PATH = "/orgs/acme/api/v1/poppy/sessions/verify";

    private final FakeServer server = new FakeServer();
    private final LumoAuth lumo = LumoAuth.builder().baseUrl(server.url()).orgId("acme").apiKey("lmk_must_not_leave")
        .clientId("shop-api").clientSecret("shop-secret").build();
    private final Api api = new Api();

    @AfterEach
    void stop() {
        server.close();
    }

    private MockMvc mvc(RequirePoppySessionInterceptor interceptor) {
        return MockMvcBuilders.standaloneSetup(api)
            .addInterceptors(interceptor)
            .setCustomArgumentResolvers(new PoppyVerificationArgumentResolver())
            .build();
    }

    // ── The request cases of the vector ───────────────────────────────

    @Test
    void everyRequestCaseOfTheVectorGivesTheExpectedBody() {
        assumeTrue(ContractFiles.dir().isPresent(), "sdk-contract not found (set LUMO_SDK_CONTRACT)");
        JsonNode cases = ContractFiles.load("vectors/poppy-verification.json").get("request_cases");
        assertThat(cases).isNotEmpty();
        for (JsonNode c : cases) {
            String name = c.get("name").asText();
            HttpServletRequest incoming = servletRequest(c.get("incoming"));
            RequirePoppySession annotation = annotation(c.get("options"));

            Map<String, Object> body = PoppyResource.buildVerifyBody(
                ServletRequests.toPoppyRequest(c.get("public_origin").asText(), incoming),
                RequirePoppySessionInterceptor.options(annotation));

            assertThat(body).as(name).isEqualTo(Json.toMap(c.get("expected_body")));
        }
    }

    @Test
    void thePathIsKeptAsReceived() throws Exception {
        // The vector case path_is_kept_as_received, through the dispatcher and the interceptor.
        server.on(VERIFY_PATH, Reply.json(verified()));
        MockMvc mvc = mvc(new RequirePoppySessionInterceptor(lumo, "http://localhost:8787"));

        mvc.perform(request(HttpMethod.DELETE, URI.create("http://internal-7.shop.svc.cluster.local/api/files/a%20b/..%2Fc//d?x=1"))
                .header("Poppy-Session", "session.jwt.five").header("Poppy-Version", "1.0"))
            .andExpect(status().isOk()).andExpect(content().string("deleted for https://agent.example/agent.json"));

        assertThat(server.only().json()).isEqualTo(Map.of(
            "method", "DELETE",
            "url", "http://localhost:8787/api/files/a%20b/..%2Fc//d",
            "headers", Map.of("poppy-session", "session.jwt.five", "poppy-version", "1.0")));
    }

    @Test
    void aMountedApplicationSendsTheFullPath() throws Exception {
        server.on(VERIFY_PATH, Reply.json(verified()));
        MockMvc mvc = mvc(new RequirePoppySessionInterceptor(lumo, "https://example.com/base/"));

        mvc.perform(get("/shop/api/catalog").contextPath("/shop").header("Poppy-Session", "session.jwt").header("Poppy-Version", "1.0"))
            .andExpect(status().isOk());

        assertThat(server.only().json()).containsEntry("url", "https://example.com/base/shop/api/catalog");
    }

    @Test
    void aHostileHostHeaderIsIgnored() throws Exception {
        server.on(VERIFY_PATH, Reply.json(verified()));
        MockMvc mvc = mvc(new RequirePoppySessionInterceptor(lumo, "https://shop.example.com"));

        mvc.perform(get("/api/catalog")
                .with(r -> {
                    r.setServerName("evil.example");
                    r.setScheme("http");
                    r.setServerPort(81);
                    return r;
                })
                .header("Host", "evil.example").header("X-Forwarded-Host", "evil.example").header("X-Forwarded-Proto", "http")
                .header("Poppy-Session", "session.jwt").header("Poppy-Version", "1.0"))
            .andExpect(status().isOk());

        assertThat(server.only().json()).containsEntry("url", "https://shop.example.com/api/catalog");
        assertThat(server.only().body()).doesNotContain("evil");
    }

    // ── Verified, refused, failed ─────────────────────────────────────

    @Test
    void aRefusalIsWrittenAndTheHandlerDoesNotRun() throws Exception {
        server.queue(VERIFY_PATH,
            Reply.json(Map.of("active", false, "error", "account_required", "error_description", "This operation needs the user's account.",
                "scope", "orders:read",
                "response", refusalResponse(401, Map.of("Cache-Control", "no-store", "WWW-Authenticate", "Bearer scope=\"orders:read\""), null))),
            Reply.json(Map.of("active", false, "error", "invalid_session", "error_description", "No Session header.",
                "response", refusalResponse(400, Map.of("Cache-Control", "no-store"), Map.of("error", "invalid_session", "note", "é")))));
        MockMvc mvc = mvc(new RequirePoppySessionInterceptor(lumo, "https://shop.example.com"));

        MockHttpServletResponse withoutBody = mvc.perform(get("/api/catalog")).andReturn().getResponse();
        assertThat(withoutBody.getStatus()).isEqualTo(401);
        assertThat(withoutBody.getHeaderNames()).containsExactlyInAnyOrder("Cache-Control", "WWW-Authenticate", "Content-Length");
        assertThat(withoutBody.getHeader("Content-Length")).isEqualTo("0");
        assertThat(withoutBody.getHeader("WWW-Authenticate")).isEqualTo("Bearer scope=\"orders:read\"");
        assertThat(withoutBody.getContentType()).isNull();
        assertThat(withoutBody.getContentAsByteArray()).isEmpty();
        assertThat(withoutBody.isCommitted()).isTrue();

        MockHttpServletResponse withBody = mvc.perform(get("/api/catalog")).andReturn().getResponse();
        assertThat(withBody.getStatus()).isEqualTo(400);
        assertThat(withBody.getHeaderNames()).containsExactlyInAnyOrder("Cache-Control", "Content-Type", "Content-Length");
        assertThat(withBody.getContentType()).isEqualTo("application/json");
        assertThat(Json.toMap(Json.parse(withBody.getContentAsByteArray(), "relayed body")))
            .isEqualTo(Map.of("error", "invalid_session", "note", "é"));
        assertThat(api.handled).hasValue(0);
    }

    @Test
    void anSdkErrorIsThrownOnAndTheHandlerDoesNotRun() {
        LumoAuth unreachable = LumoAuth.builder().baseUrl("http://127.0.0.1:1").orgId("acme").apiKey(null)
            .clientId("shop-api").clientSecret("shop-secret").timeout(Duration.ofSeconds(5)).build();
        MockMvc mvc = mvc(new RequirePoppySessionInterceptor(unreachable, "https://shop.example.com"));

        assertThatThrownBy(() -> mvc.perform(get("/api/catalog").header("Poppy-Session", "session.jwt")))
            .hasRootCauseInstanceOf(java.io.IOException.class)
            .satisfies(e -> assertThat(chain(e)).anyMatch(LumoAuthNetworkException.class::isInstance));
        assertThat(api.handled).hasValue(0);
    }

    @Test
    void anAsynchronousHandlerIsVerifiedOnce() throws Exception {
        server.on(VERIFY_PATH, Reply.json(verified()));
        MockMvc mvc = mvc(new RequirePoppySessionInterceptor(lumo, "https://shop.example.com"));

        MvcResult started = mvc.perform(get("/api/slow").header("Poppy-Session", "session.jwt").header("Poppy-Version", "1.0"))
            .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.request().asyncStarted())
            .andReturn();
        mvc.perform(asyncDispatch(started)).andExpect(status().isOk()).andExpect(content().string("slow for usr_Q7c1vK"));

        assertThat(server.requests()).as("one verification for the two dispatches").hasSize(1);
    }

    // ── Configuration ─────────────────────────────────────────────────

    @Test
    void theInterceptorNeedsAPublicOrigin() {
        for (String bad : new String[] {null, "", " ", "shop.example.com", "https://shop.example.com/?a=1"}) {
            assertThatThrownBy(() -> new RequirePoppySessionInterceptor(lumo, bad)).as("%s", bad)
                .isInstanceOf(LumoAuthConfigException.class).hasMessageContaining("publicOrigin");
        }
        assertThat(new RequirePoppySessionInterceptor(lumo, "https://shop.example.com//").publicOrigin())
            .isEqualTo("https://shop.example.com");
    }

    @Test
    void withoutAPublicOriginAnAnnotatedHandlerNeverRuns() throws Exception {
        MockMvc mvc = mvc(RequirePoppySessionInterceptor.withoutPublicOrigin(lumo));

        assertThatThrownBy(() -> mvc.perform(get("/api/catalog").header("Poppy-Session", "session.jwt")))
            .satisfies(e -> assertThat(chain(e)).anyMatch(t -> t instanceof LumoAuthConfigException
                && t.getMessage().contains("lumoauth.poppy.public-origin") && t.getMessage().contains("Api#catalog")));
        assertThat(api.handled).hasValue(0);
        assertThat(server.requests()).isEmpty();

        mvc.perform(get("/open")).andExpect(status().isOk()).andExpect(content().string("open"));
    }

    @Test
    void aVerificationParameterNeedsTheAnnotation() {
        MockMvc mvc = mvc(new RequirePoppySessionInterceptor(lumo, "https://shop.example.com"));
        assertThatThrownBy(() -> mvc.perform(get("/unprotected")))
            .satisfies(e -> assertThat(chain(e)).anyMatch(t -> t instanceof IllegalStateException
                && t.getMessage().contains("@RequirePoppySession")));
        assertThat(api.handled).hasValue(0);
        assertThat(server.requests()).isEmpty();
    }

    @Test
    void onlyARefusalCanBeRelayed() throws Exception {
        server.on(VERIFY_PATH, Reply.json(verified()));
        PoppyVerification who = lumo.poppy().verifyRequest(
            ServletRequests.toPoppyRequest("https://shop.example.com", new MockHttpServletRequest("GET", "/api/catalog")));
        assertThat(who.active()).isTrue();
        MockHttpServletResponse response = new MockHttpServletResponse();
        assertThatThrownBy(() -> PoppyRelay.relay(who, response)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> PoppyRelay.relay(null, response)).isInstanceOf(IllegalArgumentException.class);
        assertThat(response.isCommitted()).isFalse();
    }

    // ── Helpers ───────────────────────────────────────────────────────

    @RestController
    static class Api {
        final AtomicInteger handled = new AtomicInteger();

        @RequirePoppySession
        @GetMapping("/api/catalog")
        String catalog(PoppyVerification who) {
            handled.incrementAndGet();
            return "catalog for " + who.clientId();
        }

        @RequirePoppySession
        @DeleteMapping("/api/files/**")
        String delete(PoppyVerification who) {
            handled.incrementAndGet();
            return "deleted for " + who.clientId();
        }

        @RequirePoppySession
        @GetMapping("/api/slow")
        Callable<String> slow(PoppyVerification who) {
            handled.incrementAndGet();
            return () -> "slow for " + who.userId();
        }

        @GetMapping("/open")
        String open() {
            return "open";
        }

        @GetMapping("/unprotected")
        String unprotected(PoppyVerification who) {
            handled.incrementAndGet();
            return "never";
        }
    }

    private static Map<String, Object> verified() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("active", true);
        body.put("client_id", "https://agent.example/agent.json");
        body.put("user_id", "usr_Q7c1vK");
        body.put("session", Map.of("id", 4821, "sid", "Yx2b7Qd_Kp8mR3vT1nWc4A", "new", true));
        body.put("signed_in", false);
        return body;
    }

    private static Map<String, Object> refusalResponse(int status, Map<String, String> headers, Map<String, Object> body) {
        Map<String, Object> response = new LinkedHashMap<>();
        response.put("status", status);
        response.put("headers", headers);
        response.put("body", body);
        return response;
    }

    /** A servlet request as a container builds it from the request line and the headers of a vector case. */
    private static HttpServletRequest servletRequest(JsonNode incoming) {
        String target = incoming.get("target").asText();
        int query = target.indexOf('?');
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setMethod(incoming.get("method").asText());
        request.setRequestURI(query < 0 ? target : target.substring(0, query));
        request.setQueryString(query < 0 ? null : target.substring(query + 1));
        for (JsonNode pair : incoming.get("headers")) {
            request.addHeader(pair.get(0).asText(), pair.get(1).asText());
        }
        return request;
    }

    /** The annotation that states the options of a vector case. */
    private static RequirePoppySession annotation(JsonNode options) {
        Map<String, Object> attributes = new LinkedHashMap<>();
        List<String> scopes = new ArrayList<>();
        JsonNode scope = options.get("required_scope");
        if (scope != null && scope.isArray()) {
            scope.forEach(s -> scopes.add(s.asText()));
        } else if (scope != null) {
            scopes.add(scope.asText());
        }
        attributes.put("value", scopes.toArray(String[]::new));
        if (options.has("resource")) {
            attributes.put("resource", options.get("resource").asText());
        }
        if (options.has("allow_replay")) {
            attributes.put("allowReplay", options.get("allow_replay").asBoolean());
        }
        return AnnotationUtils.synthesizeAnnotation(attributes, RequirePoppySession.class, null);
    }

    private static List<Throwable> chain(Throwable e) {
        List<Throwable> out = new ArrayList<>();
        for (Throwable t = e; t != null && !out.contains(t); t = t.getCause()) {
            out.add(t);
        }
        return out;
    }
}
