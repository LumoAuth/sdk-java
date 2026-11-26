package io.lumoauth.spring;

import com.fasterxml.jackson.databind.JsonNode;
import io.lumoauth.internal.Json;
import io.lumoauth.spring.poppyapp.PoppyDemoApplication;
import io.lumoauth.spring.support.ContractFiles;
import io.lumoauth.spring.support.FakeServer;
import io.lumoauth.spring.support.FakeServer.Reply;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * {@link RequirePoppySession} end to end: a Spring Boot application on a real port, with a context
 * path, and a local server in place of LumoAuth. The tests speak raw HTTP, so they see the status
 * line, every header and the body exactly as a personal agent gets them.
 */
@SpringBootTest(classes = PoppyDemoApplication.class, webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
    "lumoauth.org-id=acme",
    "lumoauth.api-key=lmk_must_not_leave",
    "lumoauth.client-id=shop-api",
    "lumoauth.client-secret=shop-secret",
    "lumoauth.poppy.public-origin=https://shop.example.com/",
    "server.servlet.context-path=/shop",
})
class PoppySessionServerTest {

    static final FakeServer LUMO = new FakeServer();
    static final String VERIFY_PATH = "/orgs/acme/api/v1/poppy/sessions/verify";
    static final String BASIC = "Basic " + Base64.getEncoder().encodeToString("shop-api:shop-secret".getBytes(StandardCharsets.UTF_8));
    static final String AGENT = "https://agent.example/agent.json";

    /** Headers that the servlet container writes for every response. A relayed refusal is never chunked. */
    static final Set<String> CONTAINER_HEADERS = Set.of("date", "content-length", "connection");

    @DynamicPropertySource
    static void lumoUrl(DynamicPropertyRegistry registry) {
        registry.add("lumoauth.url", LUMO::url);
    }

    @AfterAll
    static void stop() {
        LUMO.close();
    }

    @Value("${local.server.port}")
    int port;

    @BeforeEach
    void reset() {
        LUMO.reset();
        PoppyDemoApplication.HANDLED.set(0);
    }

    // ── Verified ──────────────────────────────────────────────────────

    @Test
    void aVerifiedRequestReachesTheHandlerWithTheResult() throws Exception {
        LUMO.on(VERIFY_PATH, Reply.json(verified(true)));
        Wire answer = send("GET", "/shop/api/orders?page=2",
            "Poppy-Session: session.jwt", "Poppy-Version: 1.0", "Authorization: Bearer access.token",
            "Cookie: sid=abc", "X-Api-Key: must-not-leave");

        assertThat(answer.status).isEqualTo(200);
        Map<String, Object> seen = answer.json();
        assertThat(seen).containsEntry("handler", "orders").containsEntry("personal_agent", AGENT)
            .containsEntry("user_id", "usr_Q7c1vK").containsEntry("session_id", 4821).containsEntry("signed_in", true)
            .containsEntry("account", "0193a5c2-7d1e-7c7a-9a52-3f0f2b6c9e11").containsEntry("same_as_attribute", true);
        assertThat(PoppyDemoApplication.HANDLED).hasValue(1);

        // What LumoAuth was asked: the public address with the context path, only the protocol's
        // headers, the scope of the annotation, HTTP Basic and no API key.
        FakeServer.Recorded asked = LUMO.only();
        assertThat(asked.method()).isEqualTo("POST");
        assertThat(asked.json()).isEqualTo(Map.of(
            "method", "GET",
            "url", "https://shop.example.com/shop/api/orders",
            "headers", Map.of("poppy-session", "session.jwt", "poppy-version", "1.0", "authorization", "Bearer access.token"),
            "required_scope", "orders:read"));
        assertThat(asked.header("Authorization")).isEqualTo(BASIC);
        assertThat(asked.header("X-API-Key")).isNull();
        assertThat(asked.body()).doesNotContain("must-not-leave", "sid=abc", "shop-secret");
    }

    @Test
    void theAnnotationGivesTheScopeTheResourceAndTheReplaySwitch() throws Exception {
        LUMO.on(VERIFY_PATH, Reply.json(verified(true)));
        Wire answer = send("POST", "/shop/api/orders/ord_1042/return?x=1",
            "poppy-session: session.jwt", "poppy-version: 1.0", "AUTHORIZATION: DPoP access.token", "DPoP: dpop.proof",
            "Content-Type: application/json", "Content-Length: 0");
        assertThat(answer.status).isEqualTo(200);
        assertThat(answer.json()).containsEntry("handler", "return ord_1042");
        assertThat(LUMO.only().json()).isEqualTo(Map.of(
            "method", "POST",
            "url", "https://shop.example.com/shop/api/orders/ord_1042/return",
            "headers", Map.of("poppy-session", "session.jwt", "poppy-version", "1.0",
                "authorization", "DPoP access.token", "dpop", "dpop.proof"),
            "required_scope", "orders:read orders:write",
            "resource", "https://shop.example.com",
            "allow_replay", true));
    }

    @Test
    void anAnnotationOnTheClassCoversItsMethodsAndOneOnTheMethodReplacesIt() throws Exception {
        LUMO.on(VERIFY_PATH, Reply.json(verified(false)));
        Wire cart = send("GET", "/shop/api/cart", "Poppy-Session: session.jwt", "Poppy-Version: 1.0");
        assertThat(cart.status).isEqualTo(200);
        assertThat(cart.json()).containsEntry("handler", "cart").containsEntry("signed_in", false).containsEntry("account", null);
        assertThat(LUMO.only().json()).containsEntry("required_scope", "cart:read");

        LUMO.reset();
        Wire count = send("GET", "/shop/api/cart/count", "Poppy-Session: session.jwt", "Poppy-Version: 1.0");
        assertThat(count.status).isEqualTo(200);
        assertThat(LUMO.only().json()).doesNotContainKey("required_scope");
    }

    @Test
    void aHandlerWithoutTheAnnotationIsLeftAlone() throws Exception {
        Wire answer = send("GET", "/shop/open");
        assertThat(answer.status).isEqualTo(200);
        assertThat(answer.body).isEqualTo("open");
        assertThat(LUMO.requests()).isEmpty();
    }

    // ── The address ───────────────────────────────────────────────────

    @Test
    void theAddressComesFromThePublicOriginAndNeverFromTheRequest() throws Exception {
        LUMO.on(VERIFY_PATH, Reply.json(verified(false)));
        Wire answer = sendWithHost("evil.example", "GET", "/shop/api/catalog",
            "X-Forwarded-Host: evil.example", "X-Forwarded-Proto: http", "X-Forwarded-Port: 81",
            "X-Forwarded-Prefix: /evil", "Forwarded: host=evil.example;proto=http",
            "Poppy-Session: session.jwt", "Poppy-Version: 1.0");
        assertThat(answer.status).isEqualTo(200);
        FakeServer.Recorded asked = LUMO.only();
        assertThat(asked.json()).containsEntry("url", "https://shop.example.com/shop/api/catalog");
        assertThat(asked.body()).doesNotContain("evil");
    }

    // ── Refused ───────────────────────────────────────────────────────

    @Test
    void everyRefusalOfTheVectorIsRelayedUnchanged() throws Exception {
        int refusals = 0;
        for (JsonNode c : answerCases()) {
            JsonNode expect = c.get("expect");
            if (!"refused".equals(expect.get("outcome").asText())) {
                continue;
            }
            refusals++;
            String name = c.get("name").asText();
            JsonNode relay = expect.get("relay");
            reset();
            LUMO.on(VERIFY_PATH, reply(c.get("answer")));

            Wire answer = send("GET", "/shop/api/orders", "Poppy-Session: session.jwt", "Poppy-Version: 1.0");

            assertThat(answer.status).as(name).isEqualTo(relay.get("status").asInt());
            Map<String, String> expectedHeaders = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
            relay.get("headers").properties().forEach(h -> expectedHeaders.put(h.getKey(), h.getValue().asText()));
            if (relay.get("body").isNull()) {
                assertThat(answer.body).as("%s: no body", name).isEmpty();
                assertThat(answer.headers.get("content-length")).as("%s: no body", name).containsExactly("0");
                assertThat(answer.headers).as("%s: no Content-Type", name).doesNotContainKey("content-type");
            } else {
                expectedHeaders.put("Content-Type", relay.get("content_type").asText());
                assertThat(Json.parse(answer.body.getBytes(StandardCharsets.UTF_8), name)).as(name).isEqualTo(relay.get("body"));
            }
            expectedHeaders.forEach((header, value) ->
                assertThat(answer.headers.get(header.toLowerCase(Locale.ROOT))).as("%s: %s", name, header).containsExactly(value));
            // Every header of the relay, and nothing else next to what the container always writes.
            List<String> extra = new ArrayList<>(answer.headers.keySet());
            extra.removeIf(header -> expectedHeaders.containsKey(header) || CONTAINER_HEADERS.contains(header));
            assertThat(extra).as("%s: headers that nobody asked for", name).isEmpty();
            assertThat(PoppyDemoApplication.HANDLED).as("%s: the handler did not run", name).hasValue(0);
        }
        assertThat(refusals).isGreaterThanOrEqualTo(4);
    }

    // ── An SDK error ──────────────────────────────────────────────────

    @Test
    void everyErrorOfTheVectorBecomesA500ThatSaysNothing() throws Exception {
        int errors = 0;
        for (JsonNode c : answerCases()) {
            if (!"error".equals(c.get("expect").get("outcome").asText())) {
                continue;
            }
            errors++;
            String name = c.get("name").asText();
            JsonNode lumoAnswer = c.get("answer");
            reset();
            LUMO.on(VERIFY_PATH, reply(lumoAnswer));

            Wire answer = send("GET", "/shop/api/orders", "Poppy-Session: session.jwt", "Poppy-Version: 1.0");

            assertThat(answer.status).as(name).isEqualTo(500);
            assertThat(PoppyDemoApplication.HANDLED).as("%s: the handler did not run", name).hasValue(0);
            assertThat(LUMO.requests()).as(name).hasSize(1);
            // Nothing of LumoAuth's answer reaches the personal agent: not its status, not its
            // headers, not its words, and not the message of the SDK exception.
            assertThat(answer.headers).as(name).doesNotContainKeys("www-authenticate", "retry-after");
            List<String> forbidden = new ArrayList<>(List.of("poppy", "LumoAuth", "lumoauth", "Exception", "sessions/verify", "shop-api"));
            for (String member : new String[] {"error", "error_description"}) {
                JsonNode value = lumoAnswer.get("body").get(member);
                if (value != null && value.isTextual()) {
                    forbidden.add(value.asText());
                }
            }
            assertThat(answer.body).as(name).doesNotContain(forbidden);
        }
        assertThat(errors).isGreaterThanOrEqualTo(8);
    }

    // ── Helpers ───────────────────────────────────────────────────────

    private static JsonNode answerCases() {
        assumeTrue(ContractFiles.dir().isPresent(), "sdk-contract not found (set LUMO_SDK_CONTRACT)");
        return ContractFiles.load("vectors/poppy-verification.json").get("answer_cases");
    }

    private static Reply reply(JsonNode answer) {
        Reply reply = Reply.json(answer.get("status").asInt(), answer.get("body").toString());
        for (Map.Entry<String, JsonNode> header : answer.get("headers").properties()) {
            reply = reply.header(header.getKey(), header.getValue().asText());
        }
        return reply;
    }

    static Map<String, Object> verified(boolean signedIn) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("active", true);
        body.put("client_id", AGENT);
        body.put("client_name", "Example Agent");
        body.put("user_id", "usr_Q7c1vK");
        body.put("session", Map.of("id", 4821, "sid", "Yx2b7Qd_Kp8mR3vT1nWc4A", "new", !signedIn, "started_at", "2026-11-26T10:15:00+00:00"));
        body.put("signed_in", signedIn);
        if (signedIn) {
            body.put("account", Map.of("sub", "0193a5c2-7d1e-7c7a-9a52-3f0f2b6c9e11", "scope", "orders:read orders:write",
                "aud", List.of("https://shop.example.com"), "exp", 1795000000, "token_type", "Bearer"));
        }
        body.put("version", "1.0");
        body.put("extensions", Map.of());
        return body;
    }

    /** One response as it came over the wire. Header names are in lower case. */
    record Wire(int status, Map<String, List<String>> headers, String body) {
        Map<String, Object> json() {
            return Json.toMap(Json.parse(body.getBytes(StandardCharsets.UTF_8), "response body"));
        }
    }

    private Wire send(String method, String target, String... headerLines) throws Exception {
        return sendWithHost("127.0.0.1:" + port, method, target, headerLines);
    }

    /** Sends one HTTP/1.1 request over a socket and reads the whole answer. */
    private Wire sendWithHost(String host, String method, String target, String... headerLines) throws Exception {
        StringBuilder request = new StringBuilder(method + " " + target + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n");
        for (String line : headerLines) {
            request.append(line).append("\r\n");
        }
        request.append("\r\n");
        byte[] raw;
        try (Socket socket = new Socket("127.0.0.1", port)) {
            socket.setSoTimeout(20_000);
            OutputStream out = socket.getOutputStream();
            out.write(request.toString().getBytes(StandardCharsets.ISO_8859_1));
            out.flush();
            InputStream in = socket.getInputStream();
            ByteArrayOutputStream buffer = new ByteArrayOutputStream();
            in.transferTo(buffer);
            raw = buffer.toByteArray();
        }
        String text = new String(raw, StandardCharsets.UTF_8);
        int split = text.indexOf("\r\n\r\n");
        assertThat(split).as("a complete HTTP response: %s", text).isPositive();
        String[] head = text.substring(0, split).split("\r\n");
        Map<String, List<String>> headers = new TreeMap<>();
        for (int i = 1; i < head.length; i++) {
            int colon = head[i].indexOf(':');
            headers.computeIfAbsent(head[i].substring(0, colon).trim().toLowerCase(Locale.ROOT), k -> new ArrayList<>())
                .add(head[i].substring(colon + 1).trim());
        }
        String body = text.substring(split + 4);
        if (headers.getOrDefault("transfer-encoding", List.of()).contains("chunked")) {
            body = unchunk(body);
        }
        return new Wire(Integer.parseInt(head[0].split(" ")[1]), headers, body);
    }

    /** The body of a chunked response. The test bodies are ASCII, so characters count as bytes. */
    private static String unchunk(String chunked) {
        StringBuilder body = new StringBuilder();
        int at = 0;
        while (at < chunked.length()) {
            int lineEnd = chunked.indexOf("\r\n", at);
            int size = Integer.parseInt(chunked.substring(at, lineEnd).trim(), 16);
            if (size == 0) {
                break;
            }
            body.append(chunked, lineEnd + 2, lineEnd + 2 + size);
            at = lineEnd + 2 + size + 2;
        }
        return body.toString();
    }
}
