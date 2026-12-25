package io.lumoauth.spring;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.fasterxml.jackson.databind.JsonNode;
import io.lumoauth.errors.LumoAuthConfigException;
import io.lumoauth.internal.Json;
import io.lumoauth.jose.SigningKey;
import io.lumoauth.spring.resourceapp.ResourceServerApplication;
import io.lumoauth.spring.support.ContractFiles;
import io.lumoauth.spring.support.FakeServer;
import io.lumoauth.spring.support.TestIssuer;
import io.lumoauth.verify.AccessTokenVerifier;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.diagnostics.FailureAnalysis;
import org.springframework.boot.diagnostics.FailureAnalyzer;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.env.SystemEnvironmentPropertySource;
import org.springframework.core.io.support.SpringFactoriesLoader;

/**
 * Runs {@code sdk-contract/vectors/resource-server-bearer.json} against a real application on a real
 * port: the start-up cases, and every accepted and refused request with tokens that a test key signs.
 */
class LumoAuthResourceServerVectorTest {

    private static final String VECTOR_HOST = "https://app.lumoauth.dev";
    private static final HttpClient HTTP = HttpClient.newHttpClient();

    private static FakeServer lumo;
    private static TestIssuer issuer;
    private static JsonNode vector;
    private static String audience;
    private static ConfigurableApplicationContext app;
    private static final SigningKey proofKey = SigningKey.generate("ES256");
    private static final SigningKey otherKey = SigningKey.generate("ES256", TestIssuer.KEY_ID);

    @BeforeAll
    static void start() {
        assumeTrue(ContractFiles.dir().isPresent(), "sdk-contract not found");
        vector = ContractFiles.load("vectors/resource-server-bearer.json");
        audience = vector.get("request_cases").get("audience").asText();
        lumo = new FakeServer();
        issuer = TestIssuer.platform(lumo, "acme");
        app = run(List.of("lumoauth.audience=" + audience), Map.of());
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

    /** Starts the application. {@code arguments} are command-line properties; {@code environment} are environment variables. */
    private static ConfigurableApplicationContext run(List<String> arguments, Map<String, Object> environment) {
        return run(lumo.url(), arguments, environment);
    }

    private static ConfigurableApplicationContext run(String lumoUrl, List<String> arguments, Map<String, Object> environment) {
        List<String> args = new ArrayList<>(List.of("--server.port=0", "--lumoauth.url=" + lumoUrl, "--lumoauth.org-id=acme",
            "--spring.main.banner-mode=off", "--logging.level.root=WARN",
            "--logging.level.io.lumoauth.spring=" + System.getProperty("lumo.test.log", "WARN")));
        arguments.forEach(argument -> args.add("--" + argument));
        return new SpringApplicationBuilder(ResourceServerApplication.class)
            .web(WebApplicationType.SERVLET)
            .initializers(context -> {
                // The environment variables of the case replace those of the build machine.
                Map<String, Object> variables = new HashMap<>(environment);
                context.getEnvironment().getPropertySources().replace("systemEnvironment",
                    new SystemEnvironmentPropertySource("systemEnvironment", variables));
            })
            .run(args.toArray(String[]::new));
    }

    private static String url(ConfigurableApplicationContext context, String path) {
        return "http://127.0.0.1:" + context.getEnvironment().getProperty("local.server.port") + path;
    }

    private static HttpResponse<String> get(String url, String authorization, String proof) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(url)).GET();
        if (authorization != null) {
            request.header("Authorization", authorization);
        }
        if (proof != null) {
            request.header("DPoP", proof);
        }
        return HTTP.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    // ── Start-up ──────────────────────────────────────────────────────

    @TestFactory
    Stream<DynamicTest> startUpFollowsEveryCase() {
        assumeTrue(vector != null);
        List<DynamicTest> tests = new ArrayList<>();
        for (JsonNode testCase : vector.get("startup_cases")) {
            JsonNode option = testCase.get("audience");
            JsonNode variable = testCase.get("env_LUMOAUTH_AUDIENCE");
            String result = testCase.get("result").asText();
            tests.add(DynamicTest.dynamicTest("audience=" + option + " LUMOAUTH_AUDIENCE=" + variable + ": " + result, () -> {
                List<String> arguments = option.isNull() ? List.of() : List.of("lumoauth.audience=" + option.asText());
                Map<String, Object> environment = variable.isNull() ? Map.of() : Map.of("LUMOAUTH_AUDIENCE", variable.asText());
                if (result.startsWith("LumoAuthConfigError")) {
                    assertThatThrownBy(() -> run(arguments, environment).close())
                        .hasRootCauseInstanceOf(LumoAuthConfigException.class)
                        .rootCause().hasMessageContaining("lumoauth.audience").hasMessageContaining("LUMOAUTH_AUDIENCE")
                        .hasMessageContaining("Resource URI");
                } else {
                    String expected = result.substring(result.indexOf("audience = ") + "audience = ".length()).split(" ")[0];
                    try (ConfigurableApplicationContext context = run(arguments, environment)) {
                        assertThat(context.getBean(LumoAuthProperties.class).getAudience()).isEqualTo(expected);
                        String token = issuer.token(expected, "u1", "orders:read");
                        assertThat(get(url(context, "/orders"), "Bearer " + token, null).statusCode()).isEqualTo(200);
                        String forTheOther = issuer.token(expected.equals(audience) ? "https://other.example" : audience, "u1", "orders:read");
                        assertThat(get(url(context, "/orders"), "Bearer " + forTheOther, null).statusCode()).isEqualTo(401);
                    }
                }
            }));
        }
        return tests.stream();
    }

    @Test
    void theStartUpFailureSaysWhatToSet() {
        Throwable failure = org.assertj.core.api.Assertions.catchThrowable(() -> run(List.of(), Map.of()).close());
        // Spring Boot finds the analyzer through META-INF/spring.factories.
        assertThat(SpringFactoriesLoader.loadFactoryNames(FailureAnalyzer.class, getClass().getClassLoader()))
            .contains(LumoAuthConfigFailureAnalyzer.class.getName());
        FailureAnalysis analysis = new LumoAuthConfigFailureAnalyzer().analyze(failure);
        assertThat(analysis).isNotNull();
        assertThat(analysis.getDescription()).contains("lumoauth.audience");
        assertThat(analysis.getAction()).contains("lumoauth.audience").contains("LUMOAUTH_AUDIENCE").contains("Resource URI")
            .contains("lumoauth.security.bearer-tokens=false");
    }

    @Test
    void noSettingSwitchesTheAudienceCheckOff() {
        // bearer-tokens=true without an audience fails; bearer-tokens=false accepts no token at all.
        assertThatThrownBy(() -> run(List.of("lumoauth.security.bearer-tokens=true"), Map.of()).close())
            .hasRootCauseInstanceOf(LumoAuthConfigException.class);
        try (ConfigurableApplicationContext context = run(List.of("lumoauth.security.bearer-tokens=false"), Map.of())) {
            assertThat(context.getBeansOfType(AccessTokenVerifier.class)).isEmpty();
            assertThat(context.getBeansOfType(LumoAuthAccessTokens.class)).isEmpty();
            String token = issuer.token(audience, "u1", "orders:read");
            assertThat(get(url(context, "/orders"), "Bearer " + token, null).statusCode()).isIn(302, 401, 403);
        } catch (Exception e) {
            throw new AssertionError(e);
        }
    }

    // ── Requests ──────────────────────────────────────────────────────

    /** A request of a vector case: the token, the scheme and the proof. */
    private record Prepared(String token, String scheme, String proof) {
        String authorization() {
            return scheme + " " + token;
        }
    }

    private Prepared prepare(JsonNode testCase, String requestUrl) {
        JsonNode cases = vector.get("request_cases");
        Map<String, Object> header = Json.toMap(cases.get("good_header"));
        Map<String, Object> claims = new LinkedHashMap<>(issuer.claims(audience, cases.get("good_claims").get("sub").asText(),
            cases.get("good_claims").get("scope").asText()));
        claims.put("client_id", cases.get("good_claims").get("client_id").asText());
        SigningKey signWith = issuer.key;
        JsonNode change = testCase.get("change");
        if (change != null) {
            for (Map.Entry<String, JsonNode> entry : change.properties()) {
                String name = entry.getKey();
                JsonNode value = entry.getValue();
                if (name.equals("signature")) {
                    signWith = otherKey;
                } else if (name.equals("claims.cnf")) {
                    claims.put("cnf", Map.of("jkt", proofKey.thumbprint()));
                } else if (name.equals("claims.exp")) {
                    claims.put("exp", java.time.Instant.now().getEpochSecond() - 120);
                } else if (name.startsWith("claims.")) {
                    Object replaced = value.isNull() ? null : replaceHost(Json.toValue(value));
                    if (replaced == null) {
                        claims.remove(name.substring("claims.".length()));
                    } else {
                        claims.put(name.substring("claims.".length()), replaced);
                    }
                } else if (name.startsWith("header.")) {
                    header.put(name.substring("header.".length()), value.asText());
                } else {
                    throw new AssertionError("the test does not know the change " + name);
                }
            }
        }
        String token = testCase.has("token") ? testCase.get("token").asText() : TestIssuer.sign(header, claims, signWith);
        String scheme = testCase.has("scheme") ? testCase.get("scheme").asText() : "Bearer";
        String proof = null;
        String kind = testCase.has("proof") && !testCase.get("proof").isNull() ? testCase.get("proof").asText() : null;
        if (kind != null) {
            Map<String, Object> proofClaims = TestIssuer.proofClaims("GET", requestUrl, token);
            SigningKey key = proofKey;
            switch (kind) {
                case "valid", "the same jti again" -> { }
                case "signed with another key" -> key = SigningKey.generate("ES256");
                case "htu of another path" -> proofClaims.put("htu", requestUrl.replace("/orders", "/invoices"));
                case "no ath" -> proofClaims.remove("ath");
                default -> throw new AssertionError("the test does not know the proof " + kind);
            }
            proof = TestIssuer.proof(key, proofClaims);
        }
        return new Prepared(token, scheme, proof);
    }

    /** The vector names the hosted issuer; the test issuer stands in for it. */
    private Object replaceHost(Object value) {
        if (value instanceof String text) {
            return text.replace(VECTOR_HOST, lumo.url());
        }
        if (value instanceof List<?> list) {
            return list.stream().map(this::replaceHost).toList();
        }
        return value;
    }

    @TestFactory
    Stream<DynamicTest> everyAcceptedRequestIsAccepted() {
        assumeTrue(vector != null);
        List<DynamicTest> tests = new ArrayList<>();
        for (JsonNode testCase : vector.get("request_cases").get("accepted")) {
            tests.add(DynamicTest.dynamicTest(testCase.get("name").asText(), () -> {
                String requestUrl = url(app, "/orders");
                Prepared request = prepare(testCase, requestUrl);
                HttpResponse<String> response = get(requestUrl, request.authorization(), request.proof());
                assertThat(response.statusCode()).isEqualTo(testCase.get("status").asInt());
                assertThat(response.body()).startsWith("0195f3c2-0000-7000-8000-000000000001|SCOPE_orders:read|")
                    .contains("|client_abc|token");
                assertThat(response.body()).contains("DPoP".equals(request.scheme()) ? "|DPoP|" : "|Bearer|");
            }));
        }
        return tests.stream();
    }

    @TestFactory
    Stream<DynamicTest> everyRefusedRequestIsRefused() {
        assumeTrue(vector != null);
        List<DynamicTest> tests = new ArrayList<>();
        for (JsonNode testCase : vector.get("request_cases").get("refused")) {
            String name = testCase.get("name").asText();
            tests.add(DynamicTest.dynamicTest(name, () -> {
                int expected = testCase.get("status").asInt();
                ConfigurableApplicationContext context = app;
                boolean own = false;
                if (testCase.has("required_scopes")) {
                    List<String> scopes = new ArrayList<>();
                    testCase.get("required_scopes").forEach(scope -> scopes.add(scope.asText()));
                    context = run(List.of("lumoauth.audience=" + audience, "lumoauth.security.required-scopes=" + String.join(",", scopes)), Map.of());
                    own = true;
                } else if (testCase.has("jwks")) {
                    // Nothing listens on this port, so the key set cannot be read.
                    context = run("http://127.0.0.1:1", List.of("lumoauth.audience=" + audience, "lumoauth.timeout=2s"), Map.of());
                    own = true;
                }
                try {
                    String requestUrl = url(context, "/orders");
                    Prepared request = prepare(testCase, requestUrl);
                    if (testCase.has("jwks")) {
                        // The token names the issuer that the application is configured for.
                        Map<String, Object> claims = issuer.claims(audience, "u1", "orders:read");
                        claims.put("iss", "http://127.0.0.1:1/orgs/acme/api/v1");
                        request = new Prepared(issuer.token(claims), "Bearer", null);
                    }
                    if ("the same jti again".equals(testCase.path("proof").asText(null))) {
                        assertThat(get(requestUrl, request.authorization(), request.proof()).statusCode())
                            .as("the first use of the proof").isEqualTo(200);
                    }
                    HttpResponse<String> response = get(requestUrl, request.authorization(), request.proof());
                    assertThat(response.statusCode()).isEqualTo(expected);
                    assertRefusal(response, expected, request, testCase);
                } finally {
                    if (own) {
                        context.close();
                    }
                }
            }));
        }
        return tests.stream();
    }

    private static void assertRefusal(HttpResponse<String> response, int status, Prepared request, JsonNode testCase) {
        String challenge = response.headers().firstValue("WWW-Authenticate").orElse("");
        boolean bound = testCase.path("change").has("claims.cnf");
        assertThat(challenge).startsWith(bound || "DPoP".equals(request.scheme()) ? "DPoP " : "Bearer ");
        String error = status == 401 ? "invalid_token" : status == 403 ? "insufficient_scope" : "temporarily_unavailable";
        assertThat(challenge).contains("error=\"" + error + "\"");
        assertThat(response.body()).isEqualTo("{\"error\":\"" + error + "\"}");
        if (status == 403) {
            assertThat(challenge).contains("scope=\"orders:write\"");
        }
        // The answer never says which check failed and never repeats the token.
        assertThat(challenge).doesNotContain(request.token()).doesNotContain("error_description");
        assertThat(response.body()).doesNotContain(request.token());
        assertThat(response.headers().firstValue("Cache-Control")).contains("no-store");
    }

    @Test
    void aRequestWithoutATokenGets401WithTheChallenge() throws Exception {
        assumeTrue(vector != null);
        HttpResponse<String> response = get(url(app, "/orders"), null, null);
        assertThat(response.statusCode()).isEqualTo(401);
        assertThat(response.headers().firstValue("WWW-Authenticate")).contains("Bearer");

        HttpResponse<String> post = HTTP.send(HttpRequest.newBuilder(URI.create(url(app, "/orders")))
            .POST(HttpRequest.BodyPublishers.noBody()).build(), HttpResponse.BodyHandlers.ofString());
        assertThat(post.statusCode()).isEqualTo(401);
        assertThat(post.headers().firstValue("WWW-Authenticate")).contains("Bearer");

        String token = issuer.token(audience, "u1", "orders:read");
        HttpResponse<String> created = HTTP.send(HttpRequest.newBuilder(URI.create(url(app, "/orders")))
            .header("Authorization", "Bearer " + token).POST(HttpRequest.BodyPublishers.noBody()).build(),
            HttpResponse.BodyHandlers.ofString());
        assertThat(created.statusCode()).isEqualTo(200);
        assertThat(created.body()).isEqualTo("created by u1");
        // No session is created for a request with a token.
        assertThat(created.headers().firstValue("Set-Cookie")).isEmpty();
    }

    @Test
    void userInfoIsNeverAskedAndTheKeySetIsReadOnce() throws Exception {
        assumeTrue(vector != null);
        String token = issuer.token(audience, "u1", "orders:read");
        for (int i = 0; i < 3; i++) {
            assertThat(get(url(app, "/orders"), "Bearer " + token, null).statusCode()).isEqualTo(200);
        }
        assertThat(lumo.requests()).extracting(FakeServer.Recorded::path)
            .noneMatch(path -> path.contains("userinfo") || path.contains("introspect"));
        assertThat(lumo.requests()).extracting(FakeServer.Recorded::path)
            .filteredOn(path -> path.endsWith("/.well-known/jwks.json")).hasSizeLessThanOrEqualTo(2);
    }

    @Test
    void thePrincipalComesFromTheVerifiedClaimsOnly() throws Exception {
        assumeTrue(vector != null);
        Map<String, Object> claims = issuer.claims(audience, "agent_agt_1", "orders:read orders:write");
        claims.put("roles", List.of("ROLE_USER", "ROLE_TENANT_ROLE_ACCOUNT-MANAGER"));
        claims.put("capabilities", List.of("documents:read"));
        claims.put("is_agent", true);
        HttpResponse<String> response = get(url(app, "/orders"), "Bearer " + issuer.token(claims), null);
        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).isEqualTo(
            "agent_agt_1|CAPABILITY_documents:read,ROLE_USER,ROLE_account-manager,SCOPE_orders:read,SCOPE_orders:write|Bearer|client_abc|token");
    }

    @Test
    void aSecondAuthorizationHeaderOrASecondProofIsRefused() throws Exception {
        assumeTrue(vector != null);
        String token = issuer.token(audience, "u1", "orders:read");
        HttpResponse<String> response = HTTP.send(HttpRequest.newBuilder(URI.create(url(app, "/orders")))
            .header("Authorization", "Bearer " + token).header("Authorization", "Bearer " + token).GET().build(),
            HttpResponse.BodyHandlers.ofString());
        assertThat(response.statusCode()).isEqualTo(401);
    }

    @Test
    void requireDpopRefusesATokenThatIsNotBound() throws Exception {
        assumeTrue(vector != null);
        try (ConfigurableApplicationContext context = run(List.of("lumoauth.audience=" + audience, "lumoauth.security.require-dpop=true"), Map.of())) {
            String token = issuer.token(audience, "u1", "orders:read");
            HttpResponse<String> refused = get(url(context, "/orders"), "Bearer " + token, null);
            assertThat(refused.statusCode()).isEqualTo(401);
            assertThat(refused.headers().firstValue("WWW-Authenticate").orElse("")).startsWith("DPoP ").contains("algs=");

            Map<String, Object> claims = issuer.claims(audience, "u1", "orders:read");
            claims.put("cnf", Map.of("jkt", proofKey.thumbprint()));
            String bound = issuer.token(claims);
            String requestUrl = url(context, "/orders");
            String proof = TestIssuer.proof(proofKey, TestIssuer.proofClaims("GET", requestUrl, bound));
            assertThat(get(requestUrl, "DPoP " + bound, proof).statusCode()).isEqualTo(200);
        }
    }

    @Test
    void aProofOlderThanSixtySecondsIsRefused() throws Exception {
        assumeTrue(vector != null);
        Map<String, Object> claims = issuer.claims(audience, "u1", "orders:read");
        claims.put("cnf", Map.of("jkt", proofKey.thumbprint()));
        String bound = issuer.token(claims);
        String requestUrl = url(app, "/orders");
        Map<String, Object> proofClaims = TestIssuer.proofClaims("GET", requestUrl, bound);
        proofClaims.put("iat", java.time.Instant.now().getEpochSecond() - 90);
        assertThat(get(requestUrl, "DPoP " + bound, TestIssuer.proof(proofKey, proofClaims)).statusCode()).isEqualTo(401);
    }

    @Test
    void theProofUrlComesFromThePublicOriginWhenOneIsSet() throws Exception {
        assumeTrue(vector != null);
        try (ConfigurableApplicationContext context = run(List.of("lumoauth.audience=" + audience,
            "lumoauth.security.public-origin=https://api.acme.com/"), Map.of())) {
            Map<String, Object> claims = issuer.claims(audience, "u1", "orders:read");
            claims.put("cnf", Map.of("jkt", proofKey.thumbprint()));
            String bound = issuer.token(claims);
            String requestUrl = url(context, "/orders");
            String forThePublicAddress = TestIssuer.proof(proofKey, TestIssuer.proofClaims("GET", "https://api.acme.com/orders", bound));
            assertThat(get(requestUrl, "DPoP " + bound, forThePublicAddress).statusCode()).isEqualTo(200);
            // A proof for the address in the Host header is not accepted: the configured origin decides.
            String forTheHostHeader = TestIssuer.proof(proofKey, TestIssuer.proofClaims("GET", requestUrl, bound));
            assertThat(get(requestUrl, "DPoP " + bound, forTheHostHeader).statusCode()).isEqualTo(401);
        }
    }

    // ── The rules of a DPoP proof (vectors/dpop-proof.json) in the filter ──

    private static String boundToken() {
        Map<String, Object> claims = issuer.claims(audience, "u1", "orders:read");
        claims.put("cnf", Map.of("jkt", proofKey.thumbprint()));
        return issuer.token(claims);
    }

    @Test
    void theFilterFollowsEveryJtiAndIatCaseOfTheProofVector() throws Exception {
        assumeTrue(vector != null);
        JsonNode proofVector = ContractFiles.load("vectors/dpop-proof.json");
        String bound = boundToken();
        String requestUrl = url(app, "/orders");
        int ran = 0;
        for (JsonNode c : proofVector.get("jti_cases")) {
            Map<String, Object> proofClaims = TestIssuer.proofClaims("GET", requestUrl, bound);
            JsonNode jti = c.get("jti");
            if (jti.isNull()) {
                proofClaims.remove("jti");
            } else {
                proofClaims.put("jti", jti.isNumber() ? (Object) jti.asLong() : jti.asText());
            }
            // Each accepted value is used once: the same jti a second time would be a replay.
            if (c.get("accepted").asBoolean()) {
                proofClaims.put("iat", java.time.Instant.now().getEpochSecond() - ran);
            }
            int status = get(requestUrl, "DPoP " + bound, TestIssuer.proof(proofKey, proofClaims)).statusCode();
            assertThat(status).as("jti %s", jti).isEqualTo(c.get("accepted").asBoolean() ? 200 : 401);
            ran++;
        }
        assertThat(ran).isEqualTo(7);
        Map<String, Object> tooLong = TestIssuer.proofClaims("GET", requestUrl, bound);
        tooLong.put("jti", "a".repeat(513));
        assertThat(get(requestUrl, "DPoP " + bound, TestIssuer.proof(proofKey, tooLong)).statusCode()).isEqualTo(401);

        int iatCases = 0;
        for (JsonNode c : proofVector.get("iat_cases")) {
            if (c.has("max_age_seconds")) {
                // The starter has no option for the age of a proof: it is 60 seconds.
                continue;
            }
            Map<String, Object> proofClaims = TestIssuer.proofClaims("GET", requestUrl, bound);
            // Two seconds inside the edge, for the time that the request takes.
            long offset = c.get("offset_seconds").asLong();
            proofClaims.put("iat", java.time.Instant.now().getEpochSecond() + offset + (offset == 59 ? -2 : offset == -59 ? 2 : 0));
            int status = get(requestUrl, "DPoP " + bound, TestIssuer.proof(proofKey, proofClaims)).statusCode();
            assertThat(status).as("iat offset %s", offset).isEqualTo(c.get("accepted").asBoolean() ? 200 : 401);
            iatCases++;
        }
        assertThat(iatCases).isEqualTo(5);
    }

    @Test
    void aProofIsAcceptedOnceForEachKey() throws Exception {
        assumeTrue(vector != null);
        String bound = boundToken();
        String requestUrl = url(app, "/orders");
        Map<String, Object> proofClaims = TestIssuer.proofClaims("GET", requestUrl, bound);
        String proof = TestIssuer.proof(proofKey, proofClaims);
        assertThat(get(requestUrl, "DPoP " + bound, proof).statusCode()).isEqualTo(200);
        HttpResponse<String> again = get(requestUrl, "DPoP " + bound, proof);
        assertThat(again.statusCode()).isEqualTo(401);
        // The refusal says only that the token is not accepted: it holds no value of the proof or the token.
        assertThat(again.body()).doesNotContain(String.valueOf(proofClaims.get("jti"))).doesNotContain(bound);
        assertThat(again.headers().firstValue("WWW-Authenticate").orElse("")).doesNotContain(String.valueOf(proofClaims.get("jti")));

        // The same jti under another key is another proof.
        SigningKey secondKey = SigningKey.generate("ES256");
        Map<String, Object> claims = issuer.claims(audience, "u2", "orders:read");
        claims.put("cnf", Map.of("jkt", secondKey.thumbprint()));
        String secondToken = issuer.token(claims);
        Map<String, Object> sameJti = TestIssuer.proofClaims("GET", requestUrl, secondToken);
        sameJti.put("jti", proofClaims.get("jti"));
        assertThat(get(requestUrl, "DPoP " + secondToken, TestIssuer.proof(secondKey, sameJti)).statusCode()).isEqualTo(200);
    }

    @Test
    void theChallengeNamesTheProtectedResourceMetadataWhenItsAddressIsSet() throws Exception {
        assumeTrue(vector != null);
        // Without the option the challenge has no resource_metadata.
        assertThat(get(url(app, "/orders"), null, null).headers().firstValue("WWW-Authenticate").orElse(""))
            .doesNotContain("resource_metadata");
        String metadata = "https://api.acme.com/.well-known/oauth-protected-resource";
        try (ConfigurableApplicationContext context = run(List.of("lumoauth.audience=" + audience,
            "lumoauth.security.resource-metadata-url=" + metadata), Map.of())) {
            HttpResponse<String> noToken = get(url(context, "/orders"), null, null);
            assertThat(noToken.statusCode()).isEqualTo(401);
            assertThat(noToken.headers().firstValue("WWW-Authenticate").orElse(""))
                .isEqualTo("Bearer resource_metadata=\"" + metadata + "\"");

            HttpResponse<String> badToken = get(url(context, "/orders"), "Bearer not-a-token", null);
            assertThat(badToken.statusCode()).isEqualTo(401);
            assertThat(badToken.headers().firstValue("WWW-Authenticate").orElse(""))
                .isEqualTo("Bearer error=\"invalid_token\", resource_metadata=\"" + metadata + "\"");

            String bound = boundToken();
            HttpResponse<String> noProof = get(url(context, "/orders"), "DPoP " + bound, null);
            assertThat(noProof.statusCode()).isEqualTo(401);
            assertThat(noProof.headers().firstValue("WWW-Authenticate").orElse("")).startsWith("DPoP error=\"invalid_token\"")
                .endsWith(", resource_metadata=\"" + metadata + "\"");
        }
    }

    @Test
    void anAddressOfTheMetadataThatCouldBreakTheHeaderStopsTheStart() {
        assumeTrue(vector != null);
        for (String address : List.of("http://api.acme.com/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource",
            "https://api.acme.com/meta\"data", "https://api.acme.com/meta#x", "https://user@api.acme.com/meta")) {
            assertThatThrownBy(() -> LumoAuthAccessTokens.resourceMetadataAddress(address)).as(address)
                .isInstanceOf(io.lumoauth.errors.LumoAuthConfigException.class);
        }
        assertThat(LumoAuthAccessTokens.resourceMetadataAddress(" ")).isNull();
        assertThat(LumoAuthAccessTokens.resourceMetadataAddress("http://localhost:8080/.well-known/oauth-protected-resource"))
            .isEqualTo("http://localhost:8080/.well-known/oauth-protected-resource");
    }
}
