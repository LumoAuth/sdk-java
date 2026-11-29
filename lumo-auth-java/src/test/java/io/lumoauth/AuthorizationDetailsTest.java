package io.lumoauth;

import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.internal.Json;
import io.lumoauth.jose.ClientAssertionSigner;
import io.lumoauth.jose.Jws;
import io.lumoauth.jose.SigningKey;
import io.lumoauth.model.AuthorizationUrlRequest;
import io.lumoauth.model.ClientAuthentication;
import io.lumoauth.model.CodeExchangeRequest;
import io.lumoauth.model.DeviceAuthorizationRequest;
import io.lumoauth.model.IntrospectionResult;
import io.lumoauth.model.RefreshTokenRequest;
import io.lumoauth.model.TokenResponse;
import io.lumoauth.support.FakeServer;
import io.lumoauth.support.FakeServer.Reply;
import io.lumoauth.web.AuthorizationCodeFlow;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** RFC 9396 {@code authorization_details} in every call that starts a user authorization, and in the answers. */
class AuthorizationDetailsTest {

    private static final String API = "/orgs/acme/api/v1";
    private static final List<Map<String, Object>> DETAILS = List.of(
        Map.of("type", "payment_initiation", "actions", List.of("initiate"), "instructedAmount", Map.of("currency", "EUR", "amount", "42.00")),
        Map.of("type", "account_information", "locations", List.of("https://bank.example.com")));

    private FakeServer server;
    private LumoAuth lumo;

    @BeforeEach
    void start() {
        server = new FakeServer();
        lumo = LumoAuth.builder().baseUrl(server.url()).orgId("acme").withoutCredential().apiKey(null).build();
    }

    @AfterEach
    void stop() {
        server.close();
    }

    private static Object parsed(String json) {
        return Json.toValue(Json.parse(json.getBytes(StandardCharsets.UTF_8), "test"));
    }

    private static String queryParam(String url, String name) {
        for (String pair : URI.create(url).getRawQuery().split("&")) {
            int eq = pair.indexOf('=');
            if (pair.substring(0, eq).equals(name)) {
                return URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8);
            }
        }
        return null;
    }

    @Test
    void theAuthorizationUrlCarriesTheDetailsAsJson() {
        String url = lumo.auth().authorizationUrl(AuthorizationUrlRequest.builder("web", "https://w/cb").authorizationDetails(DETAILS).build());
        assertThat(parsed(queryParam(url, "authorization_details"))).isEqualTo(DETAILS);
        assertThat(queryParam(lumo.auth().authorizationUrl(AuthorizationUrlRequest.builder("web", "https://w/cb").build()),
            "authorization_details")).isNull();
    }

    @Test
    void parAndDeviceAuthorizationSendTheDetailsAsAJsonFormField() {
        server.on(API + "/oauth/par", Reply.json(201, Map.of("request_uri", "urn:r", "expires_in", 60)));
        server.on(API + "/oauth/device_authorization", Reply.json(Map.of("device_code", "d", "user_code", "U",
            "verification_uri", "https://x", "expires_in", 600)));
        ClientAuthentication app = ClientAuthentication.secretBasic("web", "s");
        lumo.auth().pushAuthorizationRequest(AuthorizationUrlRequest.builder("web", "https://w/cb").authorizationDetails(DETAILS).build(), app);
        DeviceAuthorizationRequest device = DeviceAuthorizationRequest.of(app).authorizationDetails(DETAILS).scopes("openid").resource("https://api");
        assertThat(device.authorizationDetails()).isEqualTo(DETAILS);
        lumo.auth().deviceAuthorization(device);
        assertThat(server.requests()).hasSize(2).allSatisfy(r -> assertThat(parsed(r.form().get("authorization_details"))).isEqualTo(DETAILS));
        assertThat(server.requests().get(1).form()).containsEntry("scope", "openid").containsEntry("resource", "https://api");
    }

    @Test
    void aRequestObjectCarriesTheDetailsAsAJsonArrayClaim() {
        SigningKey key = SigningKey.generate("ES256", "k");
        String jwt = lumo.auth().createRequestObject(AuthorizationUrlRequest.builder("web", "https://w/cb").authorizationDetails(DETAILS).build(), key);
        assertThat(Jws.decode(jwt).claims().get("authorization_details")).isEqualTo(DETAILS);
        // Given as a JSON text in the extra parameters (as a framework resolver passes it), it becomes an array too.
        String fromExtra = lumo.auth().createRequestObject(AuthorizationUrlRequest.builder("web", "https://w/cb")
            .extra("authorization_details", Json.encodeToString(DETAILS)).build(), key);
        assertThat(Jws.decode(fromExtra).claims().get("authorization_details")).isEqualTo(DETAILS);
    }

    @Test
    void onlyAListOfObjectsWithATypeIsAccepted() {
        for (List<Map<String, Object>> bad : List.of(List.<Map<String, Object>>of(Map.of("actions", List.of("read"))),
            List.<Map<String, Object>>of(Map.of("type", "")), List.<Map<String, Object>>of(Map.of("type", 7)))) {
            assertThatThrownBy(() -> AuthorizationUrlRequest.builder("web", "https://w/cb").authorizationDetails(bad).build())
                .isInstanceOf(LumoAuthValidationException.class);
        }
        // An unknown type is the server's business, not the SDK's.
        AuthorizationUrlRequest.builder("web", "https://w/cb").authorizationDetails(List.of(Map.of("type", "anything_else"))).build();
    }

    @Test
    void tokenAnswersAndIntrospectionExposeTheDetails() {
        server.on(API + "/oauth/token", Reply.json(Map.of("access_token", "at", "token_type", "Bearer", "expires_in", 60,
            "authorization_details", DETAILS)));
        TokenResponse tokens = lumo.auth().exchangeCode(CodeExchangeRequest.of("c", "https://w/cb", "web"), ClientAuthentication.none("web"));
        assertThat(tokens.authorizationDetails()).isEqualTo(DETAILS);
        assertThat(new TokenResponse("a", null, null, "Bearer", 60, null, null).authorizationDetails()).isEmpty();

        server.on(API + "/oauth/introspect", Reply.json(Map.of("active", true, "authorization_details", DETAILS)));
        IntrospectionResult result = lumo.auth().introspect("at", ClientAuthentication.secretBasic("web", "s"));
        assertThat(result.authorizationDetails()).isEqualTo(DETAILS);
        assertThat(IntrospectionResult.INACTIVE.authorizationDetails()).isEmpty();
    }

    @Test
    void aRefreshCanAskForASubsetOrForNone() {
        server.on(API + "/oauth/token", Reply.json(Map.of("access_token", "at", "token_type", "Bearer", "expires_in", 60,
            "authorization_details", List.of(DETAILS.get(0)))));
        ClientAuthentication app = ClientAuthentication.secretBasic("web", "s");
        TokenResponse narrowed = lumo.auth().refreshToken(RefreshTokenRequest.of("rt-1", "web", null)
            .authorizationDetails(List.of(DETAILS.get(0))), app);
        assertThat(narrowed.authorizationDetails()).containsExactly(DETAILS.get(0));
        lumo.auth().refreshToken(RefreshTokenRequest.of("rt-1", "web", null).authorizationDetails(List.of()), app);
        lumo.auth().refreshToken(RefreshTokenRequest.of("rt-1", "web", null), app);
        List<FakeServer.Recorded> calls = server.requests();
        assertThat(parsed(calls.get(0).form().get("authorization_details"))).isEqualTo(List.of(DETAILS.get(0)));
        assertThat(calls.get(0).form()).containsEntry("grant_type", "refresh_token").containsEntry("refresh_token", "rt-1")
            .doesNotContainKey("client_secret");
        assertThat(calls.get(0).header("Authorization")).startsWith("Basic ");
        assertThat(calls.get(1).form()).containsEntry("authorization_details", "[]");
        assertThat(calls.get(2).form()).doesNotContainKey("authorization_details");
    }

    @Test
    void theWebFlowAsksForTheDetailsAndARefreshShowsWhatTheNewTokenCarries() {
        AuthorizationCodeFlow flow = AuthorizationCodeFlow.builder(lumo, "web", "https://w/cb").authorizationDetails(DETAILS).build();
        assertThat(parsed(queryParam(flow.start().authorizationUrl(), "authorization_details"))).isEqualTo(DETAILS);
        AuthorizationCodeFlow.SignedIn session = new AuthorizationCodeFlow.SignedIn(null,
            new TokenResponse("at-1", "rt-1", "id-1", "Bearer", 60, "openid", null, DETAILS), java.time.Instant.now());
        server.on(API + "/oauth/token", Reply.json(Map.of("access_token", "at-2", "token_type", "Bearer", "expires_in", 60,
            "authorization_details", DETAILS)));
        assertThat(flow.refresh(session).orElseThrow().tokens().authorizationDetails()).isEqualTo(DETAILS);
        // LumoAuth leaves the member out when the new token carries none: the session must not keep stale details.
        server.on(API + "/oauth/token", Reply.json(Map.of("access_token", "at-3", "token_type", "Bearer", "expires_in", 60)));
        AuthorizationCodeFlow.SignedIn none = flow.refresh(session, List.of()).orElseThrow();
        assertThat(none.tokens().authorizationDetails()).isEmpty();
        assertThat(none.tokens().idToken()).isEqualTo("id-1");
        assertThat(server.last().form()).containsEntry("authorization_details", "[]");
    }

    @Test
    void aCodeExchangeCanAskForASubsetOrForNone() {
        server.on(API + "/oauth/token", Reply.json(Map.of("access_token", "at", "token_type", "Bearer", "expires_in", 60)));
        CodeExchangeRequest exchange = CodeExchangeRequest.of("c", "https://w/cb", "web").codeVerifier("v".repeat(43));
        lumo.auth().exchangeCode(exchange.authorizationDetails(List.of(DETAILS.get(0))), ClientAuthentication.secretBasic("web", "s"));
        lumo.auth().exchangeCode(exchange.clientSecret("s").authorizationDetails(List.of()));
        lumo.auth().exchangeCode(exchange, ClientAuthentication.none("web"));
        List<FakeServer.Recorded> calls = server.requests();
        assertThat(parsed(calls.get(0).form().get("authorization_details"))).isEqualTo(List.of(DETAILS.get(0)));
        assertThat(calls.get(0).form()).containsEntry("grant_type", "authorization_code").containsEntry("code", "c");
        assertThat(calls.get(1).form()).containsEntry("authorization_details", "[]").containsEntry("client_secret", "s");
        assertThat(calls.get(2).form()).doesNotContainKey("authorization_details");
        // Keeps the subset through the other withers.
        assertThat(exchange.authorizationDetails(List.of()).clientSecret("x").codeVerifier("w".repeat(43)).authorizationDetails()).isEmpty();
        assertThat(exchange.authorizationDetails()).isNull();
    }

    @Test
    void theWebFlowCanAskTheCodeExchangeForASubset() {
        server.on(API + "/oauth/token", Reply.json(Map.of("access_token", "at", "token_type", "Bearer", "expires_in", 60,
            "authorization_details", List.of(DETAILS.get(1)))));
        server.on(API + "/oauth/userinfo", Reply.json(Map.of("sub", "u-1")));
        AuthorizationCodeFlow flow = AuthorizationCodeFlow.builder(lumo, "web", "https://w/cb").authorizationDetails(DETAILS).build();
        AuthorizationCodeFlow.PendingLogin login = flow.start();
        AuthorizationCodeFlow.SignedIn signedIn = flow.complete(login, Map.of("code", "c", "state", login.state()), List.of(DETAILS.get(1)));
        assertThat(signedIn.tokens().authorizationDetails()).containsExactly(DETAILS.get(1));
        FakeServer.Recorded exchange = server.requests().stream().filter(r -> r.path().endsWith("/oauth/token")).findFirst().orElseThrow();
        assertThat(parsed(exchange.form().get("authorization_details"))).isEqualTo(List.of(DETAILS.get(1)));
        AuthorizationCodeFlow.PendingLogin again = flow.start();
        server.reset();
        server.on(API + "/oauth/token", Reply.json(Map.of("access_token", "at", "token_type", "Bearer", "expires_in", 60)));
        server.on(API + "/oauth/userinfo", Reply.json(Map.of("sub", "u-1")));
        flow.complete(again, Map.of("code", "c2", "state", again.state()));
        assertThat(server.requests().get(0).form()).doesNotContainKey("authorization_details");
    }

    @Test
    void theWebFlowRefreshesWithItsClientAuthentication() {
        server.on(API + "/oauth/token", Reply.json(Map.of("access_token", "at-2", "token_type", "Bearer", "expires_in", 60)));
        ClientAssertionSigner signer = ClientAssertionSigner.of(SigningKey.generate("ES256", "web-key-1"));
        AuthorizationCodeFlow flow = AuthorizationCodeFlow.builder(lumo, "web", "https://w/cb")
            .clientAuthentication(ClientAuthentication.privateKeyJwt("web", signer)).build();
        flow.refresh(new AuthorizationCodeFlow.SignedIn(null, new TokenResponse("at-1", "rt-1", "id-1", "Bearer", 60, "openid", null),
            java.time.Instant.now())).orElseThrow();
        assertThat(server.last().form()).containsEntry("client_id", "web").containsKey("client_assertion")
            .containsEntry("refresh_token", "rt-1").doesNotContainKey("client_secret");
    }
}
