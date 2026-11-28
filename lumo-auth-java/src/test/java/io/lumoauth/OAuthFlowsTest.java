package io.lumoauth;

import io.lumoauth.errors.LumoAuthApiException;
import io.lumoauth.errors.LumoAuthApprovalDeniedException;
import io.lumoauth.errors.LumoAuthApprovalTimeoutException;
import io.lumoauth.errors.LumoAuthAuthenticationException;
import io.lumoauth.errors.LumoAuthPermissionDeniedException;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.jose.ClientAssertionSigner;
import io.lumoauth.jose.Jws;
import io.lumoauth.jose.SigningKey;
import io.lumoauth.model.AuthorizationUrlRequest;
import io.lumoauth.model.BackchannelAuthorization;
import io.lumoauth.model.BackchannelAuthorizationRequest;
import io.lumoauth.model.ClientAuthentication;
import io.lumoauth.model.ClientRegistration;
import io.lumoauth.model.DeviceAuthorization;
import io.lumoauth.model.DeviceAuthorizationRequest;
import io.lumoauth.model.IntrospectionResult;
import io.lumoauth.model.PushedAuthorizationResponse;
import io.lumoauth.model.TokenPollOptions;
import io.lumoauth.model.TokenResponse;
import io.lumoauth.support.FakeServer;
import io.lumoauth.support.FakeServer.Reply;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class OAuthFlowsTest {

    private static final String API = "/orgs/acme/api/v1";

    private FakeServer server;
    private LumoAuth lumo;

    @BeforeEach
    void start() {
        server = new FakeServer();
        lumo = LumoAuth.builder().baseUrl(server.url()).orgId("acme").apiKey("lmk_admin").build();
    }

    @AfterEach
    void stop() {
        server.close();
    }

    /** A clock that the fake sleeper moves forward, and the waits it was asked for. */
    static final class FakeTime extends Clock {
        Instant now = Instant.ofEpochSecond(1_800_000_000L);
        final List<Duration> sleeps = new ArrayList<>();

        TokenPollOptions apply(TokenPollOptions options) {
            return options.clock(this).sleeper(d -> {
                sleeps.add(d);
                now = now.plus(d);
            });
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }

    private static Reply oauthError(String code) {
        return Reply.json(400, Map.of("error", code, "error_description", code + " says the server"));
    }

    private static Reply tokens() {
        return Reply.json(Map.of("access_token", "at-1", "token_type", "Bearer", "expires_in", 3600, "refresh_token", "rt-1"));
    }

    // ── Device flow ───────────────────────────────────────────────────

    @Test
    void aPublicClientStartsTheDeviceFlowWithItsClientIdOnly() {
        server.on(API + "/oauth/device_authorization", Reply.json(Map.of("device_code", "dc-secret", "user_code", "WDJB-MJHT",
            "verification_uri", "https://x/device", "verification_uri_complete", "https://x/device?user_code=WDJB-MJHT",
            "expires_in", 600, "interval", 5)));
        DeviceAuthorization device = lumo.auth().deviceAuthorization(
            DeviceAuthorizationRequest.publicClient("cli_app").scopes("openid", "offline_access").resource("https://api.example.com"));
        assertThat(device.userCode()).isEqualTo("WDJB-MJHT");
        assertThat(device.interval()).isEqualTo(5);
        assertThat(device.raw()).containsKey("verification_uri_complete");
        assertThat(device.toString()).doesNotContain("dc-secret");
        FakeServer.Recorded request = server.only();
        assertThat(request.form()).containsExactlyInAnyOrderEntriesOf(Map.of("client_id", "cli_app",
            "scope", "openid offline_access", "resource", "https://api.example.com"));
        // Never the API key of the client, never a bearer token.
        assertThat(request.header("X-API-Key")).isNull();
        assertThat(request.header("Authorization")).isNull();
    }

    @Test
    void aConfidentialClientAuthenticatesAtTheDeviceEndpoint() {
        server.on(API + "/oauth/device_authorization", Reply.json(Map.of("device_code", "dc", "user_code", "U",
            "verification_uri", "https://x", "expires_in", 600)));
        lumo.auth().deviceAuthorization(DeviceAuthorizationRequest.of(ClientAuthentication.secretBasic("tv_app", "s3cret")));
        assertThat(server.only().header("Authorization"))
            .isEqualTo("Basic " + Base64.getEncoder().encodeToString("tv_app:s3cret".getBytes(StandardCharsets.UTF_8)));
        assertThat(server.only().form()).doesNotContainKey("client_secret");
    }

    @Test
    void pollingWaitsTheIntervalAndAddsFiveSecondsOnSlowDown() {
        server.queue(API + "/oauth/token", oauthError("authorization_pending"), oauthError("slow_down"),
            oauthError("authorization_pending"), tokens());
        FakeTime time = new FakeTime();
        TokenResponse token = lumo.auth().pollDeviceToken("dc-1",
            time.apply(TokenPollOptions.of(ClientAuthentication.none("cli_app")).interval(Duration.ofSeconds(5))));
        assertThat(token.accessToken()).isEqualTo("at-1");
        assertThat(time.sleeps).containsExactly(Duration.ofSeconds(5), Duration.ofSeconds(5), Duration.ofSeconds(10),
            Duration.ofSeconds(10));
        assertThat(server.requests()).hasSize(4);
        assertThat(server.last().form()).containsEntry("grant_type", "urn:ietf:params:oauth:grant-type:device_code")
            .containsEntry("device_code", "dc-1").containsEntry("client_id", "cli_app");
    }

    @Test
    void aRefusalIsApprovalDeniedAndAnExpiryIsApprovalTimeout() {
        FakeTime time = new FakeTime();
        TokenPollOptions options = time.apply(TokenPollOptions.of(ClientAuthentication.none("cli_app")));
        server.queue(API + "/oauth/token", oauthError("authorization_pending"), oauthError("access_denied"));
        assertThatThrownBy(() -> lumo.auth().pollDeviceToken("dc", options))
            .isInstanceOf(LumoAuthApprovalDeniedException.class)
            .hasCauseInstanceOf(LumoAuthPermissionDeniedException.class);
        server.queue(API + "/oauth/token", oauthError("expired_token"));
        assertThatThrownBy(() -> lumo.auth().pollDeviceToken("dc", options))
            .isInstanceOf(LumoAuthApprovalTimeoutException.class);
        // Other errors stay the normal API errors.
        server.queue(API + "/oauth/token", Reply.json(401, Map.of("error", "invalid_client")));
        assertThatThrownBy(() -> lumo.auth().pollDeviceToken("dc", options)).isInstanceOf(LumoAuthAuthenticationException.class);
        server.queue(API + "/oauth/token", oauthError("invalid_grant"));
        assertThatThrownBy(() -> lumo.auth().pollDeviceToken("dc", options))
            .isExactlyInstanceOf(LumoAuthApiException.class).hasMessageContaining("invalid_grant");
    }

    @Test
    void pollingStopsAtTheDeadline() {
        server.on(API + "/oauth/token", oauthError("authorization_pending"));
        FakeTime time = new FakeTime();
        DeviceAuthorization device = new DeviceAuthorization("dc", "U", "https://x", null, 20, 5, null);
        assertThatThrownBy(() -> lumo.auth().pollDeviceToken("dc", time.apply(device.pollOptions(ClientAuthentication.none("cli")))))
            .isInstanceOf(LumoAuthApprovalTimeoutException.class).hasMessageContaining("deadline");
        // 20 s of 5 s waits: three polls, then the deadline.
        assertThat(server.requests()).hasSize(3);
        assertThat(time.sleeps).hasSize(4);
    }

    @Test
    void anInterruptStopsPolling() {
        server.on(API + "/oauth/token", oauthError("authorization_pending"));
        TokenPollOptions options = TokenPollOptions.of(ClientAuthentication.none("cli")).sleeper(d -> {
            throw new InterruptedException();
        });
        assertThatThrownBy(() -> lumo.auth().pollDeviceToken("dc", options))
            .isInstanceOf(io.lumoauth.errors.LumoAuthNetworkException.class);
        assertThat(Thread.interrupted()).isTrue();
    }

    // ── CIBA ──────────────────────────────────────────────────────────

    @Test
    void cibaSendsOneHintAndPollsWithTheCibaGrant() {
        server.on(API + "/oauth/bc-authorize", Reply.json(Map.of("auth_req_id", "arid-secret", "expires_in", 120, "interval", 2)));
        ClientAuthentication app = ClientAuthentication.secretPost("orders_app", "s3cret");
        BackchannelAuthorization ciba = lumo.auth().backchannelAuthorize(BackchannelAuthorizationRequest.loginHint(app, "maya@acme.com")
            .scopes("openid", "profile").bindingMessage("Refund INV-1001").requestedExpiry(120).acrValues("mfa"));
        assertThat(ciba.toString()).doesNotContain("arid-secret");
        assertThat(server.only().form()).containsAllEntriesOf(Map.of("scope", "openid profile", "login_hint", "maya@acme.com",
            "binding_message", "Refund INV-1001", "requested_expiry", "120", "acr_values", "mfa", "client_id", "orders_app",
            "client_secret", "s3cret")).doesNotContainKeys("id_token_hint", "login_hint_token");

        server.reset();
        server.queue(API + "/oauth/token", oauthError("authorization_pending"), tokens());
        FakeTime time = new FakeTime();
        assertThat(lumo.auth().pollBackchannelToken(ciba.authReqId(), time.apply(ciba.pollOptions(app))).accessToken()).isEqualTo("at-1");
        assertThat(time.sleeps).containsExactly(Duration.ofSeconds(2), Duration.ofSeconds(2));
        assertThat(server.last().form()).containsEntry("grant_type", "urn:openid:params:grant-type:ciba")
            .containsEntry("auth_req_id", "arid-secret");

        assertThatThrownBy(() -> lumo.auth().backchannelAuthorize(BackchannelAuthorizationRequest.loginHint(app, "m").scopes(List.of())))
            .isInstanceOf(LumoAuthValidationException.class);
        assertThatThrownBy(() -> lumo.auth().backchannelAuthorize(
            new BackchannelAuthorizationRequest(app, "m", "idt", null, List.of("openid"), null, 0, null)))
            .isInstanceOf(LumoAuthValidationException.class).hasMessageContaining("exactly one");
    }

    // ── PAR ───────────────────────────────────────────────────────────

    @Test
    void parPushesTheParametersAndTheUrlCarriesOnlyTheReference() {
        server.on(API + "/oauth/par", Reply.json(201, Map.of("request_uri", "urn:ietf:params:oauth:request_uri:abc", "expires_in", 600)));
        PushedAuthorizationResponse pushed = lumo.auth().pushAuthorizationRequest(
            AuthorizationUrlRequest.builder("web_app", "https://app.example.com/cb").state("st").codeChallenge("ch")
                .extra("nonce", "n1").build(),
            ClientAuthentication.secretBasic("web_app", "s3cret"));
        assertThat(pushed.requestUri()).isEqualTo("urn:ietf:params:oauth:request_uri:abc");
        FakeServer.Recorded request = server.only();
        assertThat(request.form()).containsAllEntriesOf(Map.of("response_type", "code", "redirect_uri", "https://app.example.com/cb",
            "scope", "openid profile email", "state", "st", "code_challenge", "ch", "code_challenge_method", "S256", "nonce", "n1"))
            .doesNotContainKeys("client_id", "client_secret");
        assertThat(request.header("Authorization")).startsWith("Basic ");
        assertThat(request.header("X-API-Key")).isNull();
        assertThat(lumo.auth().authorizationUrl("web_app", pushed.requestUri())).isEqualTo(server.url() + API
            + "/oauth/authorize?client_id=web_app&request_uri=urn%3Aietf%3Aparams%3Aoauth%3Arequest_uri%3Aabc");
    }

    @Test
    void aSignedRequestObjectHasTheClaimsOfRfc9101() {
        SigningKey key = SigningKey.generate("PS256", "app-key");
        String jwt = lumo.auth().createRequestObject(AuthorizationUrlRequest.builder("web_app", "https://app.example.com/cb")
            .state("st").codeChallenge("ch").extra("response_mode", "jwt").build(), key);
        Jws.Decoded decoded = Jws.decode(jwt);
        assertThat(decoded.header()).containsEntry("typ", "oauth-authz-req+jwt").containsEntry("alg", "PS256").containsEntry("kid", "app-key");
        assertThat(decoded.claims()).containsEntry("iss", "web_app").containsEntry("client_id", "web_app")
            .containsEntry("aud", server.url() + API).containsEntry("state", "st").containsEntry("response_mode", "jwt");
        long iat = ((Number) decoded.claims().get("iat")).longValue();
        assertThat(((Number) decoded.claims().get("nbf")).longValue()).isEqualTo(iat);
        assertThat(((Number) decoded.claims().get("exp")).longValue()).isEqualTo(iat + 300);
        assertThat(decoded.claimString("jti")).isNotBlank();
        assertThat(Jws.verify(decoded, key.publicKey())).isTrue();

        server.on(API + "/oauth/par", Reply.json(201, Map.of("request_uri", "urn:x", "expires_in", 60)));
        lumo.auth().pushAuthorizationRequest(jwt, ClientAuthentication.privateKeyJwt("web_app", ClientAssertionSigner.of(key)));
        Map<String, String> form = server.only().form();
        assertThat(form).containsEntry("request", jwt).containsEntry("client_id", "web_app")
            .containsEntry("client_assertion_type", ClientAuthentication.ASSERTION_TYPE_JWT_BEARER);
        assertThat(Jws.decode(form.get("client_assertion")).claims()).containsEntry("aud", server.url() + API);

        // LumoAuth accepts no EdDSA request objects, and no lifetime above 10 minutes is signed.
        assertThatThrownBy(() -> lumo.auth().createRequestObject(AuthorizationUrlRequest.builder("a", "b").build(),
            SigningKey.generate("EdDSA"))).isInstanceOf(LumoAuthValidationException.class);
        assertThatThrownBy(() -> lumo.auth().createRequestObject(AuthorizationUrlRequest.builder("a", "b").build(), key,
            Duration.ofMinutes(11))).isInstanceOf(LumoAuthValidationException.class);
    }

    // ── Introspection ─────────────────────────────────────────────────

    @Test
    void introspectionAuthenticatesTheClientAndAnInactiveTokenIsAResult() {
        server.on(API + "/oauth/introspect", Reply.json(Map.of("active", true, "scope", "orders:read", "client_id", "api",
            "sub", "agent_agt_1", "exp", 1_900_000_000L, "aud", List.of("https://api.example.com"),
            "act", Map.of("sub", "agent_agt_1"))));
        IntrospectionResult active = lumo.auth().introspect("tok", "access_token", ClientAuthentication.secretBasic("api", "s"));
        assertThat(active.active()).isTrue();
        assertThat(active.scopes()).containsExactly("orders:read");
        assertThat(active.audiences()).containsExactly("https://api.example.com");
        assertThat(active.act()).containsEntry("sub", "agent_agt_1");
        assertThat(active.expiresAt()).contains(Instant.ofEpochSecond(1_900_000_000L));
        assertThat(server.only().form()).containsEntry("token", "tok").containsEntry("token_type_hint", "access_token");
        assertThat(server.only().header("X-API-Key")).isNull();

        server.on(API + "/oauth/introspect", Reply.json(Map.of("active", false)));
        IntrospectionResult inactive = lumo.auth().introspect("revoked", ClientAuthentication.secretBasic("api", "s"));
        assertThat(inactive.active()).isFalse();
        assertThat(inactive.sub()).isNull();
    }

    // ── Dynamic client registration ───────────────────────────────────

    @Test
    void registrationSendsTheInitialAccessTokenOrTheApiKeyAndNeverABearerOfTheClient() {
        Map<String, Object> answer = Map.of("client_id", "lumo_new", "client_secret", "cs-secret", "client_id_issued_at", 1,
            "registration_access_token", "rat-secret", "registration_client_uri", "https://x/connect/register/lumo_new",
            "client_name", "Invoice bot", "redirect_uris", List.of("https://bot.example.com/cb"),
            "grant_types", List.of("authorization_code"), "token_endpoint_auth_method", "client_secret_basic");
        server.on(API + "/connect/register", Reply.json(201, answer));
        Map<String, Object> metadata = Map.of("client_name", "Invoice bot", "redirect_uris", List.of("https://bot.example.com/cb"));

        ClientRegistration registered = lumo.auth().registerClient(metadata, "iat-123");
        assertThat(registered.clientId()).isEqualTo("lumo_new");
        assertThat(registered.registrationAccessToken()).isEqualTo("rat-secret");
        assertThat(registered.toString()).doesNotContain("cs-secret", "rat-secret");
        assertThat(server.only().header("Authorization")).isEqualTo("Bearer iat-123");
        assertThat(server.only().header("X-API-Key")).isNull();
        assertThat(server.only().json()).containsEntry("client_name", "Invoice bot");

        server.reset();
        lumo.auth().registerClient(metadata);
        assertThat(server.only().header("X-API-Key")).isEqualTo("lmk_admin");
        assertThat(server.only().header("Authorization")).isNull();

        // A client whose credential is a bearer token sends nothing: an agent token is no initial access token.
        server.reset();
        LumoAuth agentLike = LumoAuth.builder().baseUrl(server.url()).orgId("acme").accessToken("agent-token").build();
        agentLike.auth().registerClient(metadata);
        assertThat(server.only().header("Authorization")).isNull();

        server.on(API + "/connect/register/lumo_new", Reply.json(Map.of("client_id", "lumo_new", "client_name", "Invoice bot")));
        server.reset();
        assertThat(lumo.auth().getClientConfiguration("lumo_new", "rat-secret").clientName()).isEqualTo("Invoice bot");
        assertThat(server.only().method()).isEqualTo("GET");
        assertThat(server.only().header("Authorization")).isEqualTo("Bearer rat-secret");
        assertThat(server.only().header("X-API-Key")).isNull();
    }

    // ── Client attestation ────────────────────────────────────────────

    @Test
    void attestationHeadersCarryThePopOfTheInstanceKey() {
        SigningKey attester = SigningKey.generate("ES256", "attester");
        SigningKey instance = SigningKey.generate("ES256");
        String attestation = attester.sign(Map.of("typ", "oauth-client-attestation+jwt"),
            Map.of("iss", "https://attester.example.com", "sub", "mobile_app", "exp", 1_900_000_000L,
                "cnf", Map.of("jwk", instance.bareJwk().toMap())));
        Map<String, String> headers = lumo.auth().clientAttestationHeaders(attestation, instance, "srv-challenge");
        assertThat(headers).containsEntry("OAuth-Client-Attestation", attestation);
        Jws.Decoded pop = Jws.decode(headers.get("OAuth-Client-Attestation-PoP"));
        assertThat(pop.header()).containsEntry("typ", "oauth-client-attestation-pop+jwt").containsEntry("alg", "ES256");
        assertThat(pop.claims()).containsEntry("iss", "mobile_app").containsEntry("aud", server.url() + API)
            .containsEntry("challenge", "srv-challenge").containsKeys("jti", "iat", "exp");
        long iat = ((Number) pop.claims().get("iat")).longValue();
        assertThat(((Number) pop.claims().get("exp")).longValue() - iat).isEqualTo(60);
        assertThat(Jws.verify(pop, instance.publicKey())).isTrue();

        // As client authentication: the two headers and client_id in the body, a new PoP per request.
        server.on(API + "/oauth/token", tokens());
        ClientAuthentication auth = ClientAuthentication.attestation("mobile_app", () -> attestation, instance);
        lumo.auth().clientCredentials(auth, List.of("orders:read"));
        lumo.auth().clientCredentials(auth, List.of("orders:read"));
        FakeServer.Recorded first = server.requests().get(0);
        assertThat(first.header("OAuth-Client-Attestation")).isEqualTo(attestation);
        assertThat(first.form()).containsEntry("client_id", "mobile_app").containsEntry("grant_type", "client_credentials")
            .doesNotContainKeys("client_secret", "client_assertion");
        assertThat(first.header("OAuth-Client-Attestation-PoP")).isNotEqualTo(server.last().header("OAuth-Client-Attestation-PoP"));
    }
}
