package io.lumoauth.web;

import io.lumoauth.LumoAuth;
import io.lumoauth.errors.LumoAuthAuthenticationException;
import io.lumoauth.jose.Jws;
import io.lumoauth.jose.SigningKey;
import io.lumoauth.model.AuthorizationResponse;
import io.lumoauth.support.FakeIssuer;
import io.lumoauth.support.FakeServer;
import io.lumoauth.support.FakeServer.Reply;
import io.lumoauth.verify.TokenVerificationException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class JarmAndParFlowTest {

    private static final String API = "/orgs/acme/api/v1";

    private FakeServer server;
    private FakeIssuer issuer;
    private LumoAuth lumo;

    @BeforeEach
    void start() {
        server = new FakeServer();
        issuer = new FakeIssuer(server, "acme", "RS256");
        lumo = LumoAuth.builder().baseUrl(server.url()).orgId("acme").withoutCredential().build();
    }

    @AfterEach
    void stop() {
        server.close();
    }

    private Map<String, Object> claims(Map<String, Object> extra) {
        long now = Instant.now().getEpochSecond();
        Map<String, Object> out = new HashMap<>(Map.of("iss", issuer.issuer, "aud", "web_app", "iat", now, "exp", now + 600,
            "code", "code-1", "state", "st-1"));
        out.putAll(extra);
        return out;
    }

    @Test
    void aSignedResponseIsVerifiedAgainstTheIssuerKeys() {
        String response = issuer.sign(Map.of(), claims(Map.of()));
        AuthorizationResponse verified = lumo.auth().verifyAuthorizationResponse(response, "web_app", "st-1");
        assertThat(verified.code()).isEqualTo("code-1");
        assertThat(verified.iss()).isEqualTo(issuer.issuer);
        assertThat(verified.isError()).isFalse();
        assertThat(verified.toString()).doesNotContain("code-1");

        // An error response is returned, not thrown.
        AuthorizationResponse error = lumo.auth().verifyAuthorizationResponse(
            issuer.sign(Map.of(), Map.of("iss", issuer.issuer, "aud", "web_app", "exp", Instant.now().getEpochSecond() + 60,
                "error", "access_denied", "state", "st-1")), "web_app", "st-1");
        assertThat(error.isError()).isTrue();
        assertThat(error.error()).isEqualTo("access_denied");
    }

    @Test
    void everyJarmRuleRefuses() {
        String code = TokenVerificationException.INVALID_AUTHORIZATION_RESPONSE;
        long now = Instant.now().getEpochSecond();
        Map<String, String> cases = Map.of(
            "another client", issuer.sign(Map.of(), claims(Map.of("aud", "other_app"))),
            "another issuer", issuer.sign(Map.of(), claims(Map.of("iss", "https://evil.example.com/orgs/acme/api/v1"))),
            "expired", issuer.sign(Map.of(), claims(Map.of("exp", now - 120))),
            "state", issuer.sign(Map.of(), claims(Map.of("state", "other"))),
            "signature", SigningKey.generate("RS256", issuer.key.keyId()).sign(Map.of(), claims(Map.of())),
            "no kid", Jws.sign(Map.of("alg", "RS256"), claims(Map.of()), issuer.key.privateKey()));
        cases.forEach((name, jwt) -> assertThatThrownBy(() -> lumo.auth().verifyAuthorizationResponse(jwt, "web_app", "st-1"))
            .as(name).isInstanceOf(TokenVerificationException.class).extracting("code").isEqualTo(code));

        // alg none: an unsigned token.
        String unsigned = Jws.b64url("{\"alg\":\"none\",\"kid\":\"x\"}".getBytes()) + "."
            + Jws.b64url(io.lumoauth.internal.Json.encode(claims(Map.of()))) + ".AA";
        assertThatThrownBy(() -> lumo.auth().verifyAuthorizationResponse(unsigned, "web_app"))
            .isInstanceOf(TokenVerificationException.class).hasMessageContaining("not allowed");
        // A key of another type under the same kid: the alg does not fit.
        String wrongAlg = issuer.key.withAlgorithm("PS256").sign(Map.of(), claims(Map.of()));
        assertThat(Jws.decode(wrongAlg).headerString("alg")).isEqualTo("PS256");
        assertThatThrownBy(() -> lumo.auth().verifyAuthorizationResponse(wrongAlg, "web_app"))
            .isInstanceOf(TokenVerificationException.class).hasMessageContaining("does not fit");
    }

    @Test
    void theFlowPushesTheRequestAndVerifiesASignedCallback() {
        server.on(API + "/oauth/par", Reply.json(201, Map.of("request_uri", "urn:ietf:params:oauth:request_uri:r1", "expires_in", 600)));
        AuthorizationCodeFlow flow = AuthorizationCodeFlow.builder(lumo, "web_app", "https://app.example.com/cb")
            .clientSecret("s3cret").usePar(true).responseMode("jwt").build();
        AuthorizationCodeFlow.PendingLogin login = flow.start("/dashboard");
        assertThat(login.authorizationUrl()).isEqualTo(server.url() + API
            + "/oauth/authorize?client_id=web_app&request_uri=urn%3Aietf%3Aparams%3Aoauth%3Arequest_uri%3Ar1");
        Map<String, String> pushed = server.requests().get(0).form();
        assertThat(pushed).containsEntry("response_mode", "jwt").containsEntry("state", login.state())
            .containsEntry("client_id", "web_app").containsEntry("client_secret", "s3cret").containsKey("code_challenge");

        server.on(API + "/oauth/token", Reply.json(Map.of("access_token", "at", "token_type", "Bearer", "expires_in", 60)));
        server.on(API + "/oauth/userinfo", Reply.json(Map.of("sub", "u-1")));
        String response = issuer.sign(Map.of(), claims(Map.of("state", login.state(), "code", "code-9")));
        AuthorizationCodeFlow.SignedIn signedIn = flow.complete(login, Map.of("response", response));
        assertThat(signedIn.user().sub()).isEqualTo("u-1");
        FakeServer.Recorded exchange = server.requests().stream().filter(r -> r.path().endsWith("/oauth/token")).findFirst().orElseThrow();
        assertThat(exchange.form()).containsEntry("code", "code-9").containsEntry("code_verifier", login.codeVerifier());

        // The request asked for a signed response: a plain callback is refused.
        assertThatThrownBy(() -> flow.complete(login, Map.of("code", "c", "state", login.state())))
            .isInstanceOf(LumoAuthAuthenticationException.class).hasMessageContaining("signed response");
        // A signed response with another state is refused.
        String forged = issuer.sign(Map.of(), claims(Map.of("state", "other")));
        assertThatThrownBy(() -> flow.complete(login, Map.of("response", forged))).isInstanceOf(TokenVerificationException.class);
    }

    @Test
    void aRefreshKeepsTheIdTokenWhenTheAnswerHasNone() {
        server.on(API + "/oauth/token", Reply.json(Map.of("access_token", "at-2", "token_type", "Bearer", "expires_in", 60,
            "refresh_token", "rt-2")));
        AuthorizationCodeFlow flow = AuthorizationCodeFlow.builder(lumo, "web_app", "https://app.example.com/cb").clientSecret("s").build();
        AuthorizationCodeFlow.SignedIn session = new AuthorizationCodeFlow.SignedIn(null,
            new io.lumoauth.model.TokenResponse("at-1", "rt-1", "idt-1", "Bearer", 60, "openid", null), Instant.now());
        AuthorizationCodeFlow.SignedIn renewed = flow.refresh(session).orElseThrow();
        assertThat(renewed.tokens().accessToken()).isEqualTo("at-2");
        assertThat(renewed.tokens().refreshToken()).isEqualTo("rt-2");
        assertThat(renewed.tokens().idToken()).as("sign-out needs id_token_hint").isEqualTo("idt-1");
    }

    @Test
    void aSignedRequestObjectIsPushedWhenTheFlowHasAKey() {
        server.on(API + "/oauth/par", Reply.json(201, Map.of("request_uri", "urn:r", "expires_in", 600)));
        SigningKey key = SigningKey.generate("ES256", "app-key");
        AuthorizationCodeFlow flow = AuthorizationCodeFlow.builder(lumo, "web_app", "https://app.example.com/cb")
            .clientSecret("s3cret").usePar(true).requestObjectKey(key).build();
        AuthorizationCodeFlow.PendingLogin login = flow.start();
        Map<String, String> form = server.only().form();
        assertThat(form.keySet()).containsExactlyInAnyOrder("request", "client_id", "client_secret");
        Jws.Decoded object = Jws.decode(form.get("request"));
        assertThat(object.claims()).containsEntry("state", login.state()).containsEntry("redirect_uri", "https://app.example.com/cb");
        assertThat(Jws.verify(object, key.publicKey())).isTrue();
        assertThat(List.of(login.authorizationUrl())).allMatch(u -> u.contains("request_uri=urn%3Ar"));
    }
}
