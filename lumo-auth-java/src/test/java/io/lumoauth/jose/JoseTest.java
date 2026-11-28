package io.lumoauth.jose;

import io.lumoauth.errors.LumoAuthValidationException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class JoseTest {

    private static final Clock CLOCK = Clock.fixed(Instant.ofEpochSecond(1_800_000_000L), ZoneOffset.UTC);

    static String resource(String name) {
        try (InputStream in = JoseTest.class.getResourceAsStream(name)) {
            return new String(in.readAllBytes(), StandardCharsets.US_ASCII);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    static PublicKey spki(String b64) throws Exception {
        return KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(b64.strip())));
    }

    @ParameterizedTest
    @ValueSource(strings = {"ES256", "ES384", "ES512", "EdDSA", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512"})
    void everyAlgorithmSignsAndVerifies(String alg) {
        SigningKey key = SigningKey.generate(alg, "k1");
        String jwt = key.sign(Map.of("typ", "JWT"), Map.of("sub", "a"));
        Jws.Decoded decoded = Jws.decode(jwt);
        assertThat(decoded.header()).containsEntry("alg", alg).containsEntry("kid", "k1").containsEntry("typ", "JWT");
        assertThat(Jws.verify(decoded, key.publicKey())).isTrue();
        assertThat(Jws.keyFits(alg, key.publicJwk())).isTrue();
        // A changed payload fails.
        String tampered = jwt.substring(0, jwt.indexOf('.') + 1) + Jws.b64url("{\"sub\":\"b\"}".getBytes()) + jwt.substring(jwt.lastIndexOf('.'));
        assertThat(Jws.verify(Jws.decode(tampered), key.publicKey())).isFalse();
        // The PEM round trip keeps the key and its public half.
        SigningKey loaded = SigningKey.fromPem(key.privateKeyPem(), alg, "k1");
        assertThat(loaded.thumbprint()).isEqualTo(key.thumbprint());
        assertThat(Jws.verify(Jws.decode(loaded.sign(null, Map.of("x", 1))), key.publicKey())).isTrue();
    }

    @Test
    void noneAndHmacAreNeverAccepted() {
        SigningKey key = SigningKey.generate("ES256");
        Jws.Decoded token = Jws.decode(key.sign(null, Map.of("a", 1)));
        assertThat(Jws.verify("none", token.signingInput(), token.signature(), key.publicKey())).isFalse();
        assertThat(Jws.verify("HS256", token.signingInput(), token.signature(), key.publicKey())).isFalse();
        assertThatThrownBy(() -> Jws.sign(Map.of("alg", "none"), Map.of(), key.privateKey()))
            .isInstanceOf(LumoAuthValidationException.class);
        assertThatThrownBy(() -> SigningKey.generate("HS256")).isInstanceOf(LumoAuthValidationException.class);
        // An algorithm that does not fit the key is refused, not silently used.
        assertThatThrownBy(() -> key.withAlgorithm("ES384")).isInstanceOf(LumoAuthValidationException.class);
        assertThatThrownBy(() -> key.withAlgorithm("RS256")).isInstanceOf(LumoAuthValidationException.class);
    }

    @Test
    void pemFormsOfOpensslLoad() throws Exception {
        // SEC 1 with its public point, as `openssl ecparam -genkey` writes it.
        SigningKey sec1 = SigningKey.fromPem(resource("ec-sec1.pem"));
        assertThat(sec1.algorithm()).isEqualTo("ES256");
        assertThat(sec1.publicKey()).isEqualTo(spki(resource("ec-sec1.pub.b64")));
        // The same key without its public point: the SDK computes d·G.
        assertThat(SigningKey.fromPem(resource("ec-sec1-nopub.pem")).publicKey()).isEqualTo(sec1.publicKey());
        assertThat(SigningKey.fromPem(resource("ec-pkcs8-nopub.pem")).publicKey()).isEqualTo(sec1.publicKey());
        // P-384, and an RSA key in PKCS#1.
        SigningKey p384 = SigningKey.fromPem(resource("ec384-sec1.pem"));
        assertThat(p384.algorithm()).isEqualTo("ES384");
        assertThat(p384.publicKey()).isEqualTo(spki(resource("ec384-sec1.pub.b64")));
        SigningKey rsa = SigningKey.fromPem(resource("rsa-pkcs1.pem"), "PS256", null);
        assertThat(rsa.algorithm()).isEqualTo("PS256");
        // Keys pasted into an environment variable carry literal \n.
        assertThat(SigningKey.fromPem(resource("ec-sec1.pem").replace("\n", "\\n")).thumbprint()).isEqualTo(sec1.thumbprint());
        assertThatThrownBy(() -> SigningKey.fromPem("not a key")).isInstanceOf(LumoAuthValidationException.class);
    }

    @Test
    void theDerivedPublicPointMatchesTheJdkForEveryCurve() {
        for (String alg : new String[] {"ES256", "ES384", "ES512"}) {
            SigningKey key = SigningKey.generate(alg);
            java.security.interfaces.ECPrivateKey priv = (java.security.interfaces.ECPrivateKey) key.privateKey();
            java.security.spec.ECPoint derived = SigningKey.EcMath.multiply(priv.getParams(), priv.getS());
            assertThat(derived).as(alg).isEqualTo(((java.security.interfaces.ECPublicKey) key.publicKey()).getW());
        }
    }

    @Test
    void aPublicKeyOfAnotherKeyIsRefused() {
        SigningKey a = SigningKey.generate("ES256");
        SigningKey b = SigningKey.generate("ES256");
        assertThatThrownBy(() -> SigningKey.of(a.privateKey(), b.publicKey(), null, null))
            .isInstanceOf(LumoAuthValidationException.class).hasMessageContaining("does not belong");
    }

    @Test
    void clientAssertionsCarryTheClaimsLumoAuthChecks() {
        ClientAssertionSigner signer = ClientAssertionSigner.generate("ES256", "agent-2026-11").clock(CLOCK);
        String jwt = signer.create("agt_0123456789abcdef", "https://app.lumoauth.dev/orgs/acme-corp/api/v1");
        Jws.Decoded decoded = Jws.decode(jwt);
        assertThat(decoded.header()).containsEntry("alg", "ES256").containsEntry("kid", "agent-2026-11")
            .containsEntry("typ", "client-authentication+jwt");
        assertThat(decoded.claims()).containsEntry("iss", "agt_0123456789abcdef").containsEntry("sub", "agt_0123456789abcdef")
            .containsEntry("aud", "https://app.lumoauth.dev/orgs/acme-corp/api/v1")
            .containsEntry("iat", 1_800_000_000).containsEntry("exp", 1_800_000_060);
        assertThat(decoded.claimString("jti")).hasSizeGreaterThanOrEqualTo(32);
        assertThat(Jws.decode(signer.create("agt_0123456789abcdef", "x")).claimString("jti")).isNotEqualTo(decoded.claimString("jti"));
        assertThat(Jws.verify(decoded, signer.key().publicKey())).isTrue();
        // What to register: the public key with kid, alg and use; never the private key.
        assertThat(signer.jwks().toString()).doesNotContain("\"d\"");
        assertThat(signer.jwk().alg()).isEqualTo("ES256");
        assertThat(signer.jwk().use()).isEqualTo("sig");
        // Lifetime 1 s to 10 minutes.
        assertThat(Jws.decode(signer.lifetime(Duration.ofMinutes(10)).create("a", "b")).claims()).containsEntry("exp", 1_800_000_600);
        assertThatThrownBy(() -> signer.lifetime(Duration.ofMinutes(11))).isInstanceOf(LumoAuthValidationException.class);
        assertThatThrownBy(() -> signer.create("", "aud")).isInstanceOf(LumoAuthValidationException.class);
    }

    @Test
    void dpopProofsCarryTheClaimsOfRfc9449() {
        DpopProofSigner signer = DpopProofSigner.generate().clock(CLOCK);
        Jws.Decoded proof = Jws.decode(signer.createProof("post", "https://Auth.Acme.COM:443/api/v1/oauth/token?x=1#f"));
        assertThat(proof.header()).containsEntry("typ", "dpop+jwt").containsEntry("alg", "ES256").doesNotContainKey("kid");
        @SuppressWarnings("unchecked")
        Map<String, Object> jwk = (Map<String, Object>) proof.header().get("jwk");
        assertThat(jwk).containsKeys("kty", "crv", "x", "y").doesNotContainKey("d");
        assertThat(proof.claims()).containsEntry("htm", "POST").containsEntry("htu", "https://auth.acme.com/api/v1/oauth/token")
            .containsEntry("iat", 1_800_000_000).doesNotContainKeys("ath", "nonce");
        assertThat(proof.claimString("jti")).hasSize(32);
        assertThat(Jws.verify(proof, signer.jwk().toPublicKey())).isTrue();

        // ath, and the nonce remembered per origin.
        signer.setNonce("https://mcp.example.com/other", "n-1");
        Jws.Decoded resource = Jws.decode(signer.createProof("GET", "http://localhost:4440/mcp", "tok", null));
        assertThat(resource.claims()).containsEntry("ath", Jws.sha256("tok")).containsEntry("htu", "http://localhost:4440/mcp")
            .doesNotContainKey("nonce");
        assertThat(Jws.decode(signer.createProof("GET", "https://mcp.example.com/mcp")).claims()).containsEntry("nonce", "n-1");
        assertThat(Jws.decode(signer.createProof("GET", "https://mcp.example.com/mcp", null, "n-2")).claims()).containsEntry("nonce", "n-2");
        assertThat(DpopProofSigner.ath("tok")).isEqualTo(Jws.b64url(sha256("tok")));
        assertThat(signer.thumbprint()).isEqualTo(signer.jwk().thumbprint());
        assertThat(DpopProofSigner.generate("EdDSA").algorithm()).isEqualTo("EdDSA");
    }

    private static byte[] sha256(String value) {
        try {
            return java.security.MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.US_ASCII));
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    void secretsNeverPrint() {
        SigningKey key = SigningKey.generate("ES256", "k");
        assertThat(key.toString()).contains("ES256", "k").doesNotContain(key.privateKeyPem().substring(30, 60));
        assertThat(ClientAssertionSigner.of(key).toString()).doesNotContain("PRIVATE");
        assertThat(DpopProofSigner.of(key).toString()).doesNotContain("PRIVATE");
    }
}
