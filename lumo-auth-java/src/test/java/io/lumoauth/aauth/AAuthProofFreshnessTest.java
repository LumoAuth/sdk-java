package io.lumoauth.aauth;

import io.lumoauth.errors.LumoAuthValidationException;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** A proof of possession is recent, complete and good for one request. */
class AAuthProofFreshnessTest {

    private final Keypair agent = AAuthKeys.generateKeypair("agent-1");
    private final AAuthClaims claims = new AAuthClaims("i", "https://api.example.com", 0, 0, null, null, null, null, null,
        agent.jwk(), Map.of(), Map.of());

    private IncomingRequest signed(String url, long created) {
        Map<String, String> headers = new HashMap<>(AAuthSigner.signRequest(agent.privateKeyPem(), "GET", url,
            SignOptions.NONE.authorization("Bearer T").created(created)));
        headers.put("Authorization", "Bearer T");
        return new IncomingRequest("GET", URI.create(url), headers, null);
    }

    private static long now() {
        return Instant.now().getEpochSecond();
    }

    @Test
    void aSignatureIsAcceptedOnce() {
        IncomingRequest request = signed("https://api.example.com/v1/items", now());
        claims.verifyProofOfPossession(request);
        assertThatThrownBy(() -> claims.verifyProofOfPossession(request)).isInstanceOf(LumoAuthValidationException.class)
            .hasMessageContaining("used before");
    }

    @Test
    void anOldOrFutureSignatureIsRefused() {
        String url = "https://api.example.com/v1/items";
        claims.verifyProofOfPossession(signed(url, now() - 280));
        for (long created : new long[] {now() - 310, now() - 86_400, now() + 60}) {
            assertThatThrownBy(() -> claims.verifyProofOfPossession(signed(url, created))).isInstanceOf(LumoAuthValidationException.class)
                .hasMessageContaining("too old");
        }
        IncomingRequest endless = signed(url, now());
        endless.headers().put("Signature-Input", "sig1=(\"@method\");created=99999999999999999999;nonce=\"0123456789abcdef\"");
        assertThatThrownBy(() -> claims.verifyProofOfPossession(endless)).isInstanceOf(LumoAuthValidationException.class);
    }

    @Test
    void aSignatureMustCoverTheWholeRequest() {
        // A query that the signer did not sign.
        IncomingRequest plain = signed("https://api.example.com/v1/items", now());
        assertThatThrownBy(() -> claims.verifyProofOfPossession(new IncomingRequest("GET",
            URI.create("https://api.example.com/v1/items?all=true"), plain.headers(), null)))
            .isInstanceOf(LumoAuthValidationException.class).hasMessageContaining("@query");
        // Each component of the profile is needed, also when the signature itself is right.
        for (String missing : AAuthSigner.COVERED_COMPONENTS) {
            List<String> covered = new ArrayList<>(AAuthSigner.COVERED_COMPONENTS);
            covered.remove(missing);
            assertThatThrownBy(() -> claims.verifyProofOfPossession(covering(covered)))
                .isInstanceOf(LumoAuthValidationException.class).hasMessageContaining(missing);
        }
        claims.verifyProofOfPossession(covering(AAuthSigner.COVERED_COMPONENTS));
        IncomingRequest noDigest = signed("https://api.example.com/v1/items", now());
        noDigest.headers().remove("Content-Digest");
        assertThatThrownBy(() -> claims.verifyProofOfPossession(noDigest)).isInstanceOf(LumoAuthValidationException.class)
            .hasMessageContaining("Content-Digest");
    }

    private IncomingRequest covering(List<String> components) {
        String digest = AAuthSigner.contentDigestSha256(null);
        Map<String, String> values = Map.of("@method", "GET", "@authority", "api.example.com", "@path", "/v1/items",
            "content-digest", digest, "content-type", "application/json", "authorization", "Bearer T");
        long created = now();
        String nonce = AAuthSigner.generateNonce();
        String signature = AAuthSigner.signSignatureBase(AAuthSigner.buildSignatureBase(components, values, created, nonce),
            AAuthKeys.loadPrivateKey(agent.privateKeyPem()));
        return new IncomingRequest("GET", URI.create("https://api.example.com/v1/items"), Map.of("Authorization", "Bearer T",
            "Content-Digest", digest, "Content-Type", "application/json", "Signature", "sig1=:" + signature + ":",
            "Signature-Input", "sig1=" + AAuthSigner.signatureParams(components, created, nonce)), null);
    }
}
