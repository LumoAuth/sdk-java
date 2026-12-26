package io.lumoauth.aauth;

import io.lumoauth.errors.LumoAuthConfigException;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** A maximum age and a replay cache of the application for {@link AAuthClaims#verifyProofOfPossession}. */
class AAuthProofOptionsTest {

    @Test
    void theApplicationCanSetTheAgeAndTheCache() {
        Keypair agent = AAuthKeys.generateKeypair("agent-1");
        AAuthClaims claims = new AAuthClaims("i", "r", 0, 0, null, null, null, null, null, agent.jwk(), Map.of(), Map.of());
        URI url = URI.create("https://api.example.com/v1/items");
        IncomingRequest request = new IncomingRequest("GET", url, new HashMap<>(AAuthSigner.signRequest(agent.privateKeyPem(), "GET",
            url.toString(), SignOptions.NONE.created(Instant.now().getEpochSecond() - 40))), null);
        Set<String> shared = new HashSet<>();
        assertThatThrownBy(() -> claims.verifyProofOfPossession(request, Duration.ofSeconds(20), (key, ttl) -> shared.add(key)))
            .hasMessageContaining("too old");
        assertThat(shared).isEmpty();
        claims.verifyProofOfPossession(request, Duration.ofSeconds(60), (key, ttl) -> {
            assertThat(ttl).isEqualTo(90);
            return shared.add(key);
        });
        assertThatThrownBy(() -> claims.verifyProofOfPossession(request, Duration.ofSeconds(60), (key, ttl) -> shared.add(key)))
            .hasMessageContaining("used before");
        for (Duration age : new Duration[] {null, Duration.ZERO, Duration.ofSeconds(301)}) {
            assertThatThrownBy(() -> claims.verifyProofOfPossession(request, age, (key, ttl) -> true))
                .isInstanceOf(LumoAuthConfigException.class);
        }
    }
}
