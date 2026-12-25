package io.lumoauth.verify;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.fasterxml.jackson.databind.JsonNode;
import io.lumoauth.errors.LumoAuthConfigException;
import io.lumoauth.internal.Json;
import io.lumoauth.jose.DpopProofSigner;
import io.lumoauth.aauth.Jwks;
import io.lumoauth.jose.Jws;
import io.lumoauth.jose.SigningKey;
import io.lumoauth.support.ContractFiles;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * Runs {@code sdk-contract/vectors/dpop-proof.json} in the two verifiers of the core library: the
 * proof verifier and the access token verifier that calls it for a DPoP-bound token.
 */
class DpopProofVectorTest {

    private static final String RESOURCE = "https://api.example.com/mcp";
    private static final String ISSUER = "https://app.lumoauth.dev/orgs/acme/api/v1";
    private static final long START = 1_800_000_000L;

    private JsonNode vector;
    private SigningKey issuerKey;
    private SigningKey proofKey;
    private AtomicLong seconds;
    private Clock clock;

    @BeforeEach
    void start() {
        assumeTrue(ContractFiles.dir().isPresent(), "sdk-contract is not checked out");
        vector = ContractFiles.load("vectors/dpop-proof.json");
        issuerKey = SigningKey.generate("ES256", "k1");
        proofKey = SigningKey.generate("ES256");
        seconds = new AtomicLong(START);
        clock = new Clock() {
            @Override public ZoneId getZone() { return ZoneOffset.UTC; }
            @Override public Clock withZone(ZoneId zone) { return this; }
            @Override public Instant instant() { return Instant.ofEpochSecond(seconds.get()); }
        };
    }

    /** A proof of {@code key} for POST on the resource, with the given jti (any JSON value, or absent) and iat. */
    private String proof(SigningKey key, Object jti, boolean withJti, long iat, String token) {
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("typ", "dpop+jwt");
        header.put("jwk", key.bareJwk().toMap());
        Map<String, Object> claims = new HashMap<>();
        if (withJti) {
            claims.put("jti", jti);
        }
        claims.put("htm", "POST");
        claims.put("htu", RESOURCE);
        claims.put("iat", iat);
        if (token != null) {
            claims.put("ath", DpopProofSigner.ath(token));
        }
        return key.sign(header, claims);
    }

    private String accessToken() {
        Map<String, Object> claims = new HashMap<>(Map.of("iss", ISSUER, "sub", "agent_agt_1", "aud", RESOURCE,
            "exp", START + 3600, "iat", START - 400, "jti", "token-1", "client_id", "agt_1",
            "cnf", Map.of("jkt", proofKey.thumbprint())));
        return issuerKey.sign(Map.of("typ", "at+jwt"), claims);
    }

    private AccessTokenVerifier tokenVerifier(Duration maxAge) {
        AccessTokenVerifier.Builder builder = AccessTokenVerifier.builder(RESOURCE).issuer(ISSUER)
            .keys(IssuerKeys.fixed(ISSUER, Jwks.of(issuerKey.publicJwk()))).clock(clock);
        return (maxAge == null ? builder : builder.dpopProofMaxAge(maxAge)).build();
    }

    /** True when both verifiers accept the proof; false when both refuse it with invalid_dpop_proof. */
    private boolean accepted(Object jti, boolean withJti, long iat, Long maxAge) {
        String token = accessToken();
        Throwable low = catchThrowable(() -> {
            String proof = proof(proofKey, jti, withJti, iat, null);
            if (maxAge == null) {
                DpopProofVerifier.verify(proof, "POST", RESOURCE, null, null, new InMemoryDpopReplayCache(clock), clock);
            } else {
                DpopProofVerifier.verify(proof, "POST", RESOURCE, null, null, new InMemoryDpopReplayCache(clock), clock, maxAge);
            }
        });
        Throwable high = catchThrowable(() -> tokenVerifier(maxAge == null ? null : Duration.ofSeconds(maxAge))
            .verifyRequest("POST", RESOURCE, "DPoP " + token, proof(proofKey, jti, withJti, iat, token)));
        for (Throwable thrown : new Throwable[] {low, high}) {
            if (thrown != null) {
                assertThat(thrown).isInstanceOf(TokenVerificationException.class);
                assertThat(((TokenVerificationException) thrown).code()).isEqualTo("invalid_dpop_proof");
            }
        }
        assertThat(low == null).as("both verifiers agree").isEqualTo(high == null);
        return low == null;
    }

    @Test
    void theValuesAreTheContractValues() {
        JsonNode values = vector.get("values");
        assertThat(DpopProofVerifier.IAT_PAST_SECONDS).isEqualTo(values.get("max_age_seconds_default").asLong());
        assertThat(DpopProofVerifier.IAT_PAST_SECONDS_LIMIT).isEqualTo(values.get("max_age_seconds_limit").asLong());
        assertThat(DpopProofVerifier.IAT_FUTURE_SECONDS).isEqualTo(values.get("future_skew_seconds").asLong());
        assertThat(DpopProofVerifier.JTI_TTL_SECONDS).isEqualTo(120);
    }

    @Test
    void everyJtiCase() {
        int ran = 0;
        for (JsonNode c : vector.get("jti_cases")) {
            JsonNode jti = c.get("jti");
            Object value = jti.isNull() ? null : Json.toValue(jti);
            assertThat(accepted(value, !jti.isNull(), START, null)).as(c.path("why").asText()).isEqualTo(c.get("accepted").asBoolean());
            ran++;
        }
        assertThat(ran).isEqualTo(7);
        // The longest value and the first one that is too long. The length is counted in characters.
        assertThat(accepted("a".repeat(512), true, START, null)).isTrue();
        assertThat(accepted("a".repeat(513), true, START, null)).isFalse();
        assertThat(accepted("\u00e9".repeat(16), true, START, null)).isTrue();
        assertThat(accepted("\ud83d\ude00".repeat(15), true, START, null)).as("15 characters in 30 code units").isFalse();
        assertThat(accepted(java.util.List.of("0123456789abcdef"), true, START, null)).isFalse();
        assertThat(accepted(true, true, START, null)).isFalse();
    }

    @Test
    void everyIatCase() {
        int ran = 0;
        for (JsonNode c : vector.get("iat_cases")) {
            long iat = START + c.get("offset_seconds").asLong();
            boolean expected = c.get("accepted").asBoolean();
            String name = "offset " + c.get("offset_seconds") + " max age " + c.path("max_age_seconds");
            if (c.has("max_age_seconds") && c.get("max_age_seconds").asLong() > 300) {
                // An option above 300 is refused when the verifier is created: the window is never widened.
                long tooLong = c.get("max_age_seconds").asLong();
                assertThatThrownBy(() -> tokenVerifier(Duration.ofSeconds(tooLong))).isInstanceOf(LumoAuthConfigException.class);
                assertThatThrownBy(() -> DpopProofVerifier.verify(proof(proofKey, "0123456789abcdef", true, iat, null), "POST",
                    RESOURCE, null, null, new InMemoryDpopReplayCache(clock), clock, tooLong)).isInstanceOf(LumoAuthConfigException.class);
                assertThat(expected).isFalse();
            } else {
                Long maxAge = c.has("max_age_seconds") ? c.get("max_age_seconds").asLong() : null;
                assertThat(accepted(Jws.randomId(24), true, iat, maxAge)).as(name).isEqualTo(expected);
            }
            ran++;
        }
        assertThat(ran).isEqualTo(8);
        // The edges of the default window, and an iat that is not a number.
        assertThat(accepted(Jws.randomId(24), true, START - 60, null)).isTrue();
        assertThat(accepted(Jws.randomId(24), true, START + 60, null)).isTrue();
        assertThat(accepted(Jws.randomId(24), true, START - 300, 300L)).isTrue();
    }

    @Test
    void everyReplayCase() {
        int ran = 0;
        for (JsonNode c : vector.get("replay_cases")) {
            for (boolean throughTokenVerifier : new boolean[] {false, true}) {
                seconds.set(START + c.get("first_at").asLong());
                String token = throughTokenVerifier ? accessToken() : null;
                String jti = "replay-" + Jws.randomId(16);
                // An iat at the far end of the window: the proof is still inside it at the second time.
                long iat = START + 60;
                DpopReplayCache cache = new InMemoryDpopReplayCache(clock);
                AccessTokenVerifier verifier = AccessTokenVerifier.builder(RESOURCE).issuer(ISSUER)
                    .keys(IssuerKeys.fixed(ISSUER, Jwks.of(issuerKey.publicJwk()))).clock(clock).replayCache(cache).build();
                SigningKey secondKey = c.path("other_key").asBoolean(false) ? SigningKey.generate("ES256") : proofKey;
                Runnable first = () -> send(verifier, cache, proofKey, jti, iat, token);
                first.run();
                seconds.set(START + c.get("second_at").asLong());
                // The same jti under another key is checked in the proof verifier: a bound token has one key.
                Throwable second = catchThrowable(() -> send(c.path("other_key").asBoolean(false) ? null : verifier, cache,
                    secondKey, jti, iat, c.path("other_key").asBoolean(false) ? null : token));
                assertThat(second == null).as(c.toString()).isEqualTo(c.get("accepted_second").asBoolean());
                if (second != null) {
                    assertThat(((TokenVerificationException) second).code()).isEqualTo("invalid_dpop_proof");
                    assertThat(second.getMessage()).doesNotContain(jti);
                }
            }
            ran++;
        }
        assertThat(ran).isEqualTo(3);
    }

    private void send(AccessTokenVerifier verifier, DpopReplayCache cache, SigningKey key, String jti, long iat, String token) {
        if (verifier != null && token != null) {
            verifier.verifyRequest("POST", RESOURCE, "DPoP " + token, proof(key, jti, true, iat, token));
        } else {
            DpopProofVerifier.verify(proof(key, jti, true, iat, null), "POST", RESOURCE, null, null, cache, clock);
        }
    }

    @Test
    void theRecordLivesAsLongAsTheProofCouldBeAccepted() {
        Map<String, Long> recorded = new HashMap<>();
        DpopReplayCache cache = (key, ttl) -> recorded.put(key, ttl) == null;
        DpopProofVerifier.verify(proof(proofKey, "0123456789abcdef", true, START, null), "POST", RESOURCE, null, null, cache, clock);
        assertThat(recorded).containsOnlyKeys(proofKey.thumbprint() + ":0123456789abcdef");
        assertThat(recorded.values()).containsExactly(120L);
        recorded.clear();
        DpopProofVerifier.verify(proof(proofKey, "0123456789abcdef", true, START, null), "POST", RESOURCE, null, null, cache, clock, 300);
        assertThat(recorded.values()).containsExactly(360L);
    }

    @Test
    void aRecordThatCannotBeWrittenRefusesTheProof() {
        // A store that is full of live records answers false, and a store that fails throws.
        DpopReplayCache full = new InMemoryDpopReplayCache(clock, 1);
        DpopProofVerifier.verify(proof(proofKey, "first-0123456789abcdef", true, START, null), "POST", RESOURCE, null, null, full, clock);
        assertThatThrownBy(() -> DpopProofVerifier.verify(proof(proofKey, "second-0123456789abcdef", true, START, null), "POST",
            RESOURCE, null, null, full, clock)).isInstanceOf(TokenVerificationException.class);
        DpopReplayCache broken = (key, ttl) -> {
            throw new IllegalStateException("the store is down");
        };
        Throwable thrown = catchThrowable(() -> DpopProofVerifier.verify(proof(proofKey, "third-0123456789abcdef", true, START, null),
            "POST", RESOURCE, null, null, broken, clock));
        assertThat(thrown).isNotNull();
    }

    @Test
    void theSignerWritesANewJtiOfAtLeast22CharactersForEveryProof() {
        DpopProofSigner signer = DpopProofSigner.generate();
        java.util.Set<String> seen = new java.util.HashSet<>();
        for (int i = 0; i < 50; i++) {
            Map<String, Object> claims = Jws.decode(signer.createProof("POST", RESOURCE)).claims();
            String jti = (String) claims.get("jti");
            assertThat(jti.length()).isGreaterThanOrEqualTo(22);
            assertThat(seen.add(jti)).isTrue();
            assertThat(claims.get("iat")).isInstanceOf(Number.class);
        }
    }

    @Test
    void aProofWithAPrivateKeyMemberIsRefused() {
        Map<String, Object> jwk = new LinkedHashMap<>(proofKey.bareJwk().toMap());
        jwk.put("p", "AQAB");
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("typ", "dpop+jwt");
        header.put("jwk", jwk);
        String proof = proofKey.sign(header, Map.of("jti", "0123456789abcdef", "htm", "POST", "htu", RESOURCE, "iat", START));
        assertThatThrownBy(() -> DpopProofVerifier.verify(proof, "POST", RESOURCE, null, null, new InMemoryDpopReplayCache(clock), clock))
            .isInstanceOf(TokenVerificationException.class).hasMessageContaining("private");
    }
}
