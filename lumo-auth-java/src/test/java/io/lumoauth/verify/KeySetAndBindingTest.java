package io.lumoauth.verify;

import io.lumoauth.aauth.Jwk;
import io.lumoauth.aauth.Jwks;
import io.lumoauth.errors.LumoAuthException;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.jose.DpopProofSigner;
import io.lumoauth.jose.Jws;
import io.lumoauth.support.FakeIssuer;
import io.lumoauth.support.FakeServer;
import io.lumoauth.support.FakeServer.Reply;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** How long key sets are trusted, which keys may verify, and what a token may be bound to. */
class KeySetAndBindingTest {

    private static final String RESOURCE = "https://mcp.example.com/mcp";
    private static final String JWKS = "/orgs/acme/api/v1/.well-known/jwks.json";

    /** A clock that moves only when the test moves it. */
    private static final class MovedClock extends Clock {
        private Instant now = Instant.now();

        void move(Duration by) {
            now = now.plus(by);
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

    private final MovedClock clock = new MovedClock();
    private FakeServer server;
    private FakeIssuer issuer;

    @BeforeEach
    void start() {
        server = new FakeServer();
        issuer = new FakeIssuer(server, "acme", "RS256");
    }

    @AfterEach
    void stop() {
        server.close();
    }

    private long fetches() {
        return server.requests().stream().filter(r -> r.path().equals(JWKS)).count();
    }

    // ── Key sets ──────────────────────────────────────────────────────

    @Test
    void aWithdrawnKeyStopsWorkingAfterTenMinutes() {
        IssuerKeys keys = IssuerKeys.of(issuer.issuer).withClock(clock);
        assertThat(keys.find(issuer.key.keyId())).isPresent();
        server.on(JWKS, Reply.json(Jwks.of(io.lumoauth.jose.SigningKey.generate("ES256", "new-key").publicJwk())));
        clock.move(Duration.ofMinutes(11));
        assertThat(keys.find(issuer.key.keyId())).isEmpty();
    }

    @Test
    void knownKeysBridgeAnOutageForOneHour() {
        IssuerKeys keys = IssuerKeys.of(issuer.issuer).withClock(clock);
        keys.get();
        server.on(JWKS, Reply.empty(500));
        clock.move(Duration.ofMinutes(15));
        assertThat(keys.find(issuer.key.keyId())).isPresent();
        long after = fetches();
        assertThat(keys.find(issuer.key.keyId())).isPresent();
        assertThat(fetches()).as("a failed fetch is remembered").isEqualTo(after);
        clock.move(Duration.ofMinutes(46));
        assertThatThrownBy(() -> keys.find(issuer.key.keyId())).isInstanceOfSatisfying(TokenVerificationException.class,
            e -> assertThat(e.code()).isEqualTo(TokenVerificationException.KEYS_UNAVAILABLE));
    }

    @Test
    void aFailedFetchIsNotRepeatedForThirtySeconds() {
        server.on(JWKS, Reply.json(Map.of("keys", List.of())));
        IssuerKeys keys = IssuerKeys.of(issuer.issuer).withClock(clock);
        for (int i = 0; i < 3; i++) {
            assertThatThrownBy(keys::get).isInstanceOf(TokenVerificationException.class);
        }
        assertThat(fetches()).isEqualTo(1);
        server.on(JWKS, Reply.json(Jwks.of(issuer.key.publicJwk())));
        clock.move(Duration.ofSeconds(31));
        assertThat(keys.find(issuer.key.keyId())).isPresent();
    }

    // ── RSA key sizes ─────────────────────────────────────────────────

    @Test
    void anRsaKeyOutsideTheAllowedSizesIsRefused() {
        for (int bits : new int[] {1024, 2047, 8193, 16384}) {
            Jwk key = rsa(bits);
            assertThat(Jws.keyFits("RS256", key)).as(bits + " bits").isFalse();
            assertThatThrownBy(key::toPublicKey).as(bits + " bits").isInstanceOf(LumoAuthValidationException.class)
                .hasMessageContaining("2048 to 8192");
        }
        assertThat(Jws.keyFits("RS256", rsa(2048))).isTrue();
        assertThat(Jws.keyFits("PS256", rsa(8192))).isTrue();
    }

    private static Jwk rsa(int bits) {
        byte[] n = BigInteger.ONE.shiftLeft(bits - 1).setBit(0).toByteArray();
        return new Jwk("RSA", null, null, null, Jws.b64url(n), "AQAB", null, "k", null);
    }

    // ── Token binding ─────────────────────────────────────────────────

    private String token(Object cnf) {
        long now = Instant.now().getEpochSecond();
        Map<String, Object> claims = new HashMap<>(Map.of("iss", issuer.issuer, "sub", "u1", "aud", RESOURCE,
            "exp", now + 600, "iat", now));
        claims.put("cnf", cnf);
        return issuer.sign(Map.of("typ", "at+jwt"), claims);
    }

    @Test
    void aBindingThatCannotBeCheckedIsRefused() {
        AccessTokenVerifier verifier = AccessTokenVerifier.builder(RESOURCE).issuer(issuer.issuer).build();
        for (Object cnf : new Object[] {Map.of("x5t#S256", "abc"), Map.of(), Map.of("jkt", ""), Map.of("jkt", 7), "text"}) {
            assertThatThrownBy(() -> verifier.verify(token(cnf))).as(String.valueOf(cnf))
                .isInstanceOfSatisfying(TokenVerificationException.class,
                    e -> assertThat(e.code()).isEqualTo(TokenVerificationException.INVALID_TOKEN));
        }
        assertThat(verifier.verify(token(null)).subject()).isEqualTo("u1");
    }

    @Test
    void aProofOfAnotherKeyTakesNoPlaceInTheReplayCache() {
        List<String> recorded = new ArrayList<>();
        AccessTokenVerifier verifier = AccessTokenVerifier.builder(RESOURCE).issuer(issuer.issuer)
            .replayCache((key, ttl) -> recorded.add(key)).build();
        DpopProofSigner holder = DpopProofSigner.generate();
        String bound = token(Map.of("jkt", holder.thumbprint()));
        String foreign = DpopProofSigner.generate().createProof("GET", RESOURCE, bound, null);
        assertThatThrownBy(() -> verifier.verifyRequest("GET", RESOURCE, "DPoP " + bound, foreign))
            .isInstanceOf(TokenVerificationException.class).hasMessageContaining("binding");
        assertThat(recorded).isEmpty();
        verifier.verifyRequest("GET", RESOURCE, "DPoP " + bound, holder.createProof("GET", RESOURCE, bound, null));
        assertThat(recorded).hasSize(1);
    }

    // ── JIT approvals ─────────────────────────────────────────────────

    @Test
    void aMalformedRequirementIsNeverCovered() {
        JitToken approval = new JitToken(List.of(Map.of("type", "payment", "actions", List.of("read"), "identifier", "acc-1")),
            "u1", "agt_1", null, null, 0, Map.of());
        Map<String, Object> nothing = new HashMap<>(Map.of("type", "payment"));
        nothing.put("identifier", null);
        for (Map<String, Object> required : List.<Map<String, Object>>of(
            Map.of("type", "payment", "actions", "transfer"),
            Map.of("type", "payment", "actions", List.of(1)),
            Map.of("type", "payment", "locations", "eu"),
            Map.of("type", "payment", "identifier", 7),
            Map.of("type", "payment", "identifier", ""),
            nothing)) {
            assertThatThrownBy(() -> approval.covers(List.of(required))).as(String.valueOf(required))
                .isInstanceOf(LumoAuthException.class).hasMessageContaining("malformed");
        }
        assertThat(approval.covers(List.of(Map.of("type", "payment", "actions", List.of("read"))))).isTrue();
        assertThat(approval.covers(List.of(Map.of("type", "payment", "actions", List.of("transfer"))))).isFalse();
        // An approval that is itself malformed covers nothing that names the member.
        JitToken broken = new JitToken(List.of(Map.of("type", "payment", "actions", "read")), "u1", "agt_1", null, null, 0, Map.of());
        assertThat(broken.covers(List.of(Map.of("type", "payment", "actions", List.of("read"))))).isFalse();
    }
}
