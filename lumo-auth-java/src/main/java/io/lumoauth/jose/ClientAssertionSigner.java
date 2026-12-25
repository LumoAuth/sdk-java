package io.lumoauth.jose;

import io.lumoauth.aauth.Jwk;
import io.lumoauth.aauth.Jwks;
import io.lumoauth.errors.LumoAuthValidationException;

import java.time.Clock;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * {@code private_key_jwt} client assertions (RFC 7523 §2.2, as profiled by RFC 10070). An agent or
 * an application registered with a public key has no client secret: for each request at the token,
 * PAR, introspection or device authorization endpoint it signs a short-lived JWT instead.
 *
 * <pre>{@code
 * ClientAssertionSigner signer = ClientAssertionSigner.fromPem(System.getenv("LUMOAUTH_AGENT_PRIVATE_KEY"), "agent-2026-11");
 * LumoAgent agent = LumoAgent.builder().clientId("agt_0123456789abcdef").privateKey(signer).build();
 * Map<String, Object> jwks = signer.jwks().toMap();   // register this public key set on the agent
 * }</pre>
 *
 * What LumoAuth checks, and what {@link #create} produces: header {@code alg} (ES256, ES384, ES512,
 * EdDSA, RS256 to RS512 or PS256 to PS512; an application's key may not use EdDSA), {@code kid}
 * (needed when several keys are registered) and {@code typ: client-authentication+jwt};
 * {@code iss} = {@code sub} = the client ID; {@code aud} = the organization's issuer identifier as the
 * only value (never the token endpoint URL); {@code iat} now, {@code exp} at most 10 minutes later
 * (60 seconds by default) and a random {@code jti}. Each assertion is accepted once: sign a new one
 * for every request.
 */
public final class ClientAssertionSigner {

    /** {@code client_assertion_type} of a JWT client assertion. */
    public static final String ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
    /** The {@code typ} header of a client-authentication JWT. */
    public static final String TYP = "client-authentication+jwt";
    /** The longest validity LumoAuth accepts. */
    public static final Duration MAX_LIFETIME = Duration.ofMinutes(10);
    /** The validity used when none is set. */
    public static final Duration DEFAULT_LIFETIME = Duration.ofSeconds(60);

    private final SigningKey key;
    private final Duration lifetime;
    private final Clock clock;

    private ClientAssertionSigner(SigningKey key, Duration lifetime, Clock clock) {
        if (key == null) {
            throw new LumoAuthValidationException("a signing key is required for client assertions");
        }
        Duration life = lifetime == null ? DEFAULT_LIFETIME : lifetime;
        if (life.isNegative() || life.isZero() || life.compareTo(MAX_LIFETIME) > 0 || life.toMillis() % 1000 != 0) {
            throw new LumoAuthValidationException("the assertion lifetime must be whole seconds from 1 s to 10 minutes");
        }
        this.key = key;
        this.lifetime = life;
        this.clock = clock == null ? Clock.systemUTC() : clock;
    }

    /** A signer for a key you loaded already. */
    public static ClientAssertionSigner of(SigningKey key) {
        return new ClientAssertionSigner(key, null, null);
    }

    /** A signer for a PEM private key with its natural algorithm, and the {@code kid} of its registered public key. */
    public static ClientAssertionSigner fromPem(String pem, String keyId) {
        return of(SigningKey.fromPem(pem, null, keyId));
    }

    /** A signer for a new key; {@code algorithm} defaults to ES256. Register {@link #jwks()} and store {@link #privateKeyPem()}. */
    public static ClientAssertionSigner generate(String algorithm, String keyId) {
        return of(SigningKey.generate(algorithm == null ? "ES256" : algorithm, keyId));
    }

    /** This signer with another validity, 1 second to 10 minutes. */
    public ClientAssertionSigner lifetime(Duration value) {
        return new ClientAssertionSigner(key, value, clock);
    }

    /** This signer with another clock (tests). */
    public ClientAssertionSigner clock(Clock value) {
        return new ClientAssertionSigner(key, lifetime, value);
    }

    /**
     * Signs one assertion.
     *
     * @param clientId the agent ID or the application's client ID ({@code iss} and {@code sub})
     * @param audience the organization's issuer identifier, for example
     *                 {@code https://app.lumoauth.dev/orgs/acme-corp/api/v1} or {@code https://auth.acme.com}
     */
    public String create(String clientId, String audience) {
        if (clientId == null || clientId.isBlank() || audience == null || audience.isBlank()) {
            throw new LumoAuthValidationException("clientId and audience are required for a client assertion");
        }
        long iat = clock.instant().getEpochSecond();
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("typ", TYP);
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("iss", clientId);
        claims.put("sub", clientId);
        claims.put("aud", audience);
        claims.put("iat", iat);
        claims.put("exp", iat + lifetime.toSeconds());
        claims.put("jti", Jws.randomId(24));
        return key.sign(header, claims);
    }

    /** The signing key. */
    public SigningKey key() {
        return key;
    }

    public String algorithm() {
        return key.algorithm();
    }

    public String keyId() {
        return key.keyId();
    }

    public Duration lifetime() {
        return lifetime;
    }

    /** The public key with {@code kid}, {@code alg} and {@code use: "sig"}. */
    public Jwk jwk() {
        return key.publicJwk();
    }

    /** {@code {"keys": [jwk]}}: what to register on the agent or the application. */
    public Jwks jwks() {
        return key.jwks();
    }

    /** The private key as PKCS#8 PEM, for your secret store. */
    public String privateKeyPem() {
        return key.privateKeyPem();
    }

    @Override
    public String toString() {
        return "ClientAssertionSigner[key=" + key + ", lifetime=" + lifetime + "]";
    }
}
