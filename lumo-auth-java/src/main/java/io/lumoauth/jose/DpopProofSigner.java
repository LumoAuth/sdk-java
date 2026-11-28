package io.lumoauth.jose;

import io.lumoauth.aauth.Jwk;
import io.lumoauth.errors.LumoAuthValidationException;

import java.net.URI;
import java.time.Clock;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * RFC 9449 DPoP proofs. A signer holds the DPoP key of an agent or an application and signs one
 * proof per request: at the token endpoint (the issued token is then bound to the key,
 * {@code token_type: "DPoP"}, {@code cnf.jkt} = {@link #thumbprint()}), at the attestation and PAR
 * endpoints, and with every request that presents a bound token.
 *
 * <pre>{@code
 * DpopProofSigner dpop = DpopProofSigner.generate();          // an ES256 (P-256) key
 * LumoAgent agent = LumoAgent.builder().dpop(dpop).build();    // every token and call is DPoP-bound
 * }</pre>
 *
 * What a proof holds, as LumoAuth checks it: header {@code typ: dpop+jwt}, {@code alg} and the public
 * {@code jwk}; claims {@code jti} (32 random characters), {@code htm} (the method in upper case),
 * {@code htu} (the URL without query and fragment), {@code iat} (now; the server allows 60 seconds
 * ahead and 300 behind), {@code ath} = base64url(SHA-256(access token)) when a token goes with the
 * request, and {@code nonce} when the server handed one out. The signer remembers the latest
 * {@code DPoP-Nonce} per origin, so a request needs at most one retry after {@code use_dpop_nonce}.
 *
 * <p>Keys: ES256 (the default), ES384, ES512, EdDSA, RS256 to RS512, PS256 to PS512. Thread-safe.
 */
public final class DpopProofSigner {

    /** The {@code typ} header of a proof. */
    public static final String TYP = "dpop+jwt";
    /** The response header that carries a server nonce. */
    public static final String NONCE_HEADER = "DPoP-Nonce";
    /** The error code with which a server asks for a nonce. */
    public static final String USE_DPOP_NONCE = "use_dpop_nonce";

    private final SigningKey key;
    private final Clock clock;
    private final Jwk jwk;
    private final String thumbprint;
    private final Map<String, String> nonces = new ConcurrentHashMap<>();

    private DpopProofSigner(SigningKey key, Clock clock) {
        if (key == null) {
            throw new LumoAuthValidationException("a key is required for DPoP proofs");
        }
        this.key = key.keyId() == null ? key : key.withKeyId(null);
        this.clock = clock == null ? Clock.systemUTC() : clock;
        this.jwk = key.bareJwk();
        this.thumbprint = jwk.thumbprint();
    }

    /** A signer with a new ES256 (P-256) key. */
    public static DpopProofSigner generate() {
        return generate("ES256");
    }

    /** A signer with a new key for {@code algorithm} ({@code ES256}, {@code EdDSA}, {@code RS256}, ...). */
    public static DpopProofSigner generate(String algorithm) {
        return new DpopProofSigner(SigningKey.generate(algorithm), null);
    }

    /** A signer for a PEM private key, with the key's natural algorithm. */
    public static DpopProofSigner fromPem(String pem) {
        return new DpopProofSigner(SigningKey.fromPem(pem), null);
    }

    /** A signer for a key you hold already. Its {@code kid} is not used: a proof carries the key itself. */
    public static DpopProofSigner of(SigningKey key) {
        return new DpopProofSigner(key, null);
    }

    /** This signer with another clock (tests). The remembered nonces are not carried over. */
    public DpopProofSigner clock(Clock value) {
        return new DpopProofSigner(key, value);
    }

    /** A proof for a request without an access token (a token, PAR or attestation request). */
    public String createProof(String method, String url) {
        return createProof(method, url, null, null);
    }

    /**
     * A proof for one request.
     *
     * @param accessToken the token that goes with the request ({@code ath}), or null
     * @param nonce       the server nonce to use, or null for the one remembered for the URL's origin
     */
    public String createProof(String method, String url, String accessToken, String nonce) {
        if (method == null || method.isBlank()) {
            throw new LumoAuthValidationException("a method is required for a DPoP proof");
        }
        String htu = htu(url);
        String useNonce = nonce != null && !nonce.isEmpty() ? nonce : nonce(url);
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("typ", TYP);
        header.put("jwk", jwk.toMap());
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("jti", Jws.randomId(24));
        claims.put("htm", method.toUpperCase(Locale.ROOT));
        claims.put("htu", htu);
        claims.put("iat", clock.instant().getEpochSecond());
        if (accessToken != null && !accessToken.isEmpty()) {
            claims.put("ath", ath(accessToken));
        }
        if (useNonce != null) {
            claims.put("nonce", useNonce);
        }
        return key.sign(header, claims);
    }

    /** Remembers the latest server nonce for the origin of {@code url}. */
    public void setNonce(String url, String nonce) {
        if (nonce != null && !nonce.isBlank()) {
            nonces.put(origin(url), nonce);
        }
    }

    /** The remembered nonce for the origin of {@code url}, or null. */
    public String nonce(String url) {
        return nonces.get(origin(url));
    }

    /** Forgets every remembered nonce. */
    public void clearNonces() {
        nonces.clear();
    }

    /** The JWS algorithm of the proofs. */
    public String algorithm() {
        return key.algorithm();
    }

    /** The public key that every proof carries. */
    public Jwk jwk() {
        return jwk;
    }

    /** The RFC 7638 thumbprint of the key: the {@code cnf.jkt} of a bound token. */
    public String thumbprint() {
        return thumbprint;
    }

    /** The private key as PKCS#8 PEM, for your secret store. */
    public String privateKeyPem() {
        return key.privateKeyPem();
    }

    /** {@code ath} for an access token: base64url(SHA-256(token)). */
    public static String ath(String accessToken) {
        return Jws.sha256(accessToken);
    }

    /**
     * The {@code htu} of a URL: scheme, host and port (when not the default) and path, without query
     * or fragment (RFC 9449 §4.2).
     */
    public static String htu(String url) {
        URI uri = parse(url);
        String path = uri.getRawPath() == null || uri.getRawPath().isEmpty() ? "/" : uri.getRawPath();
        return origin(uri) + path;
    }

    static String origin(String url) {
        return origin(parse(url));
    }

    private static String origin(URI uri) {
        String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
        int port = uri.getPort();
        boolean defaultPort = port == -1 || scheme.equals("https") && port == 443 || scheme.equals("http") && port == 80;
        return scheme + "://" + uri.getHost().toLowerCase(Locale.ROOT) + (defaultPort ? "" : ":" + port);
    }

    private static URI parse(String url) {
        try {
            URI uri = URI.create(url);
            if (uri.getScheme() == null || uri.getHost() == null) {
                throw new LumoAuthValidationException("a DPoP proof needs an absolute URL, got \"" + url + "\"");
            }
            return uri;
        } catch (IllegalArgumentException e) {
            throw new LumoAuthValidationException("a DPoP proof needs an absolute URL: " + e.getMessage(), e);
        }
    }

    @Override
    public String toString() {
        return "DpopProofSigner[algorithm=" + key.algorithm() + ", thumbprint=" + thumbprint + "]";
    }
}
