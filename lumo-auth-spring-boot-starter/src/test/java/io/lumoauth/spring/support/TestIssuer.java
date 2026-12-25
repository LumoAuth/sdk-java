package io.lumoauth.spring.support;

import io.lumoauth.aauth.Jwks;
import io.lumoauth.jose.Jws;
import io.lumoauth.jose.SigningKey;
import io.lumoauth.jose.DpopProofSigner;
import io.lumoauth.internal.Json;
import io.lumoauth.spring.support.FakeServer.Reply;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * A LumoAuth organization on a {@link FakeServer}: its discovery document, its key set and its signing
 * key. It signs access tokens and DPoP proofs for the tests of the resource-server support.
 */
public final class TestIssuer {

    public static final String KEY_ID = "key-1";

    public final String issuer;
    public final SigningKey key = SigningKey.generate("ES256", KEY_ID);

    private TestIssuer(FakeServer server, String issuer, String metadataPath) {
        this.issuer = issuer;
        server.on(metadataPath + "/.well-known/openid-configuration", Reply.json(Map.of("issuer", issuer,
            "jwks_uri", server.url() + metadataPath + "/.well-known/jwks.json")));
        server.on(metadataPath + "/.well-known/jwks.json", Reply.json(Jwks.of(key.publicJwk())));
    }

    /** The organization {@code orgId} on the platform host: the issuer is {@code <server>/orgs/<orgId>/api/v1}. */
    public static TestIssuer platform(FakeServer server, String orgId) {
        String path = "/orgs/" + orgId + "/api/v1";
        return new TestIssuer(server, server.url() + path, path);
    }

    /** An organization on its custom domain: the issuer is the bare address of the server. */
    public static TestIssuer customDomain(FakeServer server) {
        return new TestIssuer(server, server.url(), "/api/v1");
    }

    /** The header of an access token of this organization. */
    public Map<String, Object> header() {
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("alg", "ES256");
        header.put("typ", "at+jwt");
        header.put("kid", KEY_ID);
        return header;
    }

    /** The claims of a valid access token for {@code audience}. */
    public Map<String, Object> claims(Object audience, String subject, String scope) {
        long now = Instant.now().getEpochSecond();
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("iss", issuer);
        claims.put("aud", audience);
        claims.put("sub", subject);
        claims.put("client_id", "client_abc");
        claims.put("scope", scope);
        claims.put("iat", now);
        claims.put("exp", now + 600);
        return claims;
    }

    /** A valid access token for {@code audience}. */
    public String token(Object audience, String subject, String scope) {
        return sign(header(), claims(audience, subject, scope));
    }

    /** A token with these claims and the usual header. */
    public String token(Map<String, Object> claims) {
        return sign(header(), claims);
    }

    /**
     * Signs a token with this header and these claims. The header's {@code alg} decides how: an ES256
     * signature of this organization's key, no signature for {@code none}, or an HMAC for {@code HS256}.
     */
    public String sign(Map<String, Object> header, Map<String, Object> claims) {
        return sign(header, claims, key);
    }

    public static String sign(Map<String, Object> header, Map<String, Object> claims, SigningKey with) {
        Object alg = header.get("alg");
        if ("ES256".equals(alg)) {
            return with.sign(header, claims);
        }
        String input = Jws.b64url(Json.encode(header)) + "." + Jws.b64url(Json.encode(claims));
        if ("none".equals(alg)) {
            return input + ".";
        }
        if ("HS256".equals(alg)) {
            try {
                javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
                // The public key as the HMAC secret: the classic algorithm confusion.
                mac.init(new javax.crypto.spec.SecretKeySpec(with.publicKey().getEncoded(), "HmacSHA256"));
                return input + "." + Jws.b64url(mac.doFinal(input.getBytes(StandardCharsets.US_ASCII)));
            } catch (java.security.GeneralSecurityException e) {
                throw new IllegalStateException(e);
            }
        }
        throw new IllegalArgumentException("unsupported test algorithm " + alg);
    }

    /** A DPoP proof with exactly these claims, signed with {@code proofKey}. */
    public static String proof(SigningKey proofKey, Map<String, Object> claims) {
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("typ", DpopProofSigner.TYP);
        header.put("jwk", proofKey.bareJwk().toMap());
        return proofKey.sign(header, claims);
    }

    /** The claims of a valid proof for one request with {@code token}. */
    public static Map<String, Object> proofClaims(String method, String url, String token) {
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("jti", Jws.randomId(24));
        claims.put("htm", method);
        claims.put("htu", url);
        claims.put("iat", Instant.now().getEpochSecond());
        claims.put("ath", DpopProofSigner.ath(token));
        return claims;
    }
}
