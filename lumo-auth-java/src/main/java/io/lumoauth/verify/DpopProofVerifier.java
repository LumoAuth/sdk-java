package io.lumoauth.verify;

import io.lumoauth.aauth.Jwk;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.internal.Json;
import io.lumoauth.jose.DpopProofSigner;
import io.lumoauth.jose.Jws;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.time.Clock;
import java.util.Map;

/**
 * Verifies a DPoP proof (RFC 9449) the way LumoAuth does: header ({@code typ: dpop+jwt}, an asymmetric
 * {@code alg}, a public {@code jwk} that fits it), signature, {@code htm}, {@code htu} (scheme, host,
 * port and path; query and fragment ignored), {@code iat} (60 s ahead, 300 s behind), {@code jti}
 * (at least 16 characters, single use), {@code ath} when a token goes with the request, and
 * {@code nonce} when one is expected.
 */
public final class DpopProofVerifier {

    /** A proof's {@code iat} may be this far in the future. */
    public static final long IAT_FUTURE_SECONDS = 60;
    /** A proof's {@code iat} may be this far in the past. */
    public static final long IAT_PAST_SECONDS = 300;
    /** How long a {@code jti} is remembered. */
    public static final long JTI_TTL_SECONDS = 300;
    private static final int JTI_MIN_LENGTH = 16;

    /** A verified proof: its key, the key's thumbprint (compare with {@code cnf.jkt}) and its claims. */
    public record VerifiedProof(Jwk jwk, String thumbprint, Map<String, Object> claims) {
    }

    private DpopProofVerifier() {
    }

    /**
     * Verifies {@code proof} for a request.
     *
     * @param accessToken the presented access token when the proof must carry {@code ath}, else null
     * @param nonce       the expected nonce, or null
     * @param replay      the {@code jti} cache
     * @throws TokenVerificationException with code {@code invalid_dpop_proof}
     */
    public static VerifiedProof verify(String proof, String method, String url, String accessToken, String nonce,
                                       DpopReplayCache replay, Clock clock) {
        String code = TokenVerificationException.INVALID_DPOP_PROOF;
        Jws.Decoded jwt;
        try {
            jwt = Jws.decode(proof);
        } catch (LumoAuthValidationException e) {
            throw new TokenVerificationException(code, "the DPoP proof is not a JWT");
        }
        if (!DpopProofSigner.TYP.equals(jwt.headerString("typ"))) {
            throw new TokenVerificationException(code, "the DPoP proof typ must be dpop+jwt");
        }
        String alg = jwt.headerString("alg");
        if (alg == null || !Jws.ALGORITHMS.contains(alg)) {
            throw new TokenVerificationException(code, "the DPoP proof algorithm " + alg + " is not allowed");
        }
        if (!(jwt.header().get("jwk") instanceof Map<?, ?> jwkMap) || !(jwkMap.get("kty") instanceof String)) {
            throw new TokenVerificationException(code, "the DPoP proof has no jwk");
        }
        if (jwkMap.containsKey("d")) {
            throw new TokenVerificationException(code, "the DPoP proof jwk must not carry private members");
        }
        Jwk jwk = Json.convert(Json.mapper().valueToTree(jwkMap), Jwk.class, "DPoP jwk");
        if (!Jws.keyFits(alg, jwk)) {
            throw new TokenVerificationException(code, "the DPoP proof jwk does not fit " + alg);
        }
        PublicKey key;
        try {
            key = jwk.toPublicKey();
        } catch (LumoAuthValidationException e) {
            throw new TokenVerificationException(code, "the DPoP proof jwk is not a valid public key");
        }
        if (!Jws.verify(jwt, key)) {
            throw new TokenVerificationException(code, "the DPoP proof signature is invalid");
        }
        Map<String, Object> claims = jwt.claims();
        if (!(claims.get("htm") instanceof String htm) || !htm.equalsIgnoreCase(method)) {
            throw new TokenVerificationException(code, "the DPoP proof htm does not match the request method");
        }
        if (!(claims.get("htu") instanceof String htu) || !htuMatches(htu, url)) {
            throw new TokenVerificationException(code, "the DPoP proof htu does not match the request URL");
        }
        long now = clock.instant().getEpochSecond();
        if (!(claims.get("iat") instanceof Number iat) || iat.longValue() > now + IAT_FUTURE_SECONDS
            || iat.longValue() < now - IAT_PAST_SECONDS) {
            throw new TokenVerificationException(code, "the DPoP proof iat is outside the accepted window");
        }
        if (!(claims.get("jti") instanceof String jti) || jti.length() < JTI_MIN_LENGTH) {
            throw new TokenVerificationException(code, "the DPoP proof jti is missing or too short");
        }
        if (nonce != null && !nonce.equals(claims.get("nonce"))) {
            throw new TokenVerificationException(code, "the DPoP proof nonce does not match");
        }
        if (accessToken != null) {
            String expected = DpopProofSigner.ath(accessToken);
            if (!(claims.get("ath") instanceof String ath)
                || !MessageDigest.isEqual(ath.getBytes(StandardCharsets.US_ASCII), expected.getBytes(StandardCharsets.US_ASCII))) {
                throw new TokenVerificationException(code, "the DPoP proof ath does not match the access token");
            }
        }
        String thumbprint = jwk.thumbprint();
        if (!replay.add(thumbprint + ":" + jti, JTI_TTL_SECONDS)) {
            throw new TokenVerificationException(code, "the DPoP proof jti was used before");
        }
        return new VerifiedProof(jwk, thumbprint, claims);
    }

    private static boolean htuMatches(String htu, String url) {
        try {
            return DpopProofSigner.htu(htu).equals(DpopProofSigner.htu(url));
        } catch (LumoAuthValidationException e) {
            return false;
        }
    }
}
