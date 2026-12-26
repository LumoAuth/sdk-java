package io.lumoauth.jose;

import io.lumoauth.aauth.Jwk;
import io.lumoauth.errors.LumoAuthException;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.internal.Json;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECKey;
import java.security.interfaces.RSAKey;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Compact JWS (RFC 7515) signing and verification with the JDK's own providers. Only asymmetric
 * algorithms exist here: {@code none} and every HMAC algorithm are always refused.
 *
 * <ul>
 *   <li>{@code RS256 RS384 RS512}: RSASSA-PKCS1-v1_5;</li>
 *   <li>{@code PS256 PS384 PS512}: RSASSA-PSS with MGF1 of the same hash and a salt as long as the digest;</li>
 *   <li>{@code ES256 ES384 ES512}: ECDSA on P-256 / P-384 / P-521 with the fixed-width {@code r||s} encoding;</li>
 *   <li>{@code EdDSA}: Ed25519.</li>
 * </ul>
 */
public final class Jws {

    /** Every algorithm this class signs and verifies. */
    public static final Set<String> ALGORITHMS = Set.of(
        "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA");

    private static final Pattern SEGMENT = Pattern.compile("[A-Za-z0-9_-]*");
    private static final SecureRandom RANDOM = new SecureRandom();

    private Jws() {
    }

    /** A compact JWS split into its parts. The header and the payload are JSON objects. */
    public record Decoded(Map<String, Object> header, Map<String, Object> claims, String signingInput, byte[] signature) {

        /** A string member of the header, or null. */
        public String headerString(String name) {
            return header.get(name) instanceof String s ? s : null;
        }

        /** A string claim, or null. */
        public String claimString(String name) {
            return claims.get(name) instanceof String s ? s : null;
        }

        /** The record without the signature bytes. */
        @Override
        public String toString() {
            return "Decoded[header=" + header + ", claims=" + claims.keySet() + "]";
        }
    }

    /**
     * Signs {@code claims} with {@code key} under {@code header} (which must name {@code alg}) and
     * returns the compact serialization.
     */
    public static String sign(Map<String, Object> header, Map<String, Object> claims, PrivateKey key) {
        String alg = header.get("alg") instanceof String s ? s : null;
        if (alg == null || !ALGORITHMS.contains(alg)) {
            throw new LumoAuthValidationException("unsupported JWS algorithm \"" + alg + "\"");
        }
        String signingInput = b64url(Json.encode(header)) + "." + b64url(Json.encode(claims));
        byte[] signature = signBytes(alg, signingInput.getBytes(StandardCharsets.US_ASCII), key);
        return signingInput + "." + b64url(signature);
    }

    /**
     * Splits a compact JWS. Every part must be base64url without padding, and the header and the
     * payload must decode to JSON objects.
     *
     * @throws LumoAuthValidationException when the value is not a compact JWS
     */
    public static Decoded decode(String token) {
        String[] parts = token == null ? new String[0] : token.split("\\.", -1);
        if (parts.length != 3 || parts[0].isEmpty() || parts[1].isEmpty() || parts[2].isEmpty()) {
            throw new LumoAuthValidationException("not a compact JWS: expected three dot-separated parts");
        }
        for (String part : parts) {
            if (!SEGMENT.matcher(part).matches()) {
                throw new LumoAuthValidationException("not a compact JWS: a part is not base64url");
            }
        }
        Map<String, Object> header = object(parts[0], "header");
        Map<String, Object> claims = object(parts[1], "payload");
        return new Decoded(header, claims, parts[0] + "." + parts[1], b64urlDecode(parts[2]));
    }

    /** Whether {@code signature} over {@code signingInput} verifies with {@code key} under {@code alg}. Never throws. */
    public static boolean verify(String alg, String signingInput, byte[] signature, PublicKey key) {
        if (alg == null || !ALGORITHMS.contains(alg) || key == null || signature == null) {
            return false;
        }
        if (key instanceof RSAKey rsa && !Jwk.rsaSizeAllowed(rsa.getModulus().bitLength())) {
            return false;
        }
        try {
            Signature verifier = signature(alg, key);
            verifier.initVerify(key);
            verifier.update(signingInput.getBytes(StandardCharsets.US_ASCII));
            return verifier.verify(signature);
        } catch (GeneralSecurityException | IllegalArgumentException | LumoAuthValidationException e) {
            return false;
        }
    }

    /** {@link #verify(String, String, byte[], PublicKey)} for a decoded token, with the {@code alg} of its header. */
    public static boolean verify(Decoded token, PublicKey key) {
        return verify(token.headerString("alg"), token.signingInput(), token.signature(), key);
    }

    /**
     * Whether a JWK may verify (or sign) under {@code alg}: RSA for RS / PS, EC on the curve of the
     * ES algorithm, OKP Ed25519 for EdDSA. A key that declares an {@code alg} must declare this one.
     * An RSA key must have 2048 to 8192 bits.
     */
    public static boolean keyFits(String alg, Jwk jwk) {
        if (alg == null || jwk == null || jwk.kty() == null) {
            return false;
        }
        if (jwk.alg() != null && !jwk.alg().isEmpty() && !jwk.alg().equals(alg)) {
            return false;
        }
        return switch (alg) {
            case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512" -> "RSA".equals(jwk.kty()) && rsaSizeFits(jwk);
            case "ES256" -> "EC".equals(jwk.kty()) && "P-256".equals(jwk.crv());
            case "ES384" -> "EC".equals(jwk.kty()) && "P-384".equals(jwk.crv());
            case "ES512" -> "EC".equals(jwk.kty()) && "P-521".equals(jwk.crv());
            case "EdDSA" -> "OKP".equals(jwk.kty()) && "Ed25519".equals(jwk.crv());
            default -> false;
        };
    }

    private static boolean rsaSizeFits(Jwk jwk) {
        if (jwk.n() == null) {
            return false;
        }
        try {
            return Jwk.rsaSizeAllowed(new java.math.BigInteger(1, b64urlDecode(jwk.n())).bitLength());
        } catch (LumoAuthValidationException e) {
            return false;
        }
    }

    /** The JWS algorithms that fit a key type: what a key of this kind can sign. */
    public static List<String> algorithmsFor(PublicKey key) {
        if (key instanceof RSAKey) {
            return List.of("RS256", "RS384", "RS512", "PS256", "PS384", "PS512");
        }
        if (key instanceof ECKey ec) {
            return List.of(ecAlgorithm(ec));
        }
        if (isEd25519(key.getAlgorithm())) {
            return List.of("EdDSA");
        }
        return List.of();
    }

    /** The one ES algorithm of an EC key's curve. */
    static String ecAlgorithm(ECKey key) {
        int bits = key.getParams().getCurve().getField().getFieldSize();
        return switch (bits) {
            case 256 -> "ES256";
            case 384 -> "ES384";
            case 521 -> "ES512";
            default -> throw new LumoAuthValidationException("EC keys must use P-256, P-384 or P-521 (got a " + bits + "-bit curve)");
        };
    }

    /** {@code base64url(SHA-256(value))}: the DPoP {@code ath} of an access token, among others. */
    public static String sha256(String value) {
        try {
            return b64url(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.US_ASCII)));
        } catch (GeneralSecurityException e) {
            throw new LumoAuthException("SHA-256 is unavailable: " + e.getMessage(), e);
        }
    }

    /** A fresh random identifier: base64url of {@code bytes} random bytes. */
    public static String randomId(int bytes) {
        byte[] buf = new byte[bytes];
        RANDOM.nextBytes(buf);
        return b64url(buf);
    }

    public static String b64url(byte[] data) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(data);
    }

    public static byte[] b64urlDecode(String value) {
        try {
            return Base64.getUrlDecoder().decode(value);
        } catch (IllegalArgumentException e) {
            throw new LumoAuthValidationException("not base64url: " + e.getMessage(), e);
        }
    }

    // ── Internal ──────────────────────────────────────────────────────

    static byte[] signBytes(String alg, byte[] data, PrivateKey key) {
        try {
            Signature signer = signature(alg, key);
            signer.initSign(key);
            signer.update(data);
            return signer.sign();
        } catch (GeneralSecurityException e) {
            throw new LumoAuthException("signing with " + alg + " failed: " + e.getMessage(), e);
        }
    }

    private static Signature signature(String alg, java.security.Key key) throws GeneralSecurityException {
        switch (alg) {
            case "RS256", "RS384", "RS512" -> {
                requireRsa(alg, key);
                return Signature.getInstance("SHA" + alg.substring(2) + "withRSA");
            }
            case "PS256", "PS384", "PS512" -> {
                requireRsa(alg, key);
                String bits = alg.substring(2);
                Signature s = Signature.getInstance("RSASSA-PSS");
                s.setParameter(new PSSParameterSpec("SHA-" + bits, "MGF1", new MGF1ParameterSpec("SHA-" + bits),
                    Integer.parseInt(bits) / 8, 1));
                return s;
            }
            case "ES256", "ES384", "ES512" -> {
                if (!(key instanceof ECKey ec) || !ecAlgorithm(ec).equals(alg)) {
                    throw new LumoAuthValidationException(alg + " needs an EC key on its curve");
                }
                return Signature.getInstance("SHA" + alg.substring(2) + "withECDSAinP1363Format");
            }
            case "EdDSA" -> {
                if (!isEd25519(key.getAlgorithm())) {
                    throw new LumoAuthValidationException("EdDSA needs an Ed25519 key");
                }
                return Signature.getInstance("Ed25519");
            }
            default -> throw new LumoAuthValidationException("unsupported JWS algorithm \"" + alg + "\"");
        }
    }

    private static void requireRsa(String alg, java.security.Key key) {
        if (!(key instanceof RSAKey rsa)) {
            throw new LumoAuthValidationException(alg + " needs an RSA key");
        }
        if (rsa.getModulus().bitLength() < 2048) {
            throw new LumoAuthValidationException("RSA keys must be at least 2048 bits");
        }
    }

    static boolean isEd25519(String algorithm) {
        return "Ed25519".equalsIgnoreCase(algorithm) || "EdDSA".equalsIgnoreCase(algorithm);
    }

    private static Map<String, Object> object(String part, String what) {
        byte[] bytes = b64urlDecode(part);
        com.fasterxml.jackson.databind.JsonNode node = Json.tryParse(bytes);
        if (node == null || !node.isObject()) {
            throw new LumoAuthValidationException("not a compact JWS: the " + what + " is not a JSON object");
        }
        return Json.toMap(node);
    }
}
