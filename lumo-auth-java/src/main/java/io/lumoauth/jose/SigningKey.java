package io.lumoauth.jose;

import io.lumoauth.aauth.AAuthKeys;
import io.lumoauth.aauth.Jwk;
import io.lumoauth.aauth.Jwks;
import io.lumoauth.errors.LumoAuthException;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.model.Models;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.RSAKey;
import java.security.spec.ECFieldFp;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAKeyGenParameterSpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * An asymmetric signing key with its JWS algorithm and key ID: the key behind a client assertion
 * ({@link ClientAssertionSigner}), a DPoP proof ({@link DpopProofSigner}), a signed request object
 * and a client attestation PoP. JDK providers only.
 *
 * <pre>{@code
 * SigningKey key = SigningKey.generate("ES256", "app-2026-11");    // a new P-256 key
 * SigningKey key = SigningKey.fromPem(System.getenv("LUMOAUTH_CLIENT_PRIVATE_KEY"), "PS256", "app-2026-11");
 * Map<String, Object> jwks = key.jwks().toMap();                    // register the public key
 * }</pre>
 *
 * Keys: EC P-256 / P-384 / P-521 (ES256 / ES384 / ES512), Ed25519 (EdDSA) and RSA of at least 2048
 * bits (RS256 to RS512, PS256 to PS512). A PEM may be PKCS#8 ({@code PRIVATE KEY}), PKCS#1
 * ({@code RSA PRIVATE KEY}) or SEC 1 ({@code EC PRIVATE KEY}); literal {@code \n} sequences, as in
 * environment variables, are read as line breaks. Instances are immutable and thread-safe.
 */
public final class SigningKey {

    private static final byte[] OID_EC_PUBLIC_KEY = {0x06, 0x07, 0x2a, (byte) 0x86, 0x48, (byte) 0xce, 0x3d, 0x02, 0x01};

    private final PrivateKey privateKey;
    private final PublicKey publicKey;
    private final String algorithm;
    private final String keyId;

    private SigningKey(PrivateKey privateKey, PublicKey publicKey, String algorithm, String keyId) {
        this.privateKey = privateKey;
        this.publicKey = publicKey;
        this.algorithm = algorithm;
        this.keyId = keyId == null || keyId.isBlank() ? null : keyId;
    }

    // ── Factories ─────────────────────────────────────────────────────

    /**
     * A new key for {@code algorithm}: an EC key on the algorithm's curve, an Ed25519 key for
     * {@code EdDSA}, a 2048-bit RSA key for an RS or PS algorithm.
     */
    public static SigningKey generate(String algorithm, String keyId) {
        String alg = requireAlgorithm(algorithm);
        try {
            KeyPairGenerator generator;
            switch (alg) {
                case "ES256", "ES384", "ES512" -> {
                    generator = KeyPairGenerator.getInstance("EC");
                    generator.initialize(new ECGenParameterSpec(curveFor(alg)));
                }
                case "EdDSA" -> generator = KeyPairGenerator.getInstance("Ed25519");
                default -> {
                    generator = KeyPairGenerator.getInstance("RSA");
                    generator.initialize(new RSAKeyGenParameterSpec(2048, RSAKeyGenParameterSpec.F4));
                }
            }
            KeyPair pair = generator.generateKeyPair();
            return new SigningKey(pair.getPrivate(), pair.getPublic(), alg, keyId);
        } catch (GeneralSecurityException e) {
            throw new LumoAuthException("could not generate a " + alg + " key: " + e.getMessage(), e);
        }
    }

    /** {@link #generate(String, String)} without a key ID. */
    public static SigningKey generate(String algorithm) {
        return generate(algorithm, null);
    }

    /** Loads a PEM private key with its natural algorithm (ES256/ES384/ES512, EdDSA, RS256) and no key ID. */
    public static SigningKey fromPem(String pem) {
        return fromPem(pem, null, null);
    }

    /**
     * Loads a PEM private key. A null {@code algorithm} means the key's natural one; an RSA key may
     * also sign with RS384, RS512 or PS256 to PS512.
     */
    public static SigningKey fromPem(String pem, String algorithm, String keyId) {
        Loaded loaded = load(pem);
        return of(loaded.privateKey(), loaded.publicKey(), algorithm, keyId);
    }

    /**
     * A key from a key pair that you hold already (a keystore, an HSM-backed provider). The public key
     * must belong to the private key: one test signature checks it.
     */
    public static SigningKey of(PrivateKey privateKey, PublicKey publicKey, String algorithm, String keyId) {
        if (privateKey == null || publicKey == null) {
            throw new LumoAuthValidationException("a private key and its public key are required");
        }
        List<String> fitting = Jws.algorithmsFor(publicKey);
        if (fitting.isEmpty()) {
            throw new LumoAuthValidationException("unsupported key type " + publicKey.getAlgorithm()
                + ": use an EC (P-256, P-384, P-521), Ed25519 or RSA key");
        }
        String alg = algorithm == null || algorithm.isBlank() ? fitting.get(0) : algorithm;
        if (!fitting.contains(alg)) {
            throw new LumoAuthValidationException(alg + " does not fit this key; it signs with " + String.join(", ", fitting));
        }
        if (publicKey instanceof RSAKey rsa && rsa.getModulus().bitLength() < 2048) {
            throw new LumoAuthValidationException("RSA keys must be at least 2048 bits");
        }
        SigningKey key = new SigningKey(privateKey, publicKey, alg, keyId);
        String probe = "lumoauth-key-check";
        byte[] signature = Jws.signBytes(alg, probe.getBytes(StandardCharsets.US_ASCII), privateKey);
        if (!Jws.verify(alg, probe, signature, publicKey)) {
            throw new LumoAuthValidationException("the public key does not belong to the private key");
        }
        return key;
    }

    /** This key with another algorithm of the same key type (for example PS256 for an RSA key). */
    public SigningKey withAlgorithm(String value) {
        return of(privateKey, publicKey, value, keyId);
    }

    /** This key with a key ID, the {@code kid} that names its registered public key. */
    public SigningKey withKeyId(String value) {
        return new SigningKey(privateKey, publicKey, algorithm, value);
    }

    // ── Accessors ─────────────────────────────────────────────────────

    /** The JWS algorithm of every signature: {@code ES256}, {@code EdDSA}, {@code PS256}, ... */
    public String algorithm() {
        return algorithm;
    }

    /** The {@code kid} put in every header, or null. */
    public String keyId() {
        return keyId;
    }

    public PrivateKey privateKey() {
        return privateKey;
    }

    public PublicKey publicKey() {
        return publicKey;
    }

    /** The public key as a JWK with only its key members (no {@code kid}, {@code alg} or {@code use}). */
    public Jwk bareJwk() {
        return AAuthKeys.jwkFromPublicKey(publicKey);
    }

    /** The public key to register: {@code kid} (when set), {@code alg} and {@code use: "sig"}. */
    public Jwk publicJwk() {
        Jwk bare = bareJwk();
        return new Jwk(bare.kty(), bare.crv(), bare.x(), bare.y(), bare.n(), bare.e(), "sig", keyId, algorithm);
    }

    /** {@code {"keys": [publicJwk()]}}: the key set to register. */
    public Jwks jwks() {
        return Jwks.of(publicJwk());
    }

    /** The RFC 7638 thumbprint of the public key: the {@code cnf.jkt} of a token bound to this key. */
    public String thumbprint() {
        return bareJwk().thumbprint();
    }

    /** The private key as PKCS#8 PEM, for your secret store. */
    public String privateKeyPem() {
        return AAuthKeys.pem("PRIVATE KEY", privateKey.getEncoded());
    }

    /**
     * Signs {@code claims}: the header gets {@code alg}, and {@code kid} when this key has one and
     * {@code header} names none.
     */
    public String sign(Map<String, Object> header, Map<String, Object> claims) {
        Map<String, Object> h = new LinkedHashMap<>();
        h.put("alg", algorithm);
        if (header != null) {
            h.putAll(header);
        }
        h.put("alg", algorithm);
        if (keyId != null && !h.containsKey("kid")) {
            h.put("kid", keyId);
        }
        return Jws.sign(h, claims, privateKey);
    }

    /** The algorithm and the key ID; never the private key. */
    @Override
    public String toString() {
        return "SigningKey[algorithm=" + algorithm + ", keyId=" + keyId + ", privateKey=" + Models.secret(privateKey) + "]";
    }

    // ── PEM loading ───────────────────────────────────────────────────

    private record Loaded(PrivateKey privateKey, PublicKey publicKey) {
    }

    private static Loaded load(String rawPem) {
        String pem = rawPem == null ? null : rawPem.replace("\\n", "\n");
        if (pem == null || !pem.contains("-----BEGIN ")) {
            throw new LumoAuthValidationException("could not read the private key: no PEM block found");
        }
        int begin = pem.indexOf("-----BEGIN ");
        int typeEnd = pem.indexOf("-----", begin + 11);
        int end = typeEnd < 0 ? -1 : pem.indexOf("-----END ", typeEnd);
        if (typeEnd < 0 || end < 0) {
            throw new LumoAuthValidationException("could not read the private key: malformed PEM block");
        }
        String type = pem.substring(begin + 11, typeEnd).strip();
        byte[] der;
        try {
            der = Base64.getDecoder().decode(pem.substring(typeEnd + 5, end).replaceAll("\\s+", ""));
        } catch (IllegalArgumentException e) {
            throw new LumoAuthValidationException("could not read the private key: invalid base64 in the PEM block", e);
        }
        try {
            return switch (type) {
                case "PRIVATE KEY" -> pkcs8(der);
                case "RSA PRIVATE KEY" -> {
                    PrivateKey key = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(wrapPkcs1(der)));
                    yield new Loaded(key, AAuthKeys.publicKeyOf(key));
                }
                case "EC PRIVATE KEY" -> pkcs8(wrapSec1(der));
                case "ENCRYPTED PRIVATE KEY" -> throw new LumoAuthValidationException(
                    "the private key is encrypted: decrypt it first, or load it from a keystore and use SigningKey.of");
                default -> throw new LumoAuthValidationException("unsupported PEM block \"" + type + "\": use a PRIVATE KEY,"
                    + " RSA PRIVATE KEY or EC PRIVATE KEY block");
            };
        } catch (GeneralSecurityException e) {
            throw new LumoAuthValidationException("could not read the private key: " + e.getMessage(), e);
        }
    }

    private static Loaded pkcs8(byte[] der) throws GeneralSecurityException {
        PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(der);
        for (String algorithm : List.of("EC", "RSA", "Ed25519")) {
            PrivateKey key;
            try {
                key = KeyFactory.getInstance(algorithm).generatePrivate(spec);
            } catch (InvalidKeySpecException e) {
                continue;
            }
            if (key instanceof ECPrivateKey ec) {
                return new Loaded(key, ecPublicKey(ec, embeddedEcPoint(der)));
            }
            return new Loaded(key, AAuthKeys.publicKeyOf(key));
        }
        throw new LumoAuthValidationException("unsupported private key: use an EC (P-256, P-384, P-521), Ed25519 or RSA key");
    }

    /** The public point that a PKCS#8 EC key carries in its SEC 1 structure ({@code [1] BIT STRING}), or null. */
    static byte[] embeddedEcPoint(byte[] pkcs8) {
        try {
            Der.Node info = Der.read(pkcs8);
            Der.Node privateKey = info.children().get(2);
            Der.Node sec1 = Der.read(privateKey.content());
            for (Der.Node child : sec1.children()) {
                if (child.tag() == 0xa1) {
                    Der.Node bits = Der.read(child.content());
                    byte[] content = bits.content();
                    // The first byte of a BIT STRING counts its unused bits (zero here).
                    return Arrays.copyOfRange(content, 1, content.length);
                }
            }
            return null;
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static PublicKey ecPublicKey(ECPrivateKey key, byte[] point) throws GeneralSecurityException {
        ECParameterSpec params = key.getParams();
        int size = (params.getCurve().getField().getFieldSize() + 7) / 8;
        ECPoint w;
        if (point != null && point.length == 1 + 2 * size && point[0] == 0x04) {
            w = new ECPoint(new BigInteger(1, Arrays.copyOfRange(point, 1, 1 + size)),
                new BigInteger(1, Arrays.copyOfRange(point, 1 + size, point.length)));
        } else {
            // The key carries no (or a compressed) public point: compute d·G. Done once per load.
            w = EcMath.multiply(params, key.getS());
        }
        return KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(w, params));
    }

    /** SEC 1 {@code ECPrivateKey} to PKCS#8, with the curve named in its {@code [0]} parameters. */
    static byte[] wrapSec1(byte[] sec1) {
        Der.Node key = Der.read(sec1);
        byte[] curveOid = null;
        for (Der.Node child : key.children()) {
            if (child.tag() == 0xa0) {
                curveOid = child.content();
            }
        }
        if (curveOid == null) {
            throw new LumoAuthValidationException("could not read the EC private key: it names no curve");
        }
        ByteArrayOutputStream algorithmId = new ByteArrayOutputStream();
        algorithmId.writeBytes(OID_EC_PUBLIC_KEY);
        algorithmId.writeBytes(curveOid);
        ByteArrayOutputStream info = new ByteArrayOutputStream();
        info.writeBytes(new byte[] {0x02, 0x01, 0x00});
        info.writeBytes(Der.encode(0x30, algorithmId.toByteArray()));
        info.writeBytes(Der.encode(0x04, sec1));
        return Der.encode(0x30, info.toByteArray());
    }

    /** PKCS#1 {@code RSAPrivateKey} to PKCS#8. */
    static byte[] wrapPkcs1(byte[] pkcs1) {
        byte[] rsaAlgorithmId = Base64.getDecoder().decode("MA0GCSqGSIb3DQEBAQUA");
        ByteArrayOutputStream info = new ByteArrayOutputStream();
        info.writeBytes(new byte[] {0x02, 0x01, 0x00});
        info.writeBytes(rsaAlgorithmId);
        info.writeBytes(Der.encode(0x04, pkcs1));
        return Der.encode(0x30, info.toByteArray());
    }

    static String curveFor(String alg) {
        return switch (alg) {
            case "ES256" -> "secp256r1";
            case "ES384" -> "secp384r1";
            case "ES512" -> "secp521r1";
            default -> throw new LumoAuthValidationException(alg + " is not an EC algorithm");
        };
    }

    static String requireAlgorithm(String algorithm) {
        if (algorithm == null || !Jws.ALGORITHMS.contains(algorithm)) {
            throw new LumoAuthValidationException("unsupported algorithm \"" + algorithm + "\": use one of "
                + String.join(", ", new java.util.TreeSet<>(Jws.ALGORITHMS)));
        }
        return algorithm;
    }

    // ── Small helpers ─────────────────────────────────────────────────

    /** Just enough DER for key wrapping: definite lengths, one level of children. */
    static final class Der {
        record Node(int tag, byte[] content, List<Node> children) {
        }

        static Node read(byte[] data) {
            int[] pos = {0};
            return node(data, pos);
        }

        private static Node node(byte[] data, int[] pos) {
            int tag = data[pos[0]++] & 0xff;
            int length = data[pos[0]++] & 0xff;
            if ((length & 0x80) != 0) {
                int count = length & 0x7f;
                if (count == 0 || count > 4) {
                    throw new LumoAuthValidationException("unsupported DER length");
                }
                length = 0;
                for (int i = 0; i < count; i++) {
                    length = (length << 8) | (data[pos[0]++] & 0xff);
                }
            }
            if (length < 0 || pos[0] + length > data.length) {
                throw new LumoAuthValidationException("truncated DER value");
            }
            byte[] content = Arrays.copyOfRange(data, pos[0], pos[0] + length);
            pos[0] += length;
            List<Node> children = new java.util.ArrayList<>();
            if (tag == 0x30) {
                int[] inner = {0};
                while (inner[0] < content.length) {
                    children.add(node(content, inner));
                }
            }
            return new Node(tag, content, children);
        }

        static byte[] encode(int tag, byte[] content) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            out.write(tag);
            int length = content.length;
            if (length < 0x80) {
                out.write(length);
            } else {
                byte[] bytes = BigInteger.valueOf(length).toByteArray();
                if (bytes[0] == 0) {
                    bytes = Arrays.copyOfRange(bytes, 1, bytes.length);
                }
                out.write(0x80 | bytes.length);
                out.writeBytes(bytes);
            }
            out.writeBytes(content);
            return out.toByteArray();
        }
    }

    /** Point multiplication on a short Weierstrass curve over a prime field (affine coordinates). */
    static final class EcMath {
        private EcMath() {
        }

        static ECPoint multiply(ECParameterSpec params, BigInteger k) {
            BigInteger p = ((ECFieldFp) params.getCurve().getField()).getP();
            BigInteger a = params.getCurve().getA();
            ECPoint r0 = ECPoint.POINT_INFINITY;
            ECPoint r1 = params.getGenerator();
            // Montgomery ladder: the same sequence of operations for every bit.
            for (int i = k.bitLength() - 1; i >= 0; i--) {
                if (k.testBit(i)) {
                    r0 = add(r0, r1, p, a);
                    r1 = add(r1, r1, p, a);
                } else {
                    r1 = add(r0, r1, p, a);
                    r0 = add(r0, r0, p, a);
                }
            }
            return r0;
        }

        private static ECPoint add(ECPoint q, ECPoint r, BigInteger p, BigInteger a) {
            if (q.equals(ECPoint.POINT_INFINITY)) {
                return r;
            }
            if (r.equals(ECPoint.POINT_INFINITY)) {
                return q;
            }
            BigInteger lambda;
            if (q.getAffineX().equals(r.getAffineX())) {
                if (q.getAffineY().add(r.getAffineY()).mod(p).signum() == 0) {
                    return ECPoint.POINT_INFINITY;
                }
                BigInteger x = q.getAffineX();
                lambda = x.pow(2).multiply(BigInteger.valueOf(3)).add(a)
                    .multiply(q.getAffineY().shiftLeft(1).modInverse(p)).mod(p);
            } else {
                lambda = r.getAffineY().subtract(q.getAffineY())
                    .multiply(r.getAffineX().subtract(q.getAffineX()).modInverse(p)).mod(p);
            }
            BigInteger x3 = lambda.pow(2).subtract(q.getAffineX()).subtract(r.getAffineX()).mod(p);
            BigInteger y3 = lambda.multiply(q.getAffineX().subtract(x3)).subtract(q.getAffineY()).mod(p);
            return new ECPoint(x3, y3);
        }
    }

    /** For tests: the parameters of a named curve. */
    static ECParameterSpec curveParameters(String curve) {
        try {
            AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
            parameters.init(new ECGenParameterSpec(curve));
            return parameters.getParameterSpec(ECParameterSpec.class);
        } catch (GeneralSecurityException e) {
            throw new LumoAuthException("unknown curve " + curve, e);
        }
    }
}
