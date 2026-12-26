package io.lumoauth.aauth;

import io.lumoauth.errors.LumoAuthConfigException;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.model.Models;
import io.lumoauth.verify.DpopReplayCache;
import io.lumoauth.verify.InMemoryDpopReplayCache;

import java.security.PublicKey;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * The claims carried by a verified {@code auth+jwt}.
 *
 * <p>AAuth auth tokens are proof-of-possession tokens: after verifying the JWT,
 * a resource MUST also call {@link #verifyProofOfPossession} on the incoming
 * request, or a stolen token would be replayable.
 *
 * @param confirmation the key the token is bound to (RFC 7800 {@code cnf.jwk})
 * @param act          the delegation chain, when there is one
 * @param raw          every claim in the token, including ones not modelled here
 */
public record AAuthClaims(String issuer, String audience, long expires, long issuedAt, String jti, String subject,
                          String agent, String agentDelegate, String scope, Jwk confirmation,
                          Map<String, Object> act, Map<String, Object> raw) {

    public AAuthClaims {
        act = Models.map(act);
        raw = Models.map(raw);
    }

    /** The space-separated scope claim, split. */
    public List<String> scopes() {
        return Models.splitScopes(scope);
    }

    public boolean hasScope(String wanted) {
        return scopes().contains(wanted);
    }

    /** Any claim by name. */
    public Optional<Object> claim(String name) {
        return Optional.ofNullable(raw.get(name));
    }

    /** How old a signature may be, unless the caller sets less, and the most that a caller may set: LumoAuth's own value. */
    public static final Duration SIGNATURE_MAX_AGE = Duration.ofSeconds(300);
    /** How far {@code created} may lie in the future: the clocks of two machines differ. */
    private static final long CREATED_FUTURE_SECONDS = 30;
    private static final int NONCE_MIN_LENGTH = 16;
    private static final int NONCE_MAX_LENGTH = 512;

    /** The signatures that this process accepted, for a caller without a replay cache of its own. */
    private static final DpopReplayCache SEEN = new InMemoryDpopReplayCache();

    /**
     * Checks that an incoming request was signed by the key the token is bound
     * to ({@code cnf.jwk}): the second half of AAuth verification.
     * {@code request.body()} must be the exact bytes received, since Content-Digest
     * is computed over them.
     *
     * <p>The signature must cover the method, the authority, the path, the query when there is one, and the
     * {@code Signature-Key}, {@code Content-Digest}, {@code Content-Type} and {@code Authorization} headers,
     * as {@link AAuthSigner#signRequest} does. It may be at most 300 seconds old, and each signature is
     * accepted once in this process. Call the method once per request.
     *
     * @throws LumoAuthValidationException when the signature is missing, malformed, too old, used before or
     *                                     incomplete, or does not verify
     */
    public void verifyProofOfPossession(IncomingRequest request) {
        verifyProofOfPossession(request, SIGNATURE_MAX_AGE, SEEN);
    }

    /**
     * {@link #verifyProofOfPossession(IncomingRequest)} with a shorter maximum age and a replay cache of your
     * own. Several replicas of an API need a shared cache, so that a signature is accepted once by all of them.
     *
     * @param maxAge 1 to 300 seconds
     * @param replay remembers each accepted signature for as long as it could be sent again
     */
    public void verifyProofOfPossession(IncomingRequest request, Duration maxAge, DpopReplayCache replay) {
        verifyProofOfPossession(request, maxAge, replay, Clock.systemUTC());
    }

    void verifyProofOfPossession(IncomingRequest request, Duration maxAge, DpopReplayCache replay, Clock clock) {
        if (maxAge == null || maxAge.toSeconds() < 1 || maxAge.compareTo(SIGNATURE_MAX_AGE) > 0 || replay == null) {
            throw new LumoAuthConfigException("a proof of possession needs a maximum age of 1 to "
                + SIGNATURE_MAX_AGE.toSeconds() + " seconds and a replay cache");
        }
        if (confirmation == null || confirmation.kty() == null) {
            throw new LumoAuthValidationException("the token has no cnf.jwk claim to verify against");
        }
        String signatureInput = request.header("Signature-Input");
        String signatureHeader = request.header("Signature");
        if (isBlank(signatureInput) || isBlank(signatureHeader)) {
            throw new LumoAuthValidationException("the request carries no RFC 9421 signature");
        }
        ParsedSignatureInput parsed = parseSignatureInput(signatureInput);
        String signature = parseSignatureHeader(signatureHeader);

        // Content-Digest must match the body actually received, or an attacker
        // could replay a signature over different content.
        String digest = request.header("Content-Digest");
        if (isBlank(digest)) {
            throw new LumoAuthValidationException("the request has no Content-Digest");
        }
        if (!digest.equals(AAuthSigner.contentDigestSha256(request.body()))) {
            throw new LumoAuthValidationException("Content-Digest does not match the request body");
        }

        String path = request.uri().getRawPath() == null || request.uri().getRawPath().isEmpty() ? "/" : request.uri().getRawPath();
        String query = request.uri().getRawQuery() == null || request.uri().getRawQuery().isEmpty() ? "" : "?" + request.uri().getRawQuery();
        List<String> needed = new ArrayList<>(AAuthSigner.COVERED_COMPONENTS);
        if (!query.isEmpty()) {
            needed.add("@query");
        }
        for (String component : needed) {
            if (!parsed.components().contains(component)) {
                throw new LumoAuthValidationException("the signature does not cover " + component);
            }
        }
        if (parsed.nonce().length() < NONCE_MIN_LENGTH || parsed.nonce().length() > NONCE_MAX_LENGTH) {
            throw new LumoAuthValidationException("malformed Signature-Input: the nonce must have " + NONCE_MIN_LENGTH + " to "
                + NONCE_MAX_LENGTH + " characters");
        }
        long now = clock.instant().getEpochSecond();
        if (parsed.created() < now - maxAge.toSeconds() || parsed.created() > now + CREATED_FUTURE_SECONDS) {
            throw new LumoAuthValidationException("the signature is too old, or its created time is in the future");
        }
        Map<String, String> values = new LinkedHashMap<>();
        values.put("@method", request.method().toUpperCase(java.util.Locale.ROOT));
        values.put("@authority", request.authority());
        values.put("@path", path);
        values.put("@query", query);
        values.put("signature-key", orEmpty(request.header("Signature-Key")));
        values.put("content-digest", orEmpty(digest));
        values.put("content-type", orEmpty(request.header("Content-Type")));
        values.put("authorization", orEmpty(request.header("Authorization")));

        PublicKey key = confirmation.toPublicKey();
        String base = AAuthSigner.buildSignatureBase(parsed.components(), values, parsed.created(), parsed.nonce());
        if (!AAuthSigner.verifySignatureBase(base, signature, key)) {
            throw new LumoAuthValidationException("proof-of-possession signature verification failed");
        }
        // Recorded last, so that only a request of the key's holder takes a place in the cache.
        if (!replay.add("aauth:" + confirmation.thumbprint() + ":" + parsed.nonce(), maxAge.toSeconds() + CREATED_FUTURE_SECONDS)) {
            throw new LumoAuthValidationException("the signature was used before");
        }
    }

    record ParsedSignatureInput(List<String> components, long created, String nonce) {
    }

    /** Reads {@code sig1=("@method" "@authority" ...);created=1700000000;nonce="..."}. */
    static ParsedSignatureInput parseSignatureInput(String header) {
        int open = header.indexOf('(');
        int close = header.indexOf(')');
        if (open < 0 || close < open) {
            throw new LumoAuthValidationException("malformed Signature-Input: no covered component list");
        }
        List<String> components = new ArrayList<>();
        for (String field : header.substring(open + 1, close).trim().split("\\s+")) {
            if (!field.isEmpty()) {
                components.add(field.replace("\"", ""));
            }
        }
        long created = 0;
        String nonce = null;
        for (String param : header.substring(close + 1).split(";")) {
            String trimmed = param.trim();
            int eq = trimmed.indexOf('=');
            if (eq < 0) {
                continue;
            }
            String name = trimmed.substring(0, eq);
            String value = trimmed.substring(eq + 1).replace("\"", "");
            if ("created".equals(name)) {
                if (!value.matches("\\d{1,12}")) {
                    throw new LumoAuthValidationException("malformed Signature-Input: non-numeric created");
                }
                created = Long.parseLong(value);
            } else if ("nonce".equals(name)) {
                nonce = value;
            }
        }
        if (created == 0 || isBlank(nonce)) {
            throw new LumoAuthValidationException("malformed Signature-Input: created and nonce are both required");
        }
        return new ParsedSignatureInput(components, created, nonce);
    }

    /** Reads {@code sig1=:<base64url>:}. */
    static String parseSignatureHeader(String header) {
        int eq = header.indexOf('=');
        if (eq < 0) {
            throw new LumoAuthValidationException("malformed Signature header");
        }
        String value = header.substring(eq + 1).trim();
        if (value.length() < 2 || !value.startsWith(":") || !value.endsWith(":")) {
            throw new LumoAuthValidationException("malformed Signature header: expected a :...: byte sequence");
        }
        return value.substring(1, value.length() - 1);
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    private static String orEmpty(String value) {
        return value == null ? "" : value;
    }
}
