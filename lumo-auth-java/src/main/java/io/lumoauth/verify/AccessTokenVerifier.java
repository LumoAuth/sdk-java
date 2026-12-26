package io.lumoauth.verify;

import io.lumoauth.aauth.Jwk;
import io.lumoauth.errors.LumoAuthConfigException;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.internal.HttpTransport;
import io.lumoauth.jose.Jws;

import java.net.http.HttpClient;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Local verification of LumoAuth access tokens ({@code at+jwt}, RFC 9068): the tokens that an API or an
 * MCP server receives from users and agents. Verify locally instead of asking UserInfo: UserInfo does
 * not check that a token was issued for your API.
 *
 * <pre>{@code
 * AccessTokenVerifier verifier = AccessTokenVerifier.builder("https://mcp.example.com/mcp")
 *     .issuer("https://app.lumoauth.dev/orgs/acme-corp/api/v1")     // or .customDomain("auth.acme.com")
 *     .build();
 * AccessTokenClaims claims = verifier.verifyRequest(method, publicUrl, authorizationHeader, dpopHeader);
 * }</pre>
 *
 * Checks, in order: a compact JWS; {@code typ} is {@code at+jwt} or {@code application/at+jwt}; an
 * asymmetric {@code alg} ({@code none} and HMAC are refused) and a {@code kid}; {@code iss} is the one
 * trusted issuer; the key with that {@code kid} from the issuer's key set (discovery, cached, one
 * throttled refetch for an unknown {@code kid}) fits the {@code alg} and verifies the signature;
 * {@code exp} and {@code nbf} with a clock skew (60 s); {@code aud} contains the resource; {@code sub}
 * is set; {@code token_use} is not {@code test}; and a token with {@code cnf.jkt} arrives with the
 * {@code DPoP} scheme and a valid proof of that key ({@code ath}, single-use {@code jti}). A token whose
 * {@code cnf} has no {@code jkt} (for example a token that is bound to a certificate) is refused, because
 * this verifier cannot check that binding. Not checked: revocation before {@code exp} (use introspection
 * for that).
 *
 * <p>Thread-safe; keep one per resource.
 */
public final class AccessTokenVerifier {

    private static final Set<String> TYPES = Set.of("at+jwt", "application/at+jwt");

    private final String issuer;
    private final String resource;
    private final IssuerKeys keys;
    private final Duration clockSkew;
    private final boolean requireDpop;
    private final DpopReplayCache replay;
    private final Clock clock;
    private final long dpopProofMaxAge;

    private AccessTokenVerifier(Builder b) {
        if (b.resource == null || b.resource.isBlank()) {
            throw new LumoAuthConfigException("the resource (this API's URI, the token's aud) is required");
        }
        this.issuer = trustedIssuer(b.issuer, b.customDomain);
        this.resource = b.resource;
        this.keys = b.keys != null ? b.keys : IssuerKeys.of(issuer, b.httpClient);
        this.clockSkew = b.clockSkew == null ? Duration.ofSeconds(60) : b.clockSkew;
        this.requireDpop = b.requireDpop;
        if (b.dpopProofMaxAge != null && (b.dpopProofMaxAge.isNegative() || b.dpopProofMaxAge.toSeconds() < 1
            || b.dpopProofMaxAge.toSeconds() > DpopProofVerifier.IAT_PAST_SECONDS_LIMIT)) {
            throw new LumoAuthConfigException("the maximum age of a DPoP proof must be between 1 and "
                + DpopProofVerifier.IAT_PAST_SECONDS_LIMIT + " seconds");
        }
        this.dpopProofMaxAge = b.dpopProofMaxAge == null ? DpopProofVerifier.IAT_PAST_SECONDS : b.dpopProofMaxAge.toSeconds();
        this.clock = b.clock == null ? Clock.systemUTC() : b.clock;
        this.replay = b.replay != null ? b.replay : new InMemoryDpopReplayCache(this.clock);
    }

    /** A builder for the API at {@code resource}: the value that the tokens carry in {@code aud}. */
    public static Builder builder(String resource) {
        return new Builder(resource);
    }

    /**
     * The one issuer that a token may name: the configured issuer, or with a custom domain the bare
     * domain (and then only that one).
     */
    static String trustedIssuer(String issuer, String customDomain) {
        String domain = HttpTransport.normalizeCustomDomain(customDomain);
        if (domain == null) {
            if (issuer == null || issuer.isBlank()) {
                throw new LumoAuthConfigException("issuer is required (or customDomain, for an organization on its own domain)");
            }
            return issuer.strip();
        }
        if (issuer != null && !issuer.isBlank() && !stripSlash(issuer.strip()).equals(domain)) {
            throw new LumoAuthConfigException("issuer and customDomain name different issuers. With a custom domain the issuer is "
                + domain + "; leave issuer out.");
        }
        return domain;
    }

    public String issuer() {
        return issuer;
    }

    public String resource() {
        return resource;
    }

    /** Verifies a token that arrived without DPoP (a bound token is then refused). */
    public AccessTokenClaims verify(String token) {
        return verify(token, null);
    }

    /**
     * Verifies a token and, for a DPoP-bound token, the proof of the request it came with.
     *
     * @throws TokenVerificationException {@code invalid_token}, {@code invalid_dpop_proof} or {@code jwks_fetch_failed}
     */
    public AccessTokenClaims verify(String token, IncomingDpop dpop) {
        String code = TokenVerificationException.INVALID_TOKEN;
        if (token == null || token.isEmpty()) {
            throw new TokenVerificationException(code, "the access token is missing");
        }
        Jws.Decoded jwt;
        try {
            jwt = Jws.decode(token);
        } catch (LumoAuthValidationException e) {
            throw new TokenVerificationException(code, "the access token is not a JWT");
        }
        String typ = jwt.headerString("typ");
        if (typ == null || !TYPES.contains(typ)) {
            throw new TokenVerificationException(code, "unexpected token type " + typ + ": expected at+jwt");
        }
        String alg = jwt.headerString("alg");
        String kid = jwt.headerString("kid");
        if (alg == null || alg.isEmpty() || kid == null || kid.isEmpty()) {
            throw new TokenVerificationException(code, "the JOSE header has no alg or kid");
        }
        if (!Jws.ALGORITHMS.contains(alg)) {
            throw new TokenVerificationException(code, "the algorithm " + alg + " is not allowed");
        }
        Map<String, Object> claims = jwt.claims();
        if (!issuer.equals(claims.get("iss"))) {
            throw new TokenVerificationException(code, "the token comes from an untrusted issuer");
        }
        Jwk jwk = keys.find(kid).orElseThrow(() ->
            new TokenVerificationException(code, "no signing key with kid " + kid + " in the issuer's keys"));
        if (!Jws.keyFits(alg, jwk) || jwk.use() != null && !"sig".equals(jwk.use())) {
            throw new TokenVerificationException(code, "the algorithm " + alg + " does not fit the key " + kid);
        }
        if (!Jws.verify(jwt, jwk.toPublicKey())) {
            throw new TokenVerificationException(code, "the signature is invalid");
        }
        long now = clock.instant().getEpochSecond();
        long skew = clockSkew.toSeconds();
        if (!(claims.get("exp") instanceof Number exp) || exp.longValue() < now - skew) {
            throw new TokenVerificationException(code, "the access token has expired");
        }
        Object nbf = claims.get("nbf");
        if (nbf != null && (!(nbf instanceof Number n) || n.longValue() > now + skew)) {
            throw new TokenVerificationException(code, "the access token is not valid yet");
        }
        List<String> audiences = audiences(claims.get("aud"));
        if (!audiences.contains(resource)) {
            throw new TokenVerificationException(code, "the access token is for another resource");
        }
        if (!(claims.get("sub") instanceof String sub) || sub.isEmpty()) {
            throw new TokenVerificationException(code, "the access token has no sub");
        }
        if ("test".equals(claims.get("token_use"))) {
            throw new TokenVerificationException(code, "test tokens are not accepted by resource servers");
        }

        String jkt = claims.get("cnf") instanceof Map<?, ?> cnf && cnf.get("jkt") instanceof String j && !j.isEmpty() ? j : null;
        if (jkt == null && claims.get("cnf") != null) {
            // Bound to something else, such as a certificate. Nothing here can check that.
            throw new TokenVerificationException(code, "the access token is bound to a key that this verifier cannot check");
        }
        if (jkt != null) {
            bindToProof(token, jkt, dpop);
        } else if (requireDpop) {
            throw new TokenVerificationException(code, "the access token is not DPoP-bound");
        } else if (dpop != null && "dpop".equalsIgnoreCase(dpop.authorizationScheme())) {
            throw new TokenVerificationException(code, "the access token is not DPoP-bound but came with the DPoP scheme");
        }

        @SuppressWarnings("unchecked")
        Map<String, Object> act = claims.get("act") instanceof Map<?, ?> m ? (Map<String, Object>) m : null;
        return new AccessTokenClaims((String) claims.get("iss"), sub, audiences, ((Number) claims.get("exp")).longValue(),
            claims.get("iat") instanceof Number i ? i.longValue() : 0, string(claims, "jti"), string(claims, "scope"),
            string(claims, "client_id"), Boolean.TRUE.equals(claims.get("is_agent")), act, jkt, claims);
    }

    /**
     * Reads {@code Authorization} ({@code Bearer} or {@code DPoP}) and the {@code DPoP} header of a
     * request and verifies them.
     *
     * @param url the full public URL of the request
     */
    public AccessTokenClaims verifyRequest(String method, String url, String authorizationHeader, String dpopHeader) {
        String[] parts = authorizationHeader == null ? new String[0] : authorizationHeader.strip().split("\\s+");
        if (parts.length != 2) {
            throw new TokenVerificationException(TokenVerificationException.INVALID_TOKEN,
                "the Authorization header is missing or malformed");
        }
        String scheme = parts[0].toLowerCase(Locale.ROOT);
        if (!scheme.equals("bearer") && !scheme.equals("dpop")) {
            throw new TokenVerificationException(TokenVerificationException.INVALID_TOKEN,
                "unsupported authorization scheme " + parts[0]);
        }
        return verify(parts[1], IncomingDpop.of(method, url, dpopHeader, parts[0]));
    }

    private void bindToProof(String token, String jkt, IncomingDpop dpop) {
        String code = TokenVerificationException.INVALID_DPOP_PROOF;
        if (dpop == null) {
            throw new TokenVerificationException(code,
                "the access token is DPoP-bound: verify it with the incoming request (method, URL, proof, scheme)");
        }
        if (!"dpop".equalsIgnoreCase(dpop.authorizationScheme())) {
            throw new TokenVerificationException(TokenVerificationException.INVALID_TOKEN,
                "a DPoP-bound access token must come with the DPoP scheme");
        }
        if (dpop.proof() == null || dpop.proof().isEmpty()) {
            throw new TokenVerificationException(code, "a DPoP proof is required for a DPoP-bound token");
        }
        DpopProofVerifier.verify(dpop.proof(), dpop.method(), dpop.url(), token, dpop.nonce(), replay, clock,
            dpopProofMaxAge, jkt);
    }

    static List<String> audiences(Object aud) {
        if (aud instanceof String s) {
            return List.of(s);
        }
        if (aud instanceof List<?> list) {
            return list.stream().filter(String.class::isInstance).map(String.class::cast).toList();
        }
        return List.of();
    }

    private static String string(Map<String, Object> claims, String name) {
        return claims.get(name) instanceof String s ? s : null;
    }

    static String stripSlash(String value) {
        String out = value;
        while (out.endsWith("/")) {
            out = out.substring(0, out.length() - 1);
        }
        return out;
    }

    /** Builds an {@link AccessTokenVerifier}. */
    public static final class Builder {
        private final String resource;
        private String issuer;
        private String customDomain;
        private IssuerKeys keys;
        private Duration clockSkew;
        private boolean requireDpop;
        private DpopReplayCache replay;
        private HttpClient httpClient;
        private Clock clock;
        private Duration dpopProofMaxAge;

        private Builder(String resource) {
            this.resource = resource;
        }

        /** The trusted issuer, for example {@code https://app.lumoauth.dev/orgs/acme-corp/api/v1}. */
        public Builder issuer(String value) {
            this.issuer = value;
            return this;
        }

        /** The organization's custom domain, for example {@code auth.acme.com}: the issuer is then the bare domain. */
        public Builder customDomain(String value) {
            this.customDomain = value;
            return this;
        }

        /** The issuer's keys: a shared cache, or {@link IssuerKeys#fixed} without network use. */
        public Builder keys(IssuerKeys value) {
            this.keys = value;
            return this;
        }

        /** The leeway for {@code exp} and {@code nbf}. Default 60 seconds. */
        public Builder clockSkew(Duration value) {
            this.clockSkew = value;
            return this;
        }

        /** Refuses tokens that are not DPoP-bound. */
        public Builder requireDpop(boolean value) {
            this.requireDpop = value;
            return this;
        }

        /**
         * The age that a DPoP proof may have: how far its {@code iat} may lie in the past. The default is
         * 60 seconds and the most is 300 seconds; a longer time is a {@link LumoAuthConfigException} when
         * the verifier is built. A shorter time leaves less time in which a captured proof could be sent
         * again by another process.
         */
        public Builder dpopProofMaxAge(Duration value) {
            this.dpopProofMaxAge = value;
            return this;
        }

        /** The proof {@code jti} cache; default one in memory per verifier. Share one across replicas. */
        public Builder replayCache(DpopReplayCache value) {
            this.replay = value;
            return this;
        }

        /** The HTTP client for discovery and the key set. */
        public Builder httpClient(HttpClient value) {
            this.httpClient = value;
            return this;
        }

        /** The clock (tests). */
        public Builder clock(Clock value) {
            this.clock = value;
            return this;
        }

        public AccessTokenVerifier build() {
            return new AccessTokenVerifier(this);
        }
    }
}
