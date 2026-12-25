package io.lumoauth.verify;

import io.lumoauth.aauth.Jwk;
import io.lumoauth.errors.LumoAuthConfigException;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.jose.Jws;

import java.net.http.HttpClient;
import java.time.Clock;
import java.util.Map;

/**
 * Verifies a transaction token in an internal service (draft-ietf-oauth-transaction-tokens). The
 * entry service of a call chain gets the token with {@code lumo.auth().requestTransactionToken(...)}
 * and passes it on, usually in the {@code Txn-Token} header.
 *
 * <pre>{@code
 * TransactionTokenVerifier verifier = TransactionTokenVerifier.builder()
 *     .issuer("https://app.lumoauth.dev/orgs/acme-corp/api/v1")     // or .customDomain("auth.acme.com")
 *     .build();
 * TransactionTokenClaims claims = verifier.verify(request.getHeader("Txn-Token"));
 * claims.subject(); claims.purpose(); claims.scopes(); claims.requestingWorkload();
 * }</pre>
 *
 * The verifier checks, with no option to skip a step: the {@code typ} header {@code txn_token+jwt},
 * an asymmetric algorithm, the signature against the organization's keys, the issuer, the audience
 * (the issuer followed by {@code /txn}, as one string), and {@code exp}, {@code iat} and {@code nbf}
 * with 60 seconds of leeway. An access token is not a transaction token: it is refused here, and
 * {@link AccessTokenVerifier} refuses a transaction token.
 *
 * <p>Thread-safe; keep one per service: it holds the key cache.
 */
public final class TransactionTokenVerifier {

    /** The {@code typ} header of a transaction token. */
    public static final String TYP = "txn_token+jwt";
    /** The audience of a transaction token is the issuer followed by this suffix. */
    public static final String AUDIENCE_SUFFIX = "/txn";

    private static final long LEEWAY_SECONDS = 60;

    private final String issuer;
    private final String audience;
    private final IssuerKeys keys;
    private final Clock clock;

    private TransactionTokenVerifier(Builder b) {
        this.issuer = AccessTokenVerifier.trustedIssuer(b.issuer, b.customDomain);
        this.audience = issuer + AUDIENCE_SUFFIX;
        this.keys = b.keys != null ? b.keys : IssuerKeys.of(issuer, b.httpClient);
        this.clock = b.clock == null ? Clock.systemUTC() : b.clock;
    }

    public static Builder builder() {
        return new Builder();
    }

    /** The issuer whose transaction tokens this verifier accepts. */
    public String issuer() {
        return issuer;
    }

    /**
     * Verifies a transaction token and returns its claims.
     *
     * @throws TokenVerificationException {@code invalid_token}, or {@code jwks_fetch_failed} when the
     *                                    organization's keys cannot be read. No claims are returned then.
     */
    public TransactionTokenClaims verify(String token) {
        String code = TokenVerificationException.INVALID_TOKEN;
        if (token == null || token.isEmpty()) {
            throw new TokenVerificationException(code, "the transaction token is missing");
        }
        Jws.Decoded jwt;
        try {
            jwt = Jws.decode(token);
        } catch (LumoAuthValidationException e) {
            throw new TokenVerificationException(code, "the transaction token is not a JWT");
        }
        if (!TYP.equals(jwt.headerString("typ"))) {
            throw new TokenVerificationException(code, "unexpected token type: expected " + TYP);
        }
        String alg = jwt.headerString("alg");
        String kid = jwt.headerString("kid");
        if (alg == null || alg.isEmpty() || kid == null || kid.isEmpty()) {
            throw new TokenVerificationException(code, "the JOSE header has no alg or kid");
        }
        if (!Jws.ALGORITHMS.contains(alg)) {
            throw new TokenVerificationException(code, "the algorithm " + alg + " is not allowed");
        }
        Jwk jwk = keys.find(kid).orElseThrow(() ->
            new TokenVerificationException(code, "no signing key with kid " + kid + " in the issuer's keys"));
        if (!Jws.keyFits(alg, jwk) || jwk.use() != null && !"sig".equals(jwk.use())) {
            throw new TokenVerificationException(code, "the algorithm " + alg + " does not fit the key " + kid);
        }
        if (!Jws.verify(jwt, jwk.toPublicKey())) {
            throw new TokenVerificationException(code, "the signature is invalid");
        }
        Map<String, Object> claims = jwt.claims();
        if (!issuer.equals(claims.get("iss"))) {
            throw new TokenVerificationException(code, "the token comes from an untrusted issuer");
        }
        // The server signs one string: a list of audiences is refused.
        if (!(claims.get("aud") instanceof String aud) || !audience.equals(aud)) {
            throw new TokenVerificationException(code, "the token is not a transaction token of this issuer");
        }
        long now = clock.instant().getEpochSecond();
        if (!(claims.get("exp") instanceof Number exp) || exp.longValue() < now - LEEWAY_SECONDS) {
            throw new TokenVerificationException(code, "the transaction token has expired");
        }
        Object iat = claims.get("iat");
        if (iat != null && (!(iat instanceof Number n) || n.longValue() > now + LEEWAY_SECONDS)) {
            throw new TokenVerificationException(code, "the transaction token was issued in the future");
        }
        Object nbf = claims.get("nbf");
        if (nbf != null && (!(nbf instanceof Number n) || n.longValue() > now + LEEWAY_SECONDS)) {
            throw new TokenVerificationException(code, "the transaction token is not valid yet");
        }
        Map<?, ?> azd = claims.get("azd") instanceof Map<?, ?> m ? m : Map.of();
        Map<?, ?> context = claims.get("req_ctx") instanceof Map<?, ?> m ? m : Map.of();
        return new TransactionTokenClaims(string(claims.get("txn")), string(claims.get("sub")), string(claims.get("purp")),
            string(azd.get("scope")), string(context.get("req_wl")), string(context.get("req_ip")),
            iat instanceof Number n ? n.longValue() : 0, ((Number) claims.get("exp")).longValue(), claims);
    }

    private static String string(Object value) {
        return value instanceof String s && !s.isEmpty() ? s : null;
    }

    /** Builds a {@link TransactionTokenVerifier}. */
    public static final class Builder {
        private String issuer;
        private String customDomain;
        private IssuerKeys keys;
        private HttpClient httpClient;
        private Clock clock;

        private Builder() {
        }

        /** The organization's issuer: {@code https://app.lumoauth.dev/orgs/<organization>/api/v1}. */
        public Builder issuer(String value) {
            this.issuer = value;
            return this;
        }

        /** The organization's custom domain, in place of {@link #issuer}. */
        public Builder customDomain(String value) {
            this.customDomain = value;
            return this;
        }

        /** The keys of the issuer. Default: the issuer's key set, read from its discovery document and cached. */
        public Builder keys(IssuerKeys value) {
            this.keys = value;
            return this;
        }

        public Builder httpClient(HttpClient value) {
            this.httpClient = value;
            return this;
        }

        public Builder clock(Clock value) {
            this.clock = value;
            return this;
        }

        public TransactionTokenVerifier build() {
            if ((issuer == null || issuer.isBlank()) && (customDomain == null || customDomain.isBlank())) {
                throw new LumoAuthConfigException("the issuer of the organization (or its custom domain) is required");
            }
            return new TransactionTokenVerifier(this);
        }
    }
}
