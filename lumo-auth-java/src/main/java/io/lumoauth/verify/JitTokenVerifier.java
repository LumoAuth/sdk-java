package io.lumoauth.verify;

import io.lumoauth.aauth.Jwk;
import io.lumoauth.errors.LumoAuthConfigException;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.jose.Jws;

import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Local verification of the JIT token that LumoAuth issues for an approved just-in-time request
 * ({@code POST /orgs/{org}/api/v1/jit/request/{id}/token}), for an API or MCP server that a client
 * sends it to (for example in {@code X-LumoAuth-Jit-Token}). A JIT token is not an access token: its
 * {@code typ} is {@code JWT}, its {@code aud} is the organization slug, and the approval is in
 * {@code permissions.authorization_details}. The rules, the same in every LumoAuth SDK and MCP package:
 *
 * <ol>
 *   <li>A compact JWS: three base64url parts, header and payload JSON objects.</li>
 *   <li>Header {@code typ} is {@code JWT} (any case); {@code at+jwt}, another value or none is refused.</li>
 *   <li>Header {@code alg} is RS256/384/512, PS256/384/512 or ES256/384/512, and {@code kid} is set.</li>
 *   <li>The key with that {@code kid} comes from the organization's key set (discovery); its {@code use}
 *       is {@code sig} or absent, its {@code kty} (and curve) fits the {@code alg}, its {@code alg} (when
 *       set) is the header's; the signature verifies with it.</li>
 *   <li>{@code iss} is the organization's issuer (a trailing {@code /} ignored on both sides).</li>
 *   <li>{@code aud} is the organization slug, or a list that contains it.</li>
 *   <li>{@code jit} is the JSON boolean {@code true}.</li>
 *   <li>{@code exp} is a number and {@code now - skew < exp}; {@code nbf} and {@code iat}, when present,
 *       are numbers no later than {@code now + skew} (skew 60 s).</li>
 *   <li>{@code sub} is a non-empty string; {@code permissions} is an object whose {@code agent_id} is a
 *       non-empty string and whose {@code authorization_details} has at least one object with a string
 *       {@code type}. Those objects are the approval.</li>
 *   <li>With the caller (the verified access token of the same request): the JIT token's {@code sub} is
 *       the caller's {@code sub}, and {@code agent_} + {@code permissions.agent_id} is the caller's agent
 *       ({@code act.sub} of a delegated token, else its {@code sub}); when {@code permissions.act.sub} is
 *       present, it is that agent too.</li>
 *   <li>Required entries are matched as {@link JitToken#missing} says.</li>
 * </ol>
 *
 * The token cannot show a revocation (task completed or suspended, agent suspended): for an action with
 * consequences, also introspect it ({@code lumo.auth().introspect(...)}). Thread-safe.
 */
public final class JitTokenVerifier {

    private static final Set<String> ALGORITHMS = Set.of(
        "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512");
    private static final Pattern PART = Pattern.compile("[A-Za-z0-9_-]+");
    private static final Pattern ORG_IN_ISSUER = Pattern.compile("/orgs/([^/]+)/api/v1/?$");

    private final String issuer;
    private final String orgId;
    private final IssuerKeys keys;
    private final Duration clockSkew;
    private final Clock clock;

    private JitTokenVerifier(Builder b) {
        this.issuer = AccessTokenVerifier.stripSlash(AccessTokenVerifier.trustedIssuer(b.issuer, b.customDomain));
        String slug = b.orgId != null && !b.orgId.isBlank() ? b.orgId : orgIdFromIssuer(issuer);
        if (slug == null) {
            throw new LumoAuthConfigException("the organization slug is required to verify JIT tokens (their aud): set orgId");
        }
        this.orgId = slug;
        this.keys = b.keys != null ? b.keys : IssuerKeys.of(issuer, b.httpClient);
        this.clockSkew = b.clockSkew == null ? Duration.ofSeconds(60) : b.clockSkew;
        this.clock = b.clock == null ? Clock.systemUTC() : b.clock;
    }

    public static Builder builder() {
        return new Builder();
    }

    /** The organization slug of an issuer of the form {@code .../orgs/{slug}/api/v1}, or null. */
    public static String orgIdFromIssuer(String issuer) {
        Matcher m = issuer == null ? null : ORG_IN_ISSUER.matcher(issuer);
        return m != null && m.find() ? URLDecoder.decode(m.group(1), StandardCharsets.UTF_8) : null;
    }

    /** Verifies rules 1 to 9, without a caller. */
    public JitToken verify(String token) {
        return verify(token, null, null, null);
    }

    /** Verifies rules 1 to 10 against the verified access token of the same request. */
    public JitToken verify(String token, AccessTokenClaims caller) {
        return caller == null ? verify(token) : verify(token, caller.subject(), caller.callerAgent(), null);
    }

    /**
     * Verifies the token for an expected caller and, when given, the entries it must approve.
     *
     * @param expectedSubject the caller's {@code sub} (a user ID, or {@code agent_agt_...}), or null to skip rule 10
     * @param expectedAgent   the caller's agent ({@code agt_...} or {@code agent_agt_...}); with a subject, null
     *                        means the subject itself
     * @param requiredDetails entries that the approval must cover, or null
     * @throws TokenVerificationException {@code invalid_jit_token}, {@code jit_token_not_for_caller} or {@code jwks_fetch_failed}
     */
    public JitToken verify(String token, String expectedSubject, String expectedAgent, List<Map<String, Object>> requiredDetails) {
        String code = TokenVerificationException.INVALID_JIT_TOKEN;
        String[] parts = token == null ? new String[0] : token.split("\\.", -1);
        if (parts.length != 3 || !PART.matcher(parts[0]).matches() || !PART.matcher(parts[1]).matches()
            || !PART.matcher(parts[2]).matches()) {
            throw new TokenVerificationException(code, "the JIT token is not a JWT");
        }
        Jws.Decoded jwt;
        try {
            jwt = Jws.decode(token);
        } catch (LumoAuthValidationException e) {
            throw new TokenVerificationException(code, "the JIT token is not a JWT");
        }
        Object typ = jwt.header().get("typ");
        if (!(typ instanceof String t) || !t.equalsIgnoreCase("jwt")) {
            throw new TokenVerificationException(code, "the JIT token's typ must be JWT, got " + typ);
        }
        String alg = jwt.headerString("alg");
        if (alg == null || !ALGORITHMS.contains(alg)) {
            throw new TokenVerificationException(code, "the JIT token's alg " + alg + " is not allowed");
        }
        String kid = jwt.headerString("kid");
        if (kid == null || kid.isEmpty()) {
            throw new TokenVerificationException(code, "the JIT token has no kid");
        }
        Map<String, Object> claims = jwt.claims();
        if (!(claims.get("iss") instanceof String iss) || !AccessTokenVerifier.stripSlash(iss).equals(issuer)) {
            throw new TokenVerificationException(code, "the JIT token comes from another issuer");
        }
        Jwk jwk;
        try {
            jwk = keys.find(kid).orElse(null);
        } catch (TokenVerificationException e) {
            throw new TokenVerificationException(TokenVerificationException.KEYS_UNAVAILABLE,
                "cannot read the organization's signing keys: " + e.getMessage());
        }
        if (jwk == null) {
            throw new TokenVerificationException(code, "no signing key with kid " + kid + " in the organization's keys");
        }
        if (jwk.use() != null && !"sig".equals(jwk.use())) {
            throw new TokenVerificationException(code, "the signing key is not a signature key");
        }
        if (jwk.alg() != null && !jwk.alg().isEmpty() && !jwk.alg().equals(alg)) {
            throw new TokenVerificationException(code, "the signing key is for alg " + jwk.alg());
        }
        if (!Jws.keyFits(alg, jwk)) {
            throw new TokenVerificationException(code, "the signing key does not fit alg " + alg);
        }
        java.security.PublicKey key;
        try {
            key = jwk.toPublicKey();
        } catch (LumoAuthValidationException e) {
            throw new TokenVerificationException(code, "the signing key cannot be read");
        }
        if (!Jws.verify(jwt, key)) {
            throw new TokenVerificationException(code, "the JIT token signature is invalid");
        }
        if (!AccessTokenVerifier.audiences(claims.get("aud")).contains(orgId)) {
            throw new TokenVerificationException(code, "the JIT token is for another organization");
        }
        if (!Boolean.TRUE.equals(claims.get("jit"))) {
            throw new TokenVerificationException(code, "the token is not a JIT token (jit is not true)");
        }
        long now = clock.instant().getEpochSecond();
        long skew = clockSkew.toSeconds();
        if (!(claims.get("exp") instanceof Number exp) || now - skew >= exp.longValue()) {
            throw new TokenVerificationException(code, "the JIT token has expired");
        }
        for (String name : List.of("nbf", "iat")) {
            Object value = claims.get(name);
            if (value != null && (!(value instanceof Number n) || n.longValue() > now + skew)) {
                throw new TokenVerificationException(code, "the JIT token is not valid yet (" + name + ")");
            }
        }
        if (!(claims.get("sub") instanceof String sub) || sub.isEmpty()) {
            throw new TokenVerificationException(code, "the JIT token has no sub");
        }
        if (!(claims.get("permissions") instanceof Map<?, ?> permissions)) {
            throw new TokenVerificationException(code, "the JIT token has no permissions");
        }
        if (!(permissions.get("agent_id") instanceof String agentId) || agentId.isEmpty()) {
            throw new TokenVerificationException(code, "the JIT token names no agent");
        }
        List<Map<String, Object>> details = new ArrayList<>();
        if (permissions.get("authorization_details") instanceof List<?> list) {
            for (Object item : list) {
                if (item instanceof Map<?, ?> map && map.get("type") instanceof String) {
                    @SuppressWarnings("unchecked")
                    Map<String, Object> entry = (Map<String, Object>) map;
                    details.add(entry);
                }
            }
        }
        if (details.isEmpty()) {
            throw new TokenVerificationException(code, "the JIT token approves nothing (no authorization_details)");
        }

        if (expectedSubject != null) {
            String agent = expectedAgent == null || expectedAgent.isEmpty() ? expectedSubject
                : expectedAgent.startsWith("agent_") ? expectedAgent : "agent_" + expectedAgent;
            Object delegated = permissions.get("act") instanceof Map<?, ?> act ? act.get("sub") : null;
            if (!sub.equals(expectedSubject) || !("agent_" + agentId).equals(agent)
                || delegated != null && !delegated.equals(agent)) {
                throw new TokenVerificationException(TokenVerificationException.JIT_TOKEN_NOT_FOR_CALLER,
                    "the JIT token was issued to another caller");
            }
        }

        JitToken jit = new JitToken(details, sub, agentId,
            permissions.get("task_id") instanceof String t2 ? t2 : null,
            permissions.get("jit_request_id") instanceof String r ? r : null,
            ((Number) claims.get("exp")).longValue(), claims);
        if (requiredDetails != null && !jit.covers(requiredDetails)) {
            throw new TokenVerificationException(code, "the JIT token does not approve " + jit.missing(requiredDetails));
        }
        return jit;
    }

    public String issuer() {
        return issuer;
    }

    public String orgId() {
        return orgId;
    }

    /** Builds a {@link JitTokenVerifier}. */
    public static final class Builder {
        private String issuer;
        private String customDomain;
        private String orgId;
        private IssuerKeys keys;
        private Duration clockSkew;
        private HttpClient httpClient;
        private Clock clock;

        private Builder() {
        }

        /** The organization's issuer, for example {@code https://app.lumoauth.dev/orgs/acme-corp/api/v1}. */
        public Builder issuer(String value) {
            this.issuer = value;
            return this;
        }

        /** The organization's custom domain; the issuer is then the bare domain, and {@link #orgId} is required. */
        public Builder customDomain(String value) {
            this.customDomain = value;
            return this;
        }

        /** The organization slug: the JIT token's {@code aud}. Read from a platform issuer when not set. */
        public Builder orgId(String value) {
            this.orgId = value;
            return this;
        }

        /** The organization's keys (share the cache of your {@link AccessTokenVerifier}). */
        public Builder keys(IssuerKeys value) {
            this.keys = value;
            return this;
        }

        /** The leeway for {@code exp}, {@code nbf} and {@code iat}. Default 60 seconds. */
        public Builder clockSkew(Duration value) {
            this.clockSkew = value;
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

        public JitTokenVerifier build() {
            return new JitTokenVerifier(this);
        }
    }
}
