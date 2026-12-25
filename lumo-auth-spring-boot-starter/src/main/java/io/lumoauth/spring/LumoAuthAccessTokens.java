package io.lumoauth.spring;

import io.lumoauth.LumoAuth;
import io.lumoauth.errors.LumoAuthException;
import io.lumoauth.jose.Jws;
import io.lumoauth.verify.AccessTokenClaims;
import io.lumoauth.verify.AccessTokenVerifier;
import io.lumoauth.verify.TokenVerificationException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.CsrfConfigurer;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.core.DefaultOAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthentication;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.security.web.authentication.AnonymousAuthenticationFilter;
import org.springframework.security.web.util.matcher.RequestMatcher;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Accepts LumoAuth access tokens on the routes of a Spring application.
 *
 * <p>Each token is verified in the application, with the organization's public keys: signature, issuer,
 * expiry, the token type {@code at+jwt} and the audience {@code lumoauth.audience}. A token for another
 * audience is refused, also when LumoAuth signed it. A DPoP-bound token needs the {@code DPoP} scheme and
 * a valid proof for the request. UserInfo is never asked whether a token is valid.
 *
 * <p>The starter's own filter chains use this bean. An application with its own chain adds it in one line:
 *
 * <pre>{@code
 * @Bean
 * SecurityFilterChain api(HttpSecurity http, LumoAuthAccessTokens tokens) {
 *     http.authorizeHttpRequests(auth -> auth.anyRequest().authenticated());
 *     tokens.configure(http);
 *     return http.build();
 * }
 * }</pre>
 *
 * <p>The principal of an accepted request is an {@link OAuth2AuthenticatedPrincipal} inside a
 * {@link BearerTokenAuthentication}. Its name is the {@code sub} claim, and its attributes are the verified
 * claims of the token. Its authorities are {@code SCOPE_<scope>} for each scope, {@code ROLE_<slug>} for
 * each value of the {@code roles} claim (see {@link LumoAuthRoles}) and {@code CAPABILITY_<slug>} for each
 * value of the {@code capabilities} claim. The raw token is the credential of the authentication. For a
 * DPoP-bound token the attribute {@code cnf} carries the thumbprint of the key, after the proof was checked.
 *
 * <p>A refused token gets 401 with {@code WWW-Authenticate} and {@code error="invalid_token"}, a missing
 * required scope gets 403 with {@code error="insufficient_scope"}, and a key set that cannot be read gets
 * 503 with {@code temporarily_unavailable}. The answer never says which check failed and never repeats the token.
 */
public class LumoAuthAccessTokens {

    /** The authority prefix of a scope, as Spring Security uses it: {@code hasAuthority("SCOPE_orders:read")}. */
    public static final String SCOPE_AUTHORITY_PREFIX = "SCOPE_";

    private static final Log log = LogFactory.getLog(LumoAuthAccessTokens.class);
    private static final String DPOP_ALGORITHMS = String.join(" ", new TreeSet<>(Jws.ALGORITHMS));

    private final AccessTokenVerifier verifier;
    private final LumoAuthProperties.Security settings;
    private final String publicOrigin;
    private final String resourceMetadata;
    private final List<String> requiredScopes;
    private final LumoAuth lumo;
    private final AtomicBoolean warnedPermissions = new AtomicBoolean();

    /**
     * @param verifier     the verifier for this API's audience
     * @param settings     {@code lumoauth.security.*}
     * @param publicOrigin the address that clients call, or null to use the URL of each request
     * @param lumo         the client, for {@code permissions-as-authorities}; may be null
     */
    public LumoAuthAccessTokens(AccessTokenVerifier verifier, LumoAuthProperties.Security settings, String publicOrigin, LumoAuth lumo) {
        this.verifier = verifier;
        this.settings = settings;
        this.publicOrigin = normalizeOrigin(publicOrigin);
        this.resourceMetadata = resourceMetadataAddress(settings.getResourceMetadataUrl());
        this.requiredScopes = settings.getRequiredScopes().stream().filter(s -> s != null && !s.isBlank()).map(String::strip).toList();
        this.lumo = lumo;
    }

    /** The verifier that judges each token. */
    public AccessTokenVerifier verifier() {
        return verifier;
    }

    /**
     * Adds access token authentication to a filter chain: the filter, the 401 answer for a request with a
     * token header that is not authenticated, the 403 answer, and no CSRF check for a request that
     * carries a token. Call it once for each chain, before {@code http.build()}.
     */
    public void configure(HttpSecurity http) {
        RequestMatcher withToken = requestMatcher();
        http.addFilterBefore(new LumoAuthAccessTokenFilter(this), AnonymousAuthenticationFilter.class);
        http.exceptionHandling(handling -> handling
            .defaultAuthenticationEntryPointFor(authenticationEntryPoint(), withToken)
            .defaultAccessDeniedHandlerFor(accessDeniedHandler(), withToken));
        @SuppressWarnings("unchecked")
        CsrfConfigurer<HttpSecurity> csrf = http.getConfigurer(CsrfConfigurer.class);
        if (csrf != null) {
            // A request that proves itself with a token does not ride on a cookie.
            csrf.ignoringRequestMatchers(withToken);
        }
    }

    /** Matches a request that carries an {@code Authorization} header with the {@code Bearer} or {@code DPoP} scheme. */
    public RequestMatcher requestMatcher() {
        return request -> tokenHeader(request) != null;
    }

    /** Answers 401 with the {@code WWW-Authenticate} challenge of this API. */
    public AuthenticationEntryPoint authenticationEntryPoint() {
        return (request, response, failure) -> {
            String header = tokenHeader(request);
            if (header == null) {
                // RFC 6750 section 3.1: a request without credentials gets the challenge without an error code.
                writeChallenge(response, 401, settings.isRequireDpop() ? "DPoP" : "Bearer", null, null, resourceMetadata);
            } else {
                writeChallenge(response, 401, challengeScheme(header), "invalid_token", null, resourceMetadata);
            }
        };
    }

    /** Answers 403 {@code insufficient_scope} for an authenticated caller that a rule of the application refused. */
    public AccessDeniedHandler accessDeniedHandler() {
        return (request, response, denied) -> {
            String header = tokenHeader(request);
            writeChallenge(response, 403, header == null ? "Bearer" : challengeScheme(header), "insufficient_scope", null, null);
        };
    }

    /**
     * Verifies the token of a request and returns its authentication.
     *
     * @throws Refusal when the token is not accepted; {@link Refusal#write} sends the answer
     */
    public BearerTokenAuthentication authenticate(HttpServletRequest request) throws Refusal {
        Enumeration<String> authorizations = request.getHeaders("Authorization");
        String authorization = authorizations != null && authorizations.hasMoreElements() ? authorizations.nextElement() : null;
        String scheme = challengeScheme(authorization);
        if (authorization == null || authorizations.hasMoreElements()) {
            throw refusal(401, scheme, "invalid_token", null);
        }
        Enumeration<String> proofs = request.getHeaders("DPoP");
        String proof = proofs != null && proofs.hasMoreElements() ? proofs.nextElement() : null;
        if (proof != null && proofs.hasMoreElements()) {
            throw refusal(401, scheme, "invalid_token", null);
        }
        AccessTokenClaims claims;
        try {
            claims = verifier.verifyRequest(request.getMethod(), publicUrl(request), authorization, proof);
        } catch (TokenVerificationException e) {
            if (e.statusCode() == 503) {
                log.warn("The key set of the LumoAuth organization could not be read; no token is accepted meanwhile: " + e.getMessage());
                throw refusal(503, scheme, "temporarily_unavailable", null);
            }
            // The reason goes to the log of this application only, and it never contains the token.
            log.debug("Access token refused: " + e.getMessage());
            throw refusal(401, scheme, "invalid_token", null);
        } catch (LumoAuthException e) {
            log.warn("The access token could not be verified; the request is refused: " + e.getMessage());
            throw refusal(503, scheme, "temporarily_unavailable", null);
        } catch (RuntimeException e) {
            log.debug("Access token refused: " + e.getClass().getSimpleName());
            throw refusal(401, scheme, "invalid_token", null);
        }
        Set<String> granted = Set.copyOf(claims.scopes());
        if (!granted.containsAll(requiredScopes)) {
            throw refusal(403, claims.dpopBound() ? "DPoP" : "Bearer", "insufficient_scope", String.join(" ", requiredScopes));
        }
        String token = authorization.strip().split("\\s+")[1];
        return authentication(claims, token);
    }

    /** The authentication for verified claims: the principal, the token as credential, and the authorities. */
    public BearerTokenAuthentication authentication(AccessTokenClaims claims, String token) {
        OAuth2AuthenticatedPrincipal principal = principal(claims, token);
        Instant issuedAt = claims.issuedAt() > 0 ? Instant.ofEpochSecond(claims.issuedAt()) : null;
        Instant expiresAt = Instant.ofEpochSecond(claims.expiresAt());
        if (issuedAt != null && !issuedAt.isBefore(expiresAt)) {
            issuedAt = null;
        }
        // BearerTokenAuthentication takes only the token type Bearer. A DPoP-bound token is told by the
        // principal's "cnf" attribute, which carries the thumbprint of its key.
        OAuth2AccessToken credentials = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER,
            token, issuedAt, expiresAt, new LinkedHashSet<>(claims.scopes()));
        return new BearerTokenAuthentication(principal, credentials, principal.getAuthorities());
    }

    /** The principal for verified claims. Every attribute and every authority comes from the token's claims. */
    public OAuth2AuthenticatedPrincipal principal(AccessTokenClaims claims, String token) {
        Set<String> names = new LinkedHashSet<>();
        for (String scope : claims.scopes()) {
            names.add(SCOPE_AUTHORITY_PREFIX + scope);
        }
        names.addAll(LumoAuthRoles.toAuthorities(strings(claims.claims().get("roles")), settings.getRoleAuthorityPrefix()));
        for (String capability : strings(claims.claims().get("capabilities"))) {
            names.add(settings.getCapabilityAuthorityPrefix() + capability);
        }
        if (settings.isPermissionsAsAuthorities()) {
            for (String slug : permissions(claims, token)) {
                names.add(settings.getPermissionAuthorityPrefix() + slug);
            }
        }
        Collection<GrantedAuthority> authorities = new ArrayList<>();
        for (String name : names) {
            authorities.add(new SimpleGrantedAuthority(name));
        }
        Map<String, Object> attributes = new LinkedHashMap<>(claims.claims());
        attributes.put("sub", claims.subject());
        return new DefaultOAuth2AuthenticatedPrincipal(claims.subject(), attributes, authorities);
    }

    /**
     * The caller's permission slugs for {@code permissions-as-authorities}. LumoAuth's own API accepts the
     * caller's token only when the token also names that API in {@code aud} and is not bound to a key.
     * In every other case, and when the call fails, the principal gets no permission authorities.
     */
    private List<String> permissions(AccessTokenClaims claims, String token) {
        if (lumo == null || claims.dpopBound() || !claims.audiences().contains(lumo.transport().issuer())) {
            if (warnedPermissions.compareAndSet(false, true)) {
                log.warn("lumoauth.security.permissions-as-authorities adds no authorities for this token: LumoAuth's own API "
                    + "accepts only a token whose aud also names it and that is not DPoP-bound. Check permissions with @lumo.can instead.");
            }
            return List.of();
        }
        try {
            LumoAuth asCaller = LumoAuth.builder().baseUrl(lumo.baseUrl())
                .customDomain(lumo.customDomain().orElse(null)).orgId(lumo.orgId().orElse(null))
                .apiKey(null).accessToken(token)
                .httpClient(lumo.transport().httpClient()).timeout(lumo.transport().timeout()).build();
            return asCaller.permissions().listSlugs();
        } catch (LumoAuthException e) {
            log.warn("The caller's permissions could not be listed; the principal gets no permission authorities: " + e.getMessage());
            return List.of();
        }
    }

    /** The URL that the client called, without the query: the public origin when one is configured. */
    String publicUrl(HttpServletRequest request) {
        return publicOrigin != null ? publicOrigin + request.getRequestURI() : request.getRequestURL().toString();
    }

    /** The single {@code Authorization} header value with the Bearer or DPoP scheme, or null. */
    static String tokenHeader(HttpServletRequest request) {
        String header = request.getHeader("Authorization");
        if (header == null) {
            return null;
        }
        String value = header.stripLeading().toLowerCase(Locale.ROOT);
        return value.startsWith("bearer ") || value.equals("bearer") || value.startsWith("dpop ") || value.equals("dpop") ? header : null;
    }

    /**
     * The scheme of the challenge: {@code DPoP} when the request used it, when this API requires it, or
     * when the presented token says that it is bound to a key. The token is read here without
     * verification, and only to choose the name of the scheme.
     */
    private String challengeScheme(String authorization) {
        if (settings.isRequireDpop()) {
            return "DPoP";
        }
        if (authorization == null) {
            return "Bearer";
        }
        String[] parts = authorization.strip().split("\\s+");
        if (parts[0].equalsIgnoreCase("DPoP")) {
            return "DPoP";
        }
        if (parts.length == 2) {
            try {
                if (Jws.decode(parts[1]).claims().get("cnf") instanceof Map<?, ?> cnf && cnf.get("jkt") instanceof String) {
                    return "DPoP";
                }
            } catch (RuntimeException e) {
                return "Bearer";
            }
        }
        return "Bearer";
    }

    private static List<String> strings(Object value) {
        List<String> out = new ArrayList<>();
        if (value instanceof Collection<?> list) {
            for (Object item : list) {
                if (item instanceof String s && !s.isBlank()) {
                    out.add(s);
                }
            }
        }
        return out;
    }

    private static String normalizeOrigin(String origin) {
        if (origin == null || origin.isBlank()) {
            return null;
        }
        String value = origin.strip();
        while (value.endsWith("/")) {
            value = value.substring(0, value.length() - 1);
        }
        return value;
    }

    private Refusal refusal(int status, String scheme, String error, String scope) {
        return new Refusal(status, scheme, error, scope, status == 401 ? resourceMetadata : null);
    }

    /**
     * The address of the protected resource metadata for the challenge, or null. It must be an absolute
     * {@code https} address ({@code http} for a loopback host) of printable ASCII without a quote or a
     * backslash, because it is written between quotes into a header.
     */
    static String resourceMetadataAddress(String configured) {
        if (configured == null || configured.isBlank()) {
            return null;
        }
        String value = configured.strip();
        java.net.URI uri;
        try {
            uri = java.net.URI.create(value);
        } catch (IllegalArgumentException e) {
            uri = null;
        }
        String host = uri == null ? null : uri.getHost();
        boolean loopback = host != null && (host.equals("localhost") || host.equals("127.0.0.1") || host.equals("[::1]"));
        boolean schemeFits = uri != null && ("https".equalsIgnoreCase(uri.getScheme())
            || ("http".equalsIgnoreCase(uri.getScheme()) && loopback));
        if (!schemeFits || host == null || uri.getRawFragment() != null || uri.getRawUserInfo() != null
            || !value.matches("[\\x21\\x23-\\x5B\\x5D-\\x7E]+")) {
            throw new io.lumoauth.errors.LumoAuthConfigException(
                "lumoauth.security.resource-metadata-url must be an absolute https address without a fragment, "
                    + "for example https://api.example.com/.well-known/oauth-protected-resource");
        }
        return value;
    }

    static void writeChallenge(HttpServletResponse response, int status, String scheme, String error, String scope,
                               String resourceMetadata) throws IOException {
        StringBuilder challenge = new StringBuilder(scheme);
        if (error != null) {
            challenge.append(" error=\"").append(error).append('"');
            if (scope != null && !scope.isEmpty()) {
                challenge.append(", scope=\"").append(scope.replaceAll("[^\\x21\\x23-\\x5B\\x5D-\\x7E ]", "")).append('"');
            }
            if (scheme.equals("DPoP")) {
                challenge.append(", algs=\"").append(DPOP_ALGORITHMS).append('"');
            }
        } else if (scheme.equals("DPoP")) {
            challenge.append(" algs=\"").append(DPOP_ALGORITHMS).append('"');
        }
        if (resourceMetadata != null) {
            // RFC 9728 section 5.1: where a client reads which authorization server protects this API.
            challenge.append(challenge.length() == scheme.length() ? " " : ", ")
                .append("resource_metadata=\"").append(resourceMetadata).append('"');
        }
        response.setStatus(status);
        response.setHeader("WWW-Authenticate", challenge.toString());
        response.setHeader("Cache-Control", "no-store");
        if (status == 503) {
            response.setHeader("Retry-After", "5");
        }
        if (error != null) {
            response.setContentType("application/json");
            response.setCharacterEncoding(StandardCharsets.UTF_8.name());
            response.getWriter().write("{\"error\":\"" + error + "\"}");
        }
    }

    /** A request that is not accepted, and the answer for it. The message never contains the token. */
    public static final class Refusal extends Exception {
        private static final long serialVersionUID = 1L;

        private final int status;
        private final String scheme;
        private final String error;
        private final String scope;
        private final String resourceMetadata;

        Refusal(int status, String scheme, String error, String scope, String resourceMetadata) {
            super(error, null, false, false);
            this.status = status;
            this.scheme = scheme;
            this.error = error;
            this.scope = scope;
            this.resourceMetadata = resourceMetadata;
        }

        /** 401, 403 or 503. */
        public int status() {
            return status;
        }

        /** {@code invalid_token}, {@code insufficient_scope} or {@code temporarily_unavailable}. */
        public String error() {
            return error;
        }

        /** Sends the status, the {@code WWW-Authenticate} header and the JSON body with the error code. */
        public void write(HttpServletResponse response) throws IOException {
            writeChallenge(response, status, scheme, error, scope, resourceMetadata);
        }
    }
}
