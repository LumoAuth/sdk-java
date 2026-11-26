package io.lumoauth.aauth;

import io.lumoauth.Routes;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.internal.ApiRequest;
import io.lumoauth.internal.HttpTransport;

import java.net.http.HttpClient;
import java.time.Duration;
import java.time.Instant;

/**
 * Caches an issuer's JWKS for a TTL, so a busy resource server verifies
 * tokens without fetching keys on every request. Thread-safe.
 *
 * <pre>{@code
 * JwksCache keys = new JwksCache("https://app.lumoauth.dev/orgs/acme-corp/api/v1");   // the AAuth issuer
 * JwksCache keys = JwksCache.forCustomDomain("auth.acme.com");                        // or the custom domain
 * AAuthClaims claims = AAuthVerifier.verifyAuthToken(bearer, keys.verifyOptions("https://api.example.com"));
 * }</pre>
 *
 * <p>The AAuth issuer has the platform form on every host. A cache for a custom domain reads the
 * issuer from the organization's AAuth issuer metadata document, once, and fetches the keys from
 * the custom domain. It never takes the domain itself as the issuer.
 */
public final class JwksCache {

    /** Set for a cache that was given the issuer. */
    private final String configuredIssuer;
    /** Set for a cache that was given a custom domain: every fetch goes to that domain. */
    private final HttpTransport domain;
    private final Duration ttl;
    private final HttpClient httpClient;
    private volatile String discoveredIssuer;
    private Jwks keys;
    private Instant expiresAt = Instant.EPOCH;

    /** A cache for one issuer; a null or non-positive TTL means one hour. */
    public JwksCache(String issuer, Duration ttl, HttpClient httpClient) {
        this(issuer, null, ttl, httpClient);
    }

    public JwksCache(String issuer) {
        this(issuer, null, null);
    }

    private JwksCache(String issuer, HttpTransport domain, Duration ttl, HttpClient httpClient) {
        this.configuredIssuer = issuer;
        this.domain = domain;
        this.ttl = ttl == null || ttl.isZero() || ttl.isNegative() ? Duration.ofHours(1) : ttl;
        this.httpClient = httpClient;
    }

    /**
     * A cache for an organization that is reached through its custom domain, such as
     * {@code auth.acme.com}. The issuer comes from the AAuth issuer metadata document of the
     * domain, and the keys come from the domain too.
     *
     * @throws io.lumoauth.errors.LumoAuthConfigException when the value is not a custom domain
     */
    public static JwksCache forCustomDomain(String customDomain) {
        return forCustomDomain(customDomain, null, null);
    }

    /** {@link #forCustomDomain(String)} with a TTL and an HTTP client; null values take the defaults. */
    public static JwksCache forCustomDomain(String customDomain, Duration ttl, HttpClient httpClient) {
        if (customDomain == null || customDomain.isBlank()) {
            throw new io.lumoauth.errors.LumoAuthConfigException("customDomain is required, for example \"auth.acme.com\"");
        }
        HttpTransport transport = new HttpTransport(new HttpTransport.Config(
            null, null, null, null, null, httpClient, false, null, null, customDomain));
        return new JwksCache(null, transport, ttl, httpClient);
    }

    /**
     * The issuer that a token must name in {@code iss}. A cache for a custom domain reads it from
     * the AAuth issuer metadata document on first use and keeps it.
     */
    public String issuer() {
        if (configuredIssuer != null) {
            return configuredIssuer;
        }
        String known = discoveredIssuer;
        if (known == null) {
            known = AAuthVerifier.discoverIssuer(domain);
            discoveredIssuer = known;
        }
        return known;
    }

    /** The cached key set, fetched when absent or stale. */
    public Jwks get() {
        synchronized (this) {
            if (keys != null && Instant.now().isBefore(expiresAt)) {
                return keys;
            }
        }
        Jwks fresh = domain != null ? fetchFromDomain() : AAuthVerifier.fetchIssuerJwks(configuredIssuer, httpClient);
        synchronized (this) {
            keys = fresh;
            expiresAt = Instant.now().plus(ttl);
        }
        return fresh;
    }

    private Jwks fetchFromDomain() {
        Jwks jwks = domain.call(Routes.AAUTH_JWKS, null, ApiRequest.empty().noAuth(), Jwks.class);
        if (jwks == null || jwks.keys().isEmpty()) {
            throw new LumoAuthValidationException("the issuer JWKS contains no keys");
        }
        return jwks;
    }

    /** Drops the cached keys, forcing the next {@link #get} to refetch. Call it when verification fails on an unknown kid. */
    public synchronized void invalidate() {
        keys = null;
        expiresAt = Instant.EPOCH;
    }

    /** Verify options for this issuer that use the cached keys. */
    public VerifyOptions verifyOptions(String resource) {
        return VerifyOptions.of(issuer(), resource).jwks(get()).httpClient(httpClient);
    }
}
