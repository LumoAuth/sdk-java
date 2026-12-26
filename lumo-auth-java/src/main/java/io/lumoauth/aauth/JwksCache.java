package io.lumoauth.aauth;

import io.lumoauth.Routes;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.internal.ApiRequest;
import io.lumoauth.internal.HttpTransport;
import io.lumoauth.internal.KeySetCache;

import java.net.http.HttpClient;
import java.time.Clock;
import java.time.Duration;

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
 *
 * <p>Keys are kept for the TTL, at most ten minutes. When the issuer cannot be reached, the known keys
 * stay in use until one hour after the last successful fetch. A failed fetch is not repeated for 30
 * seconds, and concurrent callers share one fetch.
 */
public final class JwksCache {

    /** Set for a cache that was given the issuer. */
    private final String configuredIssuer;
    /** Set for a cache that was given a custom domain: every fetch goes to that domain. */
    private final HttpTransport domain;
    private final HttpClient httpClient;
    private final KeySetCache cache;
    private volatile String discoveredIssuer;

    /** A cache for one issuer; a null, a non-positive or a longer TTL means ten minutes. */
    public JwksCache(String issuer, Duration ttl, HttpClient httpClient) {
        this(issuer, null, ttl, httpClient, null);
    }

    public JwksCache(String issuer) {
        this(issuer, null, null);
    }

    JwksCache(String issuer, HttpTransport domain, Duration ttl, HttpClient httpClient, Clock clock) {
        this.configuredIssuer = issuer;
        this.domain = domain;
        this.httpClient = httpClient;
        this.cache = new KeySetCache(this::fetch, ttl, clock);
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
        return new JwksCache(null, transport, ttl, httpClient, null);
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
        return cache.get();
    }

    private Jwks fetch() {
        return domain != null ? fetchFromDomain() : AAuthVerifier.fetchIssuerJwks(configuredIssuer, httpClient);
    }

    private Jwks fetchFromDomain() {
        Jwks jwks = domain.call(Routes.AAUTH_JWKS, null, ApiRequest.empty().noAuth().metadata(), Jwks.class);
        if (jwks == null || jwks.keys().isEmpty()) {
            throw new LumoAuthValidationException("the issuer JWKS contains no keys");
        }
        return jwks;
    }

    /**
     * Makes the next {@link #get} fetch the keys again. Call it when verification fails on an unknown kid. It
     * causes at most one fetch every 30 seconds, and the known keys stay in use when that fetch fails.
     */
    public void invalidate() {
        cache.invalidate();
    }

    /** Verify options for this issuer that use the cached keys. */
    public VerifyOptions verifyOptions(String resource) {
        return VerifyOptions.of(issuer(), resource).jwks(get()).httpClient(httpClient);
    }
}
