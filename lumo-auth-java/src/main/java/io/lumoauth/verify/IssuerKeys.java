package io.lumoauth.verify;

import com.fasterxml.jackson.databind.JsonNode;
import io.lumoauth.aauth.Jwk;
import io.lumoauth.aauth.Jwks;
import io.lumoauth.errors.LumoAuthConfigException;
import io.lumoauth.errors.LumoAuthException;
import io.lumoauth.internal.ApiRequest;
import io.lumoauth.internal.HttpTransport;
import io.lumoauth.internal.Json;

import java.net.http.HttpClient;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

/**
 * The signing keys of an organization's OAuth issuer, read through its OpenID Connect discovery
 * document ({@code jwks_uri}) and cached. Shared by the access-token, JIT-token and JARM verifiers.
 * Thread-safe.
 *
 * <ul>
 *   <li>On the platform host the issuer is {@code https://app.lumoauth.dev/orgs/acme-corp/api/v1} and
 *       the document is {@code {issuer}/.well-known/openid-configuration}.</li>
 *   <li>On a custom domain the issuer is the bare domain, {@code https://auth.acme.com}, and the
 *       document is {@code {domain}/api/v1/.well-known/openid-configuration}.</li>
 * </ul>
 *
 * Keys are kept for an hour. A {@code kid} that is not in the set causes one refetch (a key rotation),
 * at most every 30 seconds, so a stream of made-up tokens cannot hammer the key endpoint.
 */
public final class IssuerKeys {

    /** How long a key set is kept. */
    public static final Duration TTL = Duration.ofHours(1);
    /** The shortest time between two fetches for an unknown {@code kid}. */
    public static final Duration MISS_REFETCH_INTERVAL = Duration.ofSeconds(30);

    private final String issuer;
    private final String metadataBase;
    private final HttpTransport http;
    private final Jwks fixed;
    private final Clock clock;
    private Jwks keys;
    private Instant fetchedAt = Instant.EPOCH;
    /** When an unknown {@code kid} last caused a fetch. */
    private Instant missFetchedAt = Instant.EPOCH;

    private IssuerKeys(String issuer, String metadataBase, HttpClient httpClient, Jwks fixed, Clock clock) {
        if (issuer == null || issuer.isBlank()) {
            throw new LumoAuthConfigException("an issuer is required to read its signing keys");
        }
        this.issuer = stripSlash(issuer);
        this.metadataBase = metadataBase == null ? metadataBaseOf(this.issuer) : stripSlash(metadataBase);
        this.http = fixed != null ? null : new HttpTransport(new HttpTransport.Config(
            this.metadataBase, null, null, null, null, httpClient, false, null, null));
        this.fixed = fixed;
        this.clock = clock == null ? Clock.systemUTC() : clock;
    }

    /** The keys of {@code issuer}, read through discovery with the default HTTP client. */
    public static IssuerKeys of(String issuer) {
        return new IssuerKeys(issuer, null, null, null, null);
    }

    /** The keys of {@code issuer}, read through discovery with this HTTP client (proxies, custom TLS). */
    public static IssuerKeys of(String issuer, HttpClient httpClient) {
        return new IssuerKeys(issuer, null, httpClient, null, null);
    }

    /** A fixed key set, without any network use (tests, or keys that you distribute yourself). */
    public static IssuerKeys fixed(String issuer, Jwks jwks) {
        if (jwks == null) {
            throw new LumoAuthConfigException("a key set is required");
        }
        return new IssuerKeys(issuer, null, null, jwks, null);
    }

    /**
     * The keys of the organization that a client is configured for: its issuer, with the discovery
     * document on its own host (the custom domain when one is set).
     */
    public static IssuerKeys forClient(io.lumoauth.LumoAuth lumo) {
        return forTransport(lumo.transport());
    }

    /** {@link #forClient} for a transport. SDK-internal. */
    public static IssuerKeys forTransport(HttpTransport transport) {
        return new IssuerKeys(transport.issuer(), transport.baseUrl() + transport.orgPath(""), transport.httpClient(), null, null);
    }

    /** This cache with another clock (tests). */
    IssuerKeys withClock(Clock value) {
        return new IssuerKeys(issuer, metadataBase, http == null ? null : http.httpClient(), fixed, value);
    }

    /** The issuer, without a trailing slash. */
    public String issuer() {
        return issuer;
    }

    /**
     * The address under which the issuer serves its documents: the platform issuer itself, or
     * {@code {domain}/api/v1} for an issuer that is a bare custom domain.
     */
    public static String metadataBaseOf(String issuer) {
        String value = stripSlash(issuer);
        java.net.URI uri;
        try {
            uri = java.net.URI.create(value);
        } catch (IllegalArgumentException e) {
            throw new LumoAuthConfigException("the issuer is not a URL: " + value);
        }
        String path = uri.getRawPath() == null ? "" : uri.getRawPath();
        return path.isEmpty() || path.equals("/") ? value + "/api/v1" : value;
    }

    /** The key with {@code kid}, fetching the set when needed (one throttled refetch on a miss). */
    public Optional<Jwk> find(String kid) {
        if (kid == null || kid.isEmpty()) {
            return Optional.empty();
        }
        if (fixed != null) {
            return fixed.find(kid);
        }
        Jwks current = current(false);
        Optional<Jwk> key = current.find(kid);
        if (key.isPresent()) {
            return key;
        }
        synchronized (this) {
            if (Duration.between(missFetchedAt, clock.instant()).compareTo(MISS_REFETCH_INTERVAL) < 0) {
                return keys == null ? Optional.empty() : keys.find(kid);
            }
            missFetchedAt = clock.instant();
        }
        return current(true).find(kid);
    }

    /** The current key set. */
    public Jwks get() {
        return fixed != null ? fixed : current(false);
    }

    /** Drops the cached keys. */
    public synchronized void clear() {
        keys = null;
        fetchedAt = Instant.EPOCH;
        missFetchedAt = Instant.EPOCH;
    }

    private Jwks current(boolean refetch) {
        synchronized (this) {
            if (!refetch && keys != null && Duration.between(fetchedAt, clock.instant()).compareTo(TTL) < 0) {
                return keys;
            }
        }
        Jwks fresh = fetch();
        synchronized (this) {
            keys = fresh;
            fetchedAt = clock.instant();
        }
        return fresh;
    }

    private Jwks fetch() {
        try {
            JsonNode metadata = http.sendNode("GET", metadataBase + "/.well-known/openid-configuration",
                ApiRequest.empty().noAuth());
            String jwksUri = metadata != null && metadata.path("jwks_uri").isTextual()
                ? metadata.get("jwks_uri").asText() : metadataBase + "/.well-known/jwks.json";
            Jwks jwks = Json.convert(http.sendNode("GET", jwksUri, ApiRequest.empty().noAuth()), Jwks.class, jwksUri);
            if (jwks == null) {
                throw new TokenVerificationException(TokenVerificationException.KEYS_UNAVAILABLE, "the issuer's key set is empty");
            }
            return jwks;
        } catch (TokenVerificationException e) {
            throw e;
        } catch (LumoAuthException e) {
            throw new TokenVerificationException(TokenVerificationException.KEYS_UNAVAILABLE,
                "cannot read the signing keys of " + issuer + ": " + e.getMessage());
        }
    }

    private static String stripSlash(String value) {
        String out = value.strip();
        while (out.endsWith("/")) {
            out = out.substring(0, out.length() - 1);
        }
        return out;
    }

    @Override
    public String toString() {
        return "IssuerKeys[issuer=" + issuer + ", metadataBase=" + metadataBase + "]";
    }
}
