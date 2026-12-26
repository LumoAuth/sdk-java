package io.lumoauth.mcp;

import com.fasterxml.jackson.databind.JsonNode;
import io.lumoauth.LumoAgent;
import io.lumoauth.errors.LumoAuthConfigException;
import io.lumoauth.errors.LumoAuthNetworkException;
import io.lumoauth.internal.BoundedBody;
import io.lumoauth.internal.Json;
import io.lumoauth.jose.DpopProofSigner;
import io.lumoauth.model.McpToken;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The credentials of an agent at one secured MCP server, for any HTTP client: the agent's MCP token
 * for the server's resource (an RFC 8693 exchange of the agent's own token), renewed a minute before
 * it expires, presented as {@code Bearer}, or as {@code DPoP} with a proof per request when the token
 * is DPoP-bound. {@link LumoAuthMcpTransport} plugs it into the official MCP Java SDK.
 *
 * <pre>{@code
 * McpAuthorization auth = McpAuthorization.builder(agent).resource("https://mcp.example.com/mcp").build();
 * Map<String, String> headers = auth.headersFor("POST", URI.create("https://mcp.example.com/mcp"));
 * }</pre>
 *
 * <p>On a 401 the transport asks {@link #onUnauthorized}: a {@code use_dpop_nonce} challenge stores the
 * server's {@code DPoP-Nonce}; a challenge with {@code resource_metadata} makes it read the server's
 * protected resource metadata (RFC 9728) once. Without a configured resource it then uses the
 * {@code resource} that the metadata names, but only when that is the address being called (same
 * origin, and a prefix of its path): a server cannot obtain a token for another API this way. The
 * cached token is dropped, so the replayed request carries a new one. Thread-safe.
 */
public final class McpAuthorization {

    /** A token is renewed this long before it expires. */
    public static final Duration RENEW_BEFORE = Duration.ofSeconds(60);
    /** The lifetime assumed for a token whose answer gave none. */
    static final Duration ASSUMED_LIFETIME = Duration.ofMinutes(5);

    private static final Pattern PARAM = Pattern.compile("([A-Za-z_][A-Za-z0-9_-]*)\\s*=\\s*(?:\"([^\"]*)\"|([^\\s,]+))");

    /** Gets an MCP token for a resource. */
    @FunctionalInterface
    public interface TokenFetcher {
        McpToken fetch(String resource, List<String> scopes);
    }

    private final TokenFetcher fetcher;
    private final DpopProofSigner dpop;
    private final HttpClient httpClient;
    private final List<String> scopes;
    private final Clock clock;
    private final String configuredResource;

    private volatile String resource;
    private McpToken token;
    private Instant renewAt = Instant.EPOCH;
    private boolean metadataRead;
    private Map<String, Object> metadata = Map.of();

    private McpAuthorization(Builder b) {
        this.fetcher = b.fetcher;
        this.dpop = b.dpop;
        this.httpClient = b.httpClient != null ? b.httpClient : HttpClient.newBuilder()
            .followRedirects(HttpClient.Redirect.NEVER).connectTimeout(Duration.ofSeconds(10)).build();
        this.scopes = b.scopes == null ? List.of() : List.copyOf(b.scopes);
        this.clock = b.clock == null ? Clock.systemUTC() : b.clock;
        this.configuredResource = b.resource == null || b.resource.isBlank() ? null : b.resource;
        this.resource = configuredResource;
    }

    /**
     * Credentials of {@code agent}. Its DPoP signer, when it has one, binds the MCP tokens and signs
     * the proofs; its HTTP client reads the protected resource metadata.
     */
    public static Builder builder(LumoAgent agent) {
        if (agent == null) {
            throw new LumoAuthConfigException("an agent is required");
        }
        return new Builder((res, scopes) -> agent.mcp().tokenDetailed(res, null, scopes))
            .dpop(agent.dpop())
            .httpClient(agent.client().transport().httpClient());
    }

    /** Credentials from your own token source (another credential, a test). */
    public static Builder builder(TokenFetcher fetcher) {
        if (fetcher == null) {
            throw new LumoAuthConfigException("a token fetcher is required");
        }
        return new Builder(fetcher);
    }

    /** The MCP server's resource: configured, or read from its metadata; null before either. */
    public String resource() {
        return resource;
    }

    /** The protected resource metadata read after a challenge, or empty. */
    public synchronized Map<String, Object> protectedResourceMetadata() {
        return metadata;
    }

    /**
     * The headers for one request: {@code Authorization} and, for a DPoP-bound token, {@code DPoP}.
     * Empty while the resource is not known yet (the first request then draws the server's challenge).
     */
    public Map<String, String> headersFor(String method, URI uri) {
        Map<String, String> out = new LinkedHashMap<>();
        if (resource == null) {
            return out;
        }
        McpToken current = currentToken();
        if (bound(current)) {
            if (dpop == null) {
                throw new LumoAuthConfigException("the MCP token is DPoP-bound but no DPoP signer is configured");
            }
            out.put("Authorization", "DPoP " + current.accessToken());
            out.put("DPoP", dpop.createProof(method, uri.toString(), current.accessToken(), null));
        } else {
            out.put("Authorization", "Bearer " + current.accessToken());
        }
        return out;
    }

    /**
     * Handles a refused request. Returns true when sending it again may succeed (the transport then
     * replays it, with new headers from {@link #headersFor}).
     *
     * @param headers the response headers, any case
     */
    public boolean onUnauthorized(String method, URI uri, int status, Map<String, List<String>> headers) {
        if (status != 401) {
            return false;
        }
        String challenge = header(headers, "WWW-Authenticate");
        String nonce = header(headers, DpopProofSigner.NONCE_HEADER);
        if (dpop != null && nonce != null && !nonce.isBlank()) {
            dpop.setNonce(uri.toString(), nonce);
            if (challenge != null && challenge.toLowerCase(Locale.ROOT).contains(DpopProofSigner.USE_DPOP_NONCE)) {
                return true;
            }
        }
        String metadataUrl = challenge == null ? null : params(challenge).get("resource_metadata");
        synchronized (this) {
            if (metadataUrl != null && !metadataRead) {
                metadataRead = true;
                readMetadata(uri, metadataUrl);
            }
            token = null;
            renewAt = Instant.EPOCH;
        }
        return resource != null;
    }

    /** Drops the cached token; the next request gets a new one. */
    public synchronized void reset() {
        token = null;
        renewAt = Instant.EPOCH;
    }

    // ── Internal ──────────────────────────────────────────────────────

    private synchronized McpToken currentToken() {
        if (token != null && clock.instant().isBefore(renewAt)) {
            return token;
        }
        McpToken fresh = fetcher.fetch(resource, scopes);
        if (fresh == null || fresh.accessToken() == null || fresh.accessToken().isEmpty()) {
            throw new LumoAuthConfigException("no MCP token was issued for " + resource);
        }
        Duration life = fresh.expiresIn() > 0 ? Duration.ofSeconds(fresh.expiresIn()) : ASSUMED_LIFETIME;
        Duration margin = life.compareTo(RENEW_BEFORE.multipliedBy(2)) > 0 ? RENEW_BEFORE : life.dividedBy(2);
        token = fresh;
        renewAt = clock.instant().plus(life).minus(margin);
        return fresh;
    }

    private static boolean bound(McpToken token) {
        return token.tokenType() != null && token.tokenType().equalsIgnoreCase("DPoP");
    }

    private void readMetadata(URI requestUri, String metadataUrl) {
        URI address;
        try {
            address = requestUri.resolve(metadataUrl);
        } catch (IllegalArgumentException e) {
            return;
        }
        if (!sameOrigin(address, requestUri)) {
            return;
        }
        HttpResponse<byte[]> response;
        try {
            Duration limit = Duration.ofSeconds(10);
            response = httpClient.send(HttpRequest.newBuilder(address).timeout(limit)
                .header("Accept", "application/json").GET().build(), BoundedBody.handler(BoundedBody.METADATA_LIMIT, limit));
        } catch (IOException e) {
            if (BoundedBody.tooLarge(e)) {
                return;
            }
            throw new LumoAuthNetworkException("could not read the protected resource metadata at " + address + ": "
                + e.getMessage(), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new LumoAuthNetworkException("reading the protected resource metadata was interrupted", e);
        }
        if (response.statusCode() != 200 || response.body().length > 64 * 1024) {
            return;
        }
        JsonNode node = Json.tryParse(response.body());
        if (node == null || !node.isObject()) {
            return;
        }
        metadata = Json.toMap(node);
        String named = node.path("resource").isTextual() ? node.get("resource").asText() : null;
        if (configuredResource == null && named != null && covers(named, requestUri)) {
            resource = named;
        }
    }

    /** Whether {@code resource} is the address being called: the same origin, and a prefix of its path. */
    static boolean covers(String resource, URI requestUri) {
        URI r;
        try {
            r = URI.create(resource);
        } catch (IllegalArgumentException e) {
            return false;
        }
        if (!sameOrigin(r, requestUri) || r.getRawQuery() != null || r.getRawFragment() != null) {
            return false;
        }
        String rp = r.getRawPath() == null || r.getRawPath().isEmpty() ? "/" : r.getRawPath();
        String up = requestUri.getRawPath() == null || requestUri.getRawPath().isEmpty() ? "/" : requestUri.getRawPath();
        return up.equals(rp) || up.startsWith(rp.endsWith("/") ? rp : rp + "/");
    }

    private static boolean sameOrigin(URI a, URI b) {
        return a.getScheme() != null && a.getHost() != null && b.getHost() != null
            && a.getScheme().equalsIgnoreCase(b.getScheme()) && a.getHost().equalsIgnoreCase(b.getHost())
            && port(a) == port(b);
    }

    private static int port(URI uri) {
        return uri.getPort() != -1 ? uri.getPort() : "https".equalsIgnoreCase(uri.getScheme()) ? 443 : 80;
    }

    /** The parameters of a {@code WWW-Authenticate} value. */
    static Map<String, String> params(String challenge) {
        Map<String, String> out = new LinkedHashMap<>();
        Matcher m = PARAM.matcher(challenge);
        while (m.find()) {
            out.putIfAbsent(m.group(1).toLowerCase(Locale.ROOT), m.group(2) != null ? m.group(2) : m.group(3));
        }
        return out;
    }

    private static String header(Map<String, List<String>> headers, String name) {
        if (headers == null) {
            return null;
        }
        for (Map.Entry<String, List<String>> e : headers.entrySet()) {
            if (e.getKey() != null && e.getKey().equalsIgnoreCase(name) && e.getValue() != null && !e.getValue().isEmpty()) {
                return String.join(", ", e.getValue());
            }
        }
        return null;
    }

    @Override
    public String toString() {
        return "McpAuthorization[resource=" + resource + ", dpop=" + (dpop != null) + "]";
    }

    /** Builds an {@link McpAuthorization}. */
    public static final class Builder {
        private final TokenFetcher fetcher;
        private DpopProofSigner dpop;
        private HttpClient httpClient;
        private List<String> scopes;
        private Clock clock;
        private String resource;

        private Builder(TokenFetcher fetcher) {
            this.fetcher = fetcher;
        }

        /**
         * The MCP server's registered Resource URI, for example {@code https://mcp.example.com/mcp}. Leave
         * it out to take it from the server's protected resource metadata on the first challenge.
         */
        public Builder resource(String value) {
            this.resource = value;
            return this;
        }

        /** Scopes to ask for; empty means the server's scopes that the agent's capabilities cover. */
        public Builder scopes(String... value) {
            this.scopes = value == null ? null : List.of(value);
            return this;
        }

        /** The DPoP signer that bound the tokens. {@link #builder(LumoAgent)} takes the agent's own. */
        public Builder dpop(DpopProofSigner value) {
            this.dpop = value;
            return this;
        }

        /** The HTTP client that reads the protected resource metadata. */
        public Builder httpClient(HttpClient value) {
            this.httpClient = value;
            return this;
        }

        /** The clock (tests). */
        public Builder clock(Clock value) {
            this.clock = value;
            return this;
        }

        public McpAuthorization build() {
            return new McpAuthorization(this);
        }
    }
}
