package io.lumoauth.internal;

import com.fasterxml.jackson.databind.JsonNode;
import io.lumoauth.Routes;
import io.lumoauth.TokenProvider;
import io.lumoauth.TraceContext;
import io.lumoauth.Version;
import io.lumoauth.errors.LumoAuthApiException;
import io.lumoauth.errors.LumoAuthConfigException;
import io.lumoauth.errors.LumoAuthNetworkException;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.jose.DpopProofSigner;

import java.io.IOException;
import java.net.Socket;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.KeyManagementException;
import java.security.NoSuchAlgorithmException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedTrustManager;

/**
 * The transport shared by every resource namespace. It
 * <ul>
 *   <li>injects credentials: a {@link TokenProvider} yields a bearer token
 *       ({@code Authorization: Bearer ...}), an API key is sent as {@code X-API-Key}.
 *       The two are never sent together, since the server rejects ambiguous credentials;</li>
 *   <li>maps error statuses onto the exception taxonomy, reading
 *       {@code error / code / error_description / message} out of JSON bodies;</li>
 *   <li>wraps transport failures in {@link LumoAuthNetworkException};</li>
 *   <li>decodes successful JSON responses;</li>
 *   <li>adds the W3C {@code traceparent} header to every request to LumoAuth (see {@link TraceContext});</li>
 *   <li>decides how a route becomes a URL. On the platform host an organization's routes start
 *       with {@code /orgs/{orgId}}. On the organization's custom domain they do not: see
 *       {@link #customDomainPath}. {@link #resolve}, {@link #orgPath}, {@link #issuer} and the
 *       request methods all follow that one rule.</li>
 * </ul>
 * Internal: obtain one through {@code LumoAuth.transport()}.
 */
public final class HttpTransport {

    public static final Duration DEFAULT_TIMEOUT = Duration.ofSeconds(30);

    /**
     * Everything a transport needs; {@code null} fields take their defaults. A {@code customDomain}
     * that is set wins over {@code baseUrl}: the base URL is then not used for any request. With a
     * {@code dpop} signer the bearer token of {@code tokenProvider} is treated as DPoP-bound.
     */
    public record Config(
        String baseUrl,
        String orgId,
        String apiKey,
        TokenProvider tokenProvider,
        Duration timeout,
        HttpClient httpClient,
        boolean skipCertValidation,
        Map<String, String> headers,
        String userAgent,
        String customDomain,
        DpopProofSigner dpop,
        Supplier<String> traceparentProvider
    ) {
        /** A configuration without a function for the {@code traceparent} header. */
        public Config(String baseUrl, String orgId, String apiKey, TokenProvider tokenProvider, Duration timeout,
                      HttpClient httpClient, boolean skipCertValidation, Map<String, String> headers, String userAgent,
                      String customDomain, DpopProofSigner dpop) {
            this(baseUrl, orgId, apiKey, tokenProvider, timeout, httpClient, skipCertValidation, headers, userAgent,
                customDomain, dpop, null);
        }

        /** A configuration without a DPoP signer. */
        public Config(String baseUrl, String orgId, String apiKey, TokenProvider tokenProvider, Duration timeout,
                      HttpClient httpClient, boolean skipCertValidation, Map<String, String> headers, String userAgent,
                      String customDomain) {
            this(baseUrl, orgId, apiKey, tokenProvider, timeout, httpClient, skipCertValidation, headers, userAgent,
                customDomain, null, null);
        }

        /** A configuration without a custom domain. */
        public Config(String baseUrl, String orgId, String apiKey, TokenProvider tokenProvider, Duration timeout,
                      HttpClient httpClient, boolean skipCertValidation, Map<String, String> headers, String userAgent) {
            this(baseUrl, orgId, apiKey, tokenProvider, timeout, httpClient, skipCertValidation, headers, userAgent, null, null, null);
        }

        /**
         * The settings without a credential: the API key and the token provider show only as present
         * or absent, and the extra headers show only their names.
         */
        @Override
        public String toString() {
            return "Config[baseUrl=" + baseUrl + ", customDomain=" + customDomain + ", orgId=" + orgId
                + ", apiKey=" + io.lumoauth.model.Models.secret(apiKey)
                + ", tokenProvider=" + io.lumoauth.model.Models.secret(tokenProvider)
                + ", timeout=" + timeout + ", skipCertValidation=" + skipCertValidation
                + ", headers=" + io.lumoauth.model.Models.names(headers) + ", userAgent=" + userAgent
                + ", dpop=" + io.lumoauth.model.Models.secret(dpop)
                + ", traceparentProvider=" + (traceparentProvider == null ? "absent" : "present") + "]";
        }
    }

    /** The path segment that names the organization on the platform host. A custom domain has none. */
    private static final String ORG_SEGMENT = "/orgs/{orgId}";

    private static final String CUSTOM_DOMAIN_HINT =
        "give a host name or an https:// origin without a path, for example \"auth.acme.com\"";

    private final String baseUrl;
    private final String customDomain;
    private final String orgId;
    private final String apiKey;
    private final TokenProvider tokenProvider;
    private final Duration timeout;
    private final HttpClient httpClient;
    private final Map<String, String> headers;
    private final String userAgent;
    private final DpopProofSigner dpop;
    private final Supplier<String> traceparentProvider;
    /** The HTTP client's twin that follows no redirect; built for the first request that needs it. */
    private volatile HttpClient noRedirectClient;

    public HttpTransport(Config cfg) {
        this.customDomain = normalizeCustomDomain(cfg.customDomain());
        if (customDomain != null) {
            this.baseUrl = customDomain;
        } else {
            if (cfg.baseUrl() == null || cfg.baseUrl().isBlank()) {
                throw new LumoAuthConfigException("a base URL is required");
            }
            this.baseUrl = stripTrailingSlash(cfg.baseUrl());
        }
        this.orgId = emptyToNull(cfg.orgId());
        this.apiKey = Credentials.check("the API key", emptyToNull(cfg.apiKey()));
        this.tokenProvider = cfg.tokenProvider();
        this.timeout = cfg.timeout() == null || cfg.timeout().isZero() || cfg.timeout().isNegative()
            ? DEFAULT_TIMEOUT : cfg.timeout();
        this.headers = cfg.headers() == null ? Map.of() : Map.copyOf(cfg.headers());
        this.headers.forEach((name, value) -> {
            if (isCredentialHeader(name)) {
                Credentials.check("the " + name + " header", value);
            }
        });
        this.userAgent = cfg.userAgent() == null || cfg.userAgent().isBlank() ? Version.userAgent() : cfg.userAgent();
        this.httpClient = cfg.httpClient() != null ? cfg.httpClient() : buildClient(this.timeout, cfg.skipCertValidation());
        this.dpop = cfg.dpop();
        this.traceparentProvider = cfg.traceparentProvider();
    }

    private static HttpClient buildClient(Duration timeout, boolean skipCertValidation) {
        HttpClient.Builder builder = HttpClient.newBuilder()
            .connectTimeout(timeout)
            .followRedirects(HttpClient.Redirect.NEVER);
        if (skipCertValidation) {
            // Local development only. It applies to this client alone.
            builder.sslContext(trustAllContext());
        }
        return builder.build();
    }

    private static SSLContext trustAllContext() {
        try {
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(null, new TrustManager[] {new TrustAll()}, null);
            return context;
        } catch (NoSuchAlgorithmException | KeyManagementException e) {
            throw new LumoAuthConfigException("could not build an insecure TLS context: " + e.getMessage());
        }
    }

    /**
     * Accepts every certificate for every host. The JDK leaves the host name check to an extended trust
     * manager, so the check is off for the client that has this one, and for no other client.
     */
    private static final class TrustAll extends X509ExtendedTrustManager {
        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) {
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) {
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket) {
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket) {
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine) {
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine) {
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    }

    // ── Accessors ─────────────────────────────────────────────────────

    /** The address that every request goes to: the custom domain when one is set, else the base URL. */
    public String baseUrl() {
        return baseUrl;
    }

    /** The organization's custom domain as {@code https://host[:port]}, or empty when none is set. */
    public Optional<String> customDomain() {
        return Optional.ofNullable(customDomain);
    }

    /**
     * The organization's OAuth and OpenID Connect issuer: the value that its tokens name in
     * {@code iss}. On the platform host it is {@code {baseUrl}/orgs/{orgId}/api/v1}. On a custom
     * domain it is the bare domain. The AAuth issuer is not this value on a custom domain: it keeps
     * the platform form, and the AAuth classes read it from the issuer metadata document.
     */
    public String issuer() {
        return customDomain != null ? customDomain : baseUrl + orgPath("");
    }

    public Optional<String> orgId() {
        return Optional.ofNullable(orgId);
    }

    public Optional<String> apiKey() {
        return Optional.ofNullable(apiKey);
    }

    public HttpClient httpClient() {
        return httpClient;
    }

    public Duration timeout() {
        return timeout;
    }

    /** The function that the caller set for the {@code traceparent} header, or empty. */
    public Optional<Supplier<String>> traceparentProvider() {
        return Optional.ofNullable(traceparentProvider);
    }

    /** The DPoP signer of this transport, or empty. With one, bearer tokens travel as DPoP-bound tokens. */
    public Optional<DpopProofSigner> dpop() {
        return Optional.ofNullable(dpop);
    }

    /**
     * The current access token from the provider, or empty when there is none. The credential of an
     * agent with an API key is not an access token: this method never returns it.
     *
     * @throws LumoAuthConfigException the client's credential is an agent API key
     */
    public Optional<String> bearerToken() {
        Optional<String> token = credentialToken();
        if (token.isPresent() && token.get().startsWith("agk_")) {
            throw new LumoAuthConfigException("this client authenticates with an agent API key and has no access token. "
                + "The key works for the Ask API, capabilities, budget, approvals, receipts, usage reports and the JIT "
                + "routes. A call that needs the agent's access token needs a client secret, a private key or an enrollment");
        }
        return token;
    }

    /** The value that authenticates this client at LumoAuth's own origin. It stays inside the transport. */
    private Optional<String> credentialToken() {
        if (tokenProvider == null) {
            return Optional.empty();
        }
        String token = tokenProvider.token();
        if (token != null && token.isBlank()) {
            throw new LumoAuthConfigException("the token provider returned an empty access token. "
                + "Return null when there is no token for this request");
        }
        return Optional.ofNullable(Credentials.check("the access token", token));
    }

    // ── Route resolution ──────────────────────────────────────────────

    /**
     * Resolves a route name plus params to a concrete method and path, filling {orgId} from the
     * client. On a custom domain the path has no {@code /orgs/{orgId}} segment and needs no org ID.
     */
    public Routes.Route resolve(String routeName, Map<String, String> params) {
        Routes.Route route = Routes.get(routeName);
        String template = templateOf(route);
        Map<String, String> filled = new LinkedHashMap<>();
        if (params != null) {
            filled.putAll(params);
        }
        if (template.contains("{orgId}") && isBlank(filled.get("orgId"))) {
            if (orgId == null) {
                throw new LumoAuthConfigException(
                    "org ID is required for \"" + routeName + "\" - pass orgId to the builder or set LUMOAUTH_ORG_ID");
            }
            filled.put("orgId", orgId);
        }
        return new Routes.Route(route.method(), fillPath(template, filled));
    }

    /** The path template of a route on this transport's address. */
    private String templateOf(Routes.Route route) {
        return customDomain != null ? customDomainPath(route.path()) : route.path();
    }

    /**
     * Fills a path template. A value of {@code .} or {@code ..} is refused: an address is normalized on
     * its way, encoded or not, and the request would then reach another route.
     */
    private static String fillPath(String template, Map<String, String> params) {
        params.forEach((name, value) -> {
            if (value != null && (value.equals(".") || value.equals("..")) && template.contains("{" + name + "}")) {
                throw new LumoAuthValidationException("the path parameter \"" + name + "\" must not be \".\" or \"..\"");
            }
        });
        return Routes.buildPath(template, params);
    }

    /**
     * The name of a route in an error message: its template with the organization filled in. The other
     * parameters stay out, because some of them (an approval token) are secrets.
     */
    private String labelOf(String routeName) {
        String template = templateOf(Routes.get(routeName));
        return baseUrl + (orgId == null ? template : template.replace("{orgId}", orgId));
    }

    /**
     * Prefixes a path with the org-scoped API base: {@code /orgs/{orgId}/api/v1} on the platform
     * host, {@code /api/v1} on a custom domain, where no org ID is needed.
     */
    public String orgPath(String path) {
        if (customDomain != null) {
            return customDomainPath(Routes.ORG_SCOPED_PREFIX) + path;
        }
        if (orgId == null) {
            throw new LumoAuthConfigException(
                "org ID is required for this call - pass orgId to the builder or set LUMOAUTH_ORG_ID");
        }
        return fillPath(Routes.ORG_SCOPED_PREFIX, Map.of("orgId", orgId)) + path;
    }

    // ── Custom domains ────────────────────────────────────────────────

    /**
     * The custom-domain form of a path template: the template without its leading
     * {@code /orgs/{orgId}} segment. A template without that segment is returned unchanged.
     * This is the one rule for addresses on a custom domain.
     */
    public static String customDomainPath(String template) {
        if (template.equals(ORG_SEGMENT)) {
            return "";
        }
        return template.startsWith(ORG_SEGMENT + "/") ? template.substring(ORG_SEGMENT.length()) : template;
    }

    /**
     * Checks a custom domain and gives it one form: {@code https://<lower-case host>[:port]}
     * without a trailing slash. The value is a host name or an {@code https://} origin.
     * {@code http://} is accepted only for {@code localhost}, {@code 127.0.0.1} and {@code [::1]}.
     *
     * @return the normalized origin, or null for a null or blank value, which means "not set"
     * @throws LumoAuthConfigException for a value with a path, a query, a fragment or credentials,
     *                                 and for any other value that is not such an origin
     */
    public static String normalizeCustomDomain(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        String text = value.strip();
        if (!text.contains("://")) {
            text = "https://" + text;
        }
        URI uri;
        try {
            uri = new URI(text);
        } catch (java.net.URISyntaxException e) {
            throw new LumoAuthConfigException("customDomain is not a valid address: " + CUSTOM_DOMAIN_HINT);
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        String host = uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.ROOT);
        if (host.isEmpty() || !(scheme.equals("https") || scheme.equals("http"))) {
            throw new LumoAuthConfigException("customDomain is not a valid address: " + CUSTOM_DOMAIN_HINT);
        }
        if (uri.getRawUserInfo() != null) {
            throw new LumoAuthConfigException("customDomain must not carry credentials: " + CUSTOM_DOMAIN_HINT);
        }
        String path = uri.getRawPath() == null ? "" : uri.getRawPath();
        if (!path.isEmpty() && !path.equals("/") || uri.getRawQuery() != null || uri.getRawFragment() != null) {
            throw new LumoAuthConfigException(
                "customDomain must not carry a path, a query or a fragment: " + CUSTOM_DOMAIN_HINT
                    + ". On a custom domain no path has an /orgs/... segment");
        }
        if (scheme.equals("http") && !List.of("localhost", "127.0.0.1", "[::1]").contains(host)) {
            throw new LumoAuthConfigException(
                "customDomain must use https://. http:// is accepted only for localhost, 127.0.0.1 and [::1]");
        }
        return scheme + "://" + host + (uri.getPort() >= 0 ? ":" + uri.getPort() : "");
    }

    /**
     * The path of a request on this transport. On a custom domain, a path that starts with the
     * {@code /orgs/{orgId}} segment of the client's own organization loses that segment. Without a
     * known org ID nothing is stripped: the transport never guesses.
     */
    private String requestPath(String path) {
        if (customDomain == null || orgId == null) {
            return path;
        }
        String own = fillPath(ORG_SEGMENT, Map.of("orgId", orgId));
        if (path.equals(own)) {
            return "";
        }
        return path.startsWith(own + "/") || path.startsWith(own + "?") ? path.substring(own.length()) : path;
    }

    // ── Calls ─────────────────────────────────────────────────────────

    /** Invokes a registry route and decodes the response into {@code type} (null for no body). */
    public <T> T call(String routeName, Map<String, String> params, ApiRequest request, Class<T> type) {
        Routes.Route route = resolve(routeName, params);
        return send(route.method(), route.path(), labelled(routeName, request), type);
    }

    /** Invokes a registry route and returns the decoded JSON tree (null for an empty body). */
    public JsonNode callNode(String routeName, Map<String, String> params, ApiRequest request) {
        Routes.Route route = resolve(routeName, params);
        return sendNode(route.method(), route.path(), labelled(routeName, request));
    }

    /** Invokes a registry route and returns the response untouched, like {@link #sendRaw}. */
    public HttpResponse<byte[]> callRaw(String routeName, Map<String, String> params, ApiRequest request) {
        Routes.Route route = resolve(routeName, params);
        return sendRaw(route.method(), route.path(), labelled(routeName, request));
    }

    private ApiRequest labelled(String routeName, ApiRequest request) {
        return (request == null ? ApiRequest.empty() : request).label(labelOf(routeName));
    }

    /**
     * Sends to a path (joined to the base URL) or an absolute URL and decodes the response. On a
     * custom domain, give the path without the {@code /orgs/{orgId}} segment.
     */
    public <T> T send(String method, String pathOrUrl, ApiRequest request, Class<T> type) {
        JsonNode node = sendNode(method, pathOrUrl, request);
        if (type == null || node == null) {
            return null;
        }
        return Json.convert(node, type, describe(pathOrUrl, request));
    }

    /** Sends and returns the decoded JSON tree, mapping non-2xx statuses to exceptions. */
    public JsonNode sendNode(String method, String pathOrUrl, ApiRequest request) {
        HttpResponse<byte[]> response = sendRaw(method, pathOrUrl, request);
        byte[] body = response.body();
        int status = response.statusCode();
        if (status < 200 || status >= 300) {
            throw errorFromResponse(response);
        }
        if (status == 204 || body == null || isBlank(body)) {
            return null;
        }
        return Json.parse(body, describe(pathOrUrl, request));
    }

    /**
     * The address of a request for an error message: the name of the route when there is one, else the
     * address without its query, its fragment and any user information.
     */
    private static String describe(String pathOrUrl, ApiRequest request) {
        if (request != null && request.labelValue() != null) {
            return request.labelValue();
        }
        String shown = pathOrUrl.split("[?#]", 2)[0];
        int scheme = shown.indexOf("://");
        if (shown.startsWith("/") || scheme < 0) {
            return shown;
        }
        int path = shown.indexOf('/', scheme + 3);
        String authority = path < 0 ? shown.substring(scheme + 3) : shown.substring(scheme + 3, path);
        return shown.substring(0, scheme + 3) + authority.substring(authority.lastIndexOf('@') + 1)
            + (path < 0 ? "" : shown.substring(path));
    }

    /**
     * Performs the request and returns the response untouched: transport failures
     * are wrapped, HTTP statuses are not interpreted.
     */
    @SuppressWarnings("try")
    public HttpResponse<byte[]> sendRaw(String method, String pathOrUrl, ApiRequest request) {
        ApiRequest req = request == null ? ApiRequest.empty() : request;
        // An address is a full URL or a path. Anything else, such as "@host/x", would change the host
        // of the address when it is joined with the base URL.
        String address;
        if (pathOrUrl != null && pathOrUrl.chars().anyMatch(c -> c < 0x20 || c == 0x7f)) {
            throw new LumoAuthValidationException("a request address must not hold a control character");
        }
        if (pathOrUrl != null && (pathOrUrl.startsWith("http://") || pathOrUrl.startsWith("https://"))) {
            String authority = pathOrUrl.substring(pathOrUrl.indexOf("://") + 3).split("[/?#]", 2)[0];
            if (authority.isEmpty() || authority.indexOf('\\') >= 0) {
                throw new LumoAuthValidationException("a request address must name a host, without a backslash");
            }
            address = pathOrUrl;
        } else if (pathOrUrl != null && pathOrUrl.startsWith("/") && !pathOrUrl.startsWith("//")
            && pathOrUrl.indexOf('\\') < 0) {
            address = baseUrl + requestPath(pathOrUrl);
            // The joined address stays on the origin of the base URL, whatever the path holds.
            if (!isOwnOrigin(address)) {
                throw new LumoAuthValidationException("a request path must stay on the configured LumoAuth address");
            }
        } else {
            throw new LumoAuthValidationException(
                "a request address must be a path that starts with one \"/\" or a full http(s) URL");
        }
        if (!req.queryParams().isEmpty()) {
            address += (address.contains("?") ? "&" : "?") + formEncode(req.queryParams());
        }
        final String target = address;
        // One scope for this request, for the token request that its credential may cause, and for a
        // retry: they share one trace id. A caller with several requests opens the scope itself.
        try (TraceContext.Scope scope = TraceContext.Scope.open()) {
            return sendTraced(method, target, req);
        }
    }

    private HttpResponse<byte[]> sendTraced(String method, String target, ApiRequest req) {
        String traceparent = traceparentFor(req);
        Attempt first = attempt(method, target, req, null, traceparent);
        if (!first.proofSent()) {
            return first.response();
        }
        // RFC 9449 §8: remember the server's nonce, and send once more when it asks for one.
        String fresh = first.response().headers().firstValue(DpopProofSigner.NONCE_HEADER).orElse(null);
        if (fresh == null || fresh.isBlank()) {
            return first.response();
        }
        dpop.setNonce(target, fresh);
        if (!wantsNonce(first.response())) {
            return first.response();
        }
        Attempt second = attempt(method, target, req, fresh, traceparent);
        second.response().headers().firstValue(DpopProofSigner.NONCE_HEADER).ifPresent(n -> dpop.setNonce(target, n));
        return second.response();
    }

    /** One request on the wire, and whether it carried a DPoP proof. */
    private record Attempt(HttpResponse<byte[]> response, boolean proofSent) {
    }

    /**
     * The {@code traceparent} header of a request, or null when none is added: a request to another
     * server, or a request on which the caller already set the header. The first valid value wins:
     * the argument of the call, the caller's function, the current OpenTelemetry span, a new trace.
     */
    private String traceparentFor(ApiRequest req) {
        if (req.isExternal()) {
            return null;
        }
        for (String name : req.headerValues().keySet()) {
            if (TraceContext.HEADER.equalsIgnoreCase(name)) {
                return null;
            }
        }
        for (String name : headers.keySet()) {
            if (TraceContext.HEADER.equalsIgnoreCase(name)) {
                return null;
            }
        }
        String argument = TraceContext.Scope.adopt(req.traceparentValue());
        if (argument != null) {
            return argument;
        }
        String candidate = null;
        if (traceparentProvider != null) {
            try {
                candidate = TraceContext.normalize(traceparentProvider.get());
            } catch (RuntimeException e) {
                // Tracing never fails a request: the next source is asked.
                candidate = null;
            }
        }
        if (candidate == null) {
            candidate = CurrentSpan.traceparent();
        }
        return TraceContext.Scope.valueFor(candidate);
    }

    private Attempt attempt(String method, String target, ApiRequest req, String nonce, String traceparent) {
        // Client authentication is applied per attempt: a retry carries a new assertion or PoP.
        Map<String, String> form = req.formBody();
        Map<String, String> attemptHeaders = new LinkedHashMap<>(req.headerValues());
        if (req.authenticatorValue() != null) {
            form = form == null ? new LinkedHashMap<>() : new LinkedHashMap<>(form);
            req.authenticatorValue().accept(form, attemptHeaders);
        }
        HttpRequest.BodyPublisher publisher = HttpRequest.BodyPublishers.noBody();
        String contentType = null;
        if (form != null) {
            publisher = HttpRequest.BodyPublishers.ofString(formEncode(form), StandardCharsets.UTF_8);
            contentType = "application/x-www-form-urlencoded";
        } else if (req.rawBody() != null) {
            publisher = HttpRequest.BodyPublishers.ofByteArray(req.rawBody());
            contentType = "application/json";
        } else if (req.jsonBody() != null) {
            publisher = HttpRequest.BodyPublishers.ofByteArray(Json.encode(req.jsonBody()));
            contentType = "application/json";
        }

        HttpRequest.Builder builder;
        try {
            builder = HttpRequest.newBuilder(URI.create(target));
        } catch (IllegalArgumentException e) {
            // No cause: its message repeats the whole address, with the query.
            throw new LumoAuthValidationException("could not build the request for " + describe(target, req)
                + ": the address is not a valid URL");
        }
        String verb = method.toUpperCase(Locale.ROOT);
        Duration limit = req.timeoutOverride() != null ? req.timeoutOverride() : timeout;
        builder.method(verb, publisher)
            .timeout(limit)
            .header("Accept", "application/json");
        setHeader(builder, "User-Agent", userAgent);
        if (contentType != null) {
            builder.header("Content-Type", contentType);
        }
        // The client's own headers and its credential go only to the origin of the configured address.
        boolean own = !req.isExternal() && isOwnOrigin(target);
        if (!own) {
            refuseAgentKeyElsewhere(form, attemptHeaders);
        }
        refuseAgentKeyAsToken(form);
        if (form != null) {
            Credentials.checkSecret("client_secret", form.get("client_secret"));
        }
        Map<String, String> merged = new LinkedHashMap<>(own ? headers : Map.of());
        if (req.isNoCredentials()) {
            merged.keySet().removeIf(HttpTransport::isCredentialHeader);
        }
        merged.putAll(attemptHeaders);
        final boolean hasBodyType = contentType != null;
        merged.forEach((k, v) -> {
            if (!hasBodyType || !"Content-Type".equalsIgnoreCase(k)) {
                setHeader(builder, k, v);
            }
        });
        if (traceparent != null) {
            builder.setHeader(TraceContext.HEADER, traceparent);
        }
        String injected = own ? injectCredentials(builder, merged, req) : null;
        String boundToken = injected != null ? injected : req.dpopTokenValue();
        boolean proofSent = false;
        if (dpop != null && (boundToken != null || req.wantsDpopProof())) {
            builder.setHeader("DPoP", dpop.createProof(verb, target, boundToken, nonce));
            proofSent = true;
        }

        try {
            HttpRequest built = builder.build();
            // A request with a credential or a body is never sent on to another address by a redirect.
            boolean guarded = !own || contentType != null || !merged.isEmpty()
                || built.headers().firstValue("Authorization").isPresent()
                || built.headers().firstValue("X-API-Key").isPresent()
                || built.headers().firstValue("DPoP").isPresent();
            HttpClient client = guarded || req.isNoRedirects() ? noRedirectClient() : httpClient;
            HttpResponse.BodyHandler<byte[]> body = BoundedBody.handler(req.bodyLimit(), limit);
            HttpResponse<byte[]> response = client.send(built, body);
            if (client != httpClient && !req.isExternal() && !req.isNoRedirects() && !proofSent) {
                // The caller's client follows redirects: this request follows the ones that stay on its origin.
                response = followOnSameOrigin(client, built, response, body);
            }
            return new Attempt(response, proofSent);
        } catch (IOException e) {
            throw new LumoAuthNetworkException("request to " + describe(target, req) + " failed: " + e.getMessage(), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new LumoAuthNetworkException("request to " + describe(target, req) + " was interrupted", e);
        }
    }

    /** Sets a header. The HTTP client's own error repeats the value, so it is replaced by one that does not. */
    private static void setHeader(HttpRequest.Builder builder, String name, String value) {
        boolean credential = isCredentialHeader(name);
        try {
            if (!credential || Credentials.isClean(value)) {
                builder.setHeader(name, value);
                return;
            }
        } catch (IllegalArgumentException e) {
            // reported below, without the value
        }
        throw new LumoAuthValidationException("a request header" + (Credentials.isClean(name) ? " (" + name + ")" : "")
            + " cannot be sent: its name or its value holds a character that is not allowed there, such as a line break");
    }

    /**
     * Does a response ask for a retry with a fresh DPoP nonce? A 400 {@code {"error":"use_dpop_nonce"}}
     * (token endpoint) or a 401 whose {@code WWW-Authenticate} names {@code use_dpop_nonce} (resource).
     */
    static boolean wantsNonce(HttpResponse<byte[]> response) {
        if (response.statusCode() == 401) {
            return response.headers().allValues("WWW-Authenticate").stream()
                .anyMatch(v -> v.toLowerCase(Locale.ROOT).contains(DpopProofSigner.USE_DPOP_NONCE));
        }
        if (response.statusCode() == 400 && parseBody(response.body()) instanceof Map<?, ?> body) {
            return DpopProofSigner.USE_DPOP_NONCE.equals(body.get("error"));
        }
        return false;
    }

    /**
     * Adds exactly one credential header, unless the caller supplied one or asked for none. Returns the
     * bearer token when it went out as a DPoP-bound token (the proof then carries its {@code ath}).
     */
    private String injectCredentials(HttpRequest.Builder builder, Map<String, String> present, ApiRequest req) {
        if (req.isNoAuth()) {
            return null;
        }
        for (String name : present.keySet()) {
            if (isCredentialHeader(name)) {
                return null;
            }
        }
        Optional<String> bearer = credentialToken();
        if (bearer.isPresent()) {
            if (dpop != null) {
                builder.setHeader("Authorization", "DPoP " + bearer.get());
                return bearer.get();
            }
            builder.setHeader("Authorization", "Bearer " + bearer.get());
            return null;
        }
        if (apiKey != null) {
            // API keys travel in X-API-Key, leaving Authorization free for
            // bearer tokens. Sending both is a server-side error.
            builder.setHeader("X-API-Key", apiKey);
        }
        return null;
    }

    /**
     * Follows the redirects of a request that holds a credential or a body, for as long as they stay
     * on the origin of the request. The answer of a redirect to another origin is returned as it is,
     * so the credential and the body never reach that origin.
     */
    private static HttpResponse<byte[]> followOnSameOrigin(HttpClient client, HttpRequest request, HttpResponse<byte[]> first,
                                                           HttpResponse.BodyHandler<byte[]> body)
        throws IOException, InterruptedException {
        HttpRequest current = request;
        HttpResponse<byte[]> response = first;
        for (int hop = 0; hop < 5; hop++) {
            int status = response.statusCode();
            String location = response.headers().firstValue("Location").orElse(null);
            if (location == null || !(status == 301 || status == 302 || status == 303 || status == 307 || status == 308)) {
                return response;
            }
            URI next;
            try {
                next = current.uri().resolve(location);
            } catch (IllegalArgumentException e) {
                return response;
            }
            String from = origin(current.uri().toString());
            if (from == null || !from.equals(origin(next.toString()))) {
                return response;
            }
            boolean keepsMethod = status == 307 || status == 308 || current.method().equals("GET") || current.method().equals("HEAD");
            current = keepsMethod
                ? HttpRequest.newBuilder(current, (name, value) -> true).uri(next).build()
                : HttpRequest.newBuilder(current, (name, value) -> !name.equalsIgnoreCase("Content-Type")).uri(next).GET().build();
            response = client.send(current, body);
        }
        return response;
    }

    /** Is an address on the origin (scheme, host and port) of the configured base URL or custom domain? */
    public boolean isOwnOrigin(String address) {
        String wanted = origin(baseUrl);
        return wanted != null && wanted.equals(origin(address));
    }

    /**
     * Refuses a full URL of another origin. For a call that sends a token which only LumoAuth may see.
     *
     * @throws LumoAuthValidationException the address is a full URL and not on the configured address
     */
    public void requireOwnAddress(String pathOrUrl) {
        if (pathOrUrl != null && pathOrUrl.contains("://") && !pathOrUrl.startsWith("/") && !isOwnOrigin(pathOrUrl)) {
            throw new LumoAuthValidationException("this call goes only to the configured LumoAuth address. For another API, "
                + "get a token for that API and send the request yourself");
        }
    }

    /**
     * Refuses an address that must not get a token that the SDK holds: one that is neither LumoAuth's nor on one
     * of the listed origins. The address often comes from a model or from the result of a tool.
     *
     * @throws LumoAuthValidationException the address has another origin, or an entry is not an origin
     */
    public void requireTokenDestination(String pathOrUrl, java.util.List<String> allowedOrigins) {
        java.util.Set<String> listed = new java.util.HashSet<>();
        for (String entry : allowedOrigins) {
            String origin = LISTED_ORIGIN.matcher(entry).matches() ? origin(entry) : null;
            if (origin == null || !origin.startsWith("https://")
                && !origin.matches("http://(localhost|127\\.0\\.0\\.1|\\[::1]):\\d+")) {
                throw new LumoAuthValidationException("allowedOrigins must be origins such as https://api.example.com, without "
                    + "a path (http:// only for localhost, 127.0.0.1 and [::1])");
            }
            listed.add(origin);
        }
        if (pathOrUrl != null && pathOrUrl.startsWith("/") || isOwnOrigin(pathOrUrl)) {
            return; // a path is joined to the base URL, or refused, when the request is built
        }
        String origin = origin(pathOrUrl);
        if (origin == null || !listed.contains(origin)) {
            throw new LumoAuthValidationException("this request has an address outside LumoAuth, so it was not sent: it would "
                + "carry an access token. List the origin in allowedOrigins when this API may get the token");
        }
    }

    /** A scheme, a host and an optional port, and nothing else. */
    private static final java.util.regex.Pattern LISTED_ORIGIN = java.util.regex.Pattern.compile("https?://[^/?#@\\\\*\\s]+");

    /** The origin of an http(s) address in one spelling, or null for an address that has none. */
    public static String origin(String address) {
        URI uri;
        try {
            uri = new URI(address).parseServerAuthority();
        } catch (java.net.URISyntaxException | NullPointerException e) {
            return null;
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        String host = uri.getHost();
        if (host == null || host.isEmpty() || !(scheme.equals("https") || scheme.equals("http"))) {
            return null;
        }
        int port = uri.getPort() != -1 ? uri.getPort() : scheme.equals("https") ? 443 : 80;
        return scheme + "://" + host.toLowerCase(Locale.ROOT) + ":" + port;
    }

    private static final String AGENT_KEY_PREFIX = "agk_";

    /** An agent API key is a credential for LumoAuth alone: it is never sent to another server. */
    private static void refuseAgentKeyElsewhere(Map<String, String> form, Map<String, String> requestHeaders) {
        boolean found = form != null && form.values().stream().anyMatch(v -> v != null && v.startsWith(AGENT_KEY_PREFIX));
        for (Map.Entry<String, String> header : requestHeaders.entrySet()) {
            String value = header.getValue() == null ? "" : header.getValue().strip();
            int space = value.indexOf(' ');
            String credential = space < 0 ? value : value.substring(space + 1).strip();
            found |= isCredentialHeader(header.getKey()) && credential.startsWith(AGENT_KEY_PREFIX);
        }
        if (found) {
            throw new LumoAuthConfigException("an agent API key is sent only to LumoAuth. This call needs the agent's OAuth "
                + "access token: give the agent a client secret, a private key or an enrollment");
        }
    }

    /** An agent API key is never the subject or the actor of a token exchange. */
    private static void refuseAgentKeyAsToken(Map<String, String> form) {
        if (form == null) {
            return;
        }
        for (String member : new String[] {"subject_token", "actor_token", "assertion"}) {
            String value = form.get(member);
            if (value != null && value.startsWith(AGENT_KEY_PREFIX)) {
                throw new LumoAuthConfigException("an agent API key is never sent as " + member + ". This call needs the "
                    + "agent's OAuth access token: give the agent a client secret, a private key or an enrollment");
            }
        }
    }

    private static boolean isCredentialHeader(String name) {
        return name.equalsIgnoreCase("Authorization") || name.equalsIgnoreCase("X-API-Key");
    }

    /**
     * The HTTP client for a request that must not be sent on to another address. The SDK's own client
     * follows no redirect. A client that the caller supplied may: java.net.http has no policy per request,
     * so such a request goes through a twin with the same TLS, proxy, timeout and executor settings that
     * follows none. The caller's client and its other requests are not changed.
     */
    public HttpClient noRedirectClient() {
        if (httpClient.followRedirects() == HttpClient.Redirect.NEVER) {
            return httpClient;
        }
        HttpClient twin = noRedirectClient;
        if (twin == null) {
            synchronized (this) {
                twin = noRedirectClient;
                if (twin == null) {
                    HttpClient.Builder builder = HttpClient.newBuilder()
                        .followRedirects(HttpClient.Redirect.NEVER)
                        .version(httpClient.version())
                        .sslContext(httpClient.sslContext())
                        .sslParameters(httpClient.sslParameters());
                    builder.connectTimeout(httpClient.connectTimeout().orElse(timeout));
                    httpClient.proxy().ifPresent(builder::proxy);
                    httpClient.executor().ifPresent(builder::executor);
                    twin = builder.build();
                    noRedirectClient = twin;
                }
            }
        }
        return twin;
    }

    // ── Error mapping ─────────────────────────────────────────────────

    /** Builds the typed exception for a non-2xx response. */
    public static LumoAuthApiException errorFromResponse(HttpResponse<byte[]> response) {
        int status = response.statusCode();
        Object parsed = parseBody(response.body());
        String message = "HTTP " + status + " " + reasonPhrase(status);
        String code = null;
        if (parsed instanceof Map<?, ?> map) {
            for (String key : List.of("error_description", "message", "detail", "error")) {
                if (map.get(key) instanceof String s && !s.isEmpty()) {
                    message = s;
                    break;
                }
            }
            for (String key : List.of("code", "error")) {
                if (map.get(key) instanceof String s && !s.isEmpty()) {
                    code = s;
                    break;
                }
            }
        } else if (parsed instanceof String s && !s.isBlank()) {
            String trimmed = s.strip();
            if (trimmed.length() > 500) {
                trimmed = trimmed.substring(0, 500);
            }
            message = "HTTP " + status + " - " + trimmed;
        }
        Duration retryAfter = status == 429 || status >= 500
            ? parseRetryAfter(response.headers().firstValue("Retry-After").orElse(null)) : null;
        return LumoAuthApiException.of(status, code, message, parsed, retryAfter);
    }

    /** Decodes a body: a map for JSON objects, a list for arrays, the string otherwise, null when empty. */
    static Object parseBody(byte[] body) {
        if (body == null || isBlank(body)) {
            return null;
        }
        // Try JSON regardless of Content-Type; some endpoints omit it.
        JsonNode node = Json.tryParse(body);
        if (node != null && !node.isMissingNode()) {
            if (node.isObject()) {
                return Collections.unmodifiableMap(Json.toMap(node));
            }
            if (node.isArray() || node.isValueNode()) {
                Object value = Json.toValue(node);
                if (value != null) {
                    return value;
                }
            }
        }
        return new String(body, StandardCharsets.UTF_8);
    }

    /** Test hook for {@link #parseRetryAfter}. */
    public static Duration parseRetryAfterForTest(String value) {
        return parseRetryAfter(value);
    }

    /** Reads Retry-After as delay-seconds or an HTTP date. */
    static Duration parseRetryAfter(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        String trimmed = value.strip();
        try {
            double seconds = Double.parseDouble(trimmed);
            return seconds < 0 ? null : Duration.ofMillis((long) (seconds * 1000));
        } catch (NumberFormatException ignored) {
            // fall through to the date form
        }
        try {
            ZonedDateTime when = ZonedDateTime.parse(trimmed, DateTimeFormatter.RFC_1123_DATE_TIME);
            Duration delay = Duration.between(ZonedDateTime.now(when.getZone()), when);
            return delay.isNegative() ? null : delay;
        } catch (DateTimeParseException e) {
            return null;
        }
    }

    static String reasonPhrase(int status) {
        return switch (status) {
            case 400 -> "Bad Request";
            case 401 -> "Unauthorized";
            case 403 -> "Forbidden";
            case 404 -> "Not Found";
            case 405 -> "Method Not Allowed";
            case 409 -> "Conflict";
            case 410 -> "Gone";
            case 422 -> "Unprocessable Entity";
            case 429 -> "Too Many Requests";
            case 500 -> "Internal Server Error";
            case 502 -> "Bad Gateway";
            case 503 -> "Service Unavailable";
            case 504 -> "Gateway Timeout";
            default -> "";
        };
    }

    // ── Helpers ───────────────────────────────────────────────────────

    public static String formEncode(Map<String, String> values) {
        return values.entrySet().stream()
            .filter(e -> e.getValue() != null)
            .map(e -> URLEncoder.encode(e.getKey(), StandardCharsets.UTF_8) + "="
                + URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8))
            .collect(Collectors.joining("&"));
    }

    static String stripTrailingSlash(String url) {
        String out = url.strip();
        while (out.endsWith("/")) {
            out = out.substring(0, out.length() - 1);
        }
        return out;
    }

    static String emptyToNull(String value) {
        return value == null || value.isBlank() ? null : value;
    }

    static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    static boolean isBlank(byte[] body) {
        for (byte b : body) {
            if (b != ' ' && b != '\n' && b != '\r' && b != '\t') {
                return false;
            }
        }
        return true;
    }
}
