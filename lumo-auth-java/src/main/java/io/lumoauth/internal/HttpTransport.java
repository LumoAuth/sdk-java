package io.lumoauth.internal;

import com.fasterxml.jackson.databind.JsonNode;
import io.lumoauth.Routes;
import io.lumoauth.TokenProvider;
import io.lumoauth.Version;
import io.lumoauth.errors.LumoAuthApiException;
import io.lumoauth.errors.LumoAuthConfigException;
import io.lumoauth.errors.LumoAuthNetworkException;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.jose.DpopProofSigner;

import java.io.IOException;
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
import java.util.stream.Collectors;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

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
        DpopProofSigner dpop
    ) {
        /** A configuration without a DPoP signer. */
        public Config(String baseUrl, String orgId, String apiKey, TokenProvider tokenProvider, Duration timeout,
                      HttpClient httpClient, boolean skipCertValidation, Map<String, String> headers, String userAgent,
                      String customDomain) {
            this(baseUrl, orgId, apiKey, tokenProvider, timeout, httpClient, skipCertValidation, headers, userAgent,
                customDomain, null);
        }

        /** A configuration without a custom domain. */
        public Config(String baseUrl, String orgId, String apiKey, TokenProvider tokenProvider, Duration timeout,
                      HttpClient httpClient, boolean skipCertValidation, Map<String, String> headers, String userAgent) {
            this(baseUrl, orgId, apiKey, tokenProvider, timeout, httpClient, skipCertValidation, headers, userAgent, null, null);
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
                + ", dpop=" + io.lumoauth.model.Models.secret(dpop) + "]";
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
        this.apiKey = emptyToNull(cfg.apiKey());
        this.tokenProvider = cfg.tokenProvider();
        this.timeout = cfg.timeout() == null || cfg.timeout().isZero() || cfg.timeout().isNegative()
            ? DEFAULT_TIMEOUT : cfg.timeout();
        this.headers = cfg.headers() == null ? Map.of() : Map.copyOf(cfg.headers());
        this.userAgent = cfg.userAgent() == null || cfg.userAgent().isBlank() ? Version.userAgent() : cfg.userAgent();
        this.httpClient = cfg.httpClient() != null ? cfg.httpClient() : buildClient(this.timeout, cfg.skipCertValidation());
        this.dpop = cfg.dpop();
    }

    private static HttpClient buildClient(Duration timeout, boolean skipCertValidation) {
        HttpClient.Builder builder = HttpClient.newBuilder()
            .connectTimeout(timeout)
            .followRedirects(HttpClient.Redirect.NEVER);
        if (skipCertValidation) {
            // Local development only. java.net.http has no per-client hostname
            // verification switch, so the system property is set as well.
            System.setProperty("jdk.internal.httpclient.disableHostnameVerification", "true");
            builder.sslContext(trustAllContext());
        }
        return builder.build();
    }

    private static SSLContext trustAllContext() {
        try {
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(null, new TrustManager[] {new X509TrustManager() {
                @Override
                public void checkClientTrusted(X509Certificate[] chain, String authType) {
                }

                @Override
                public void checkServerTrusted(X509Certificate[] chain, String authType) {
                }

                @Override
                public X509Certificate[] getAcceptedIssuers() {
                    return new X509Certificate[0];
                }
            }}, null);
            return context;
        } catch (NoSuchAlgorithmException | KeyManagementException e) {
            throw new LumoAuthConfigException("could not build an insecure TLS context: " + e.getMessage());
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

    /** The DPoP signer of this transport, or empty. With one, bearer tokens travel as DPoP-bound tokens. */
    public Optional<DpopProofSigner> dpop() {
        return Optional.ofNullable(dpop);
    }

    /** The current bearer token from the provider, or empty when there is none. */
    public Optional<String> bearerToken() {
        if (tokenProvider == null) {
            return Optional.empty();
        }
        String token = tokenProvider.token();
        return token == null || token.isEmpty() ? Optional.empty() : Optional.of(token);
    }

    // ── Route resolution ──────────────────────────────────────────────

    /**
     * Resolves a route name plus params to a concrete method and path, filling {orgId} from the
     * client. On a custom domain the path has no {@code /orgs/{orgId}} segment and needs no org ID.
     */
    public Routes.Route resolve(String routeName, Map<String, String> params) {
        Routes.Route route = Routes.get(routeName);
        String template = customDomain != null ? customDomainPath(route.path()) : route.path();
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
        return new Routes.Route(route.method(), Routes.buildPath(template, filled));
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
        return Routes.buildPath(Routes.ORG_SCOPED_PREFIX, Map.of("orgId", orgId)) + path;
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
        String own = Routes.buildPath(ORG_SEGMENT, Map.of("orgId", orgId));
        if (path.equals(own)) {
            return "";
        }
        return path.startsWith(own + "/") || path.startsWith(own + "?") ? path.substring(own.length()) : path;
    }

    // ── Calls ─────────────────────────────────────────────────────────

    /** Invokes a registry route and decodes the response into {@code type} (null for no body). */
    public <T> T call(String routeName, Map<String, String> params, ApiRequest request, Class<T> type) {
        Routes.Route route = resolve(routeName, params);
        return send(route.method(), route.path(), request, type);
    }

    /** Invokes a registry route and returns the decoded JSON tree (null for an empty body). */
    public JsonNode callNode(String routeName, Map<String, String> params, ApiRequest request) {
        Routes.Route route = resolve(routeName, params);
        return sendNode(route.method(), route.path(), request);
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
        return Json.convert(node, type, pathOrUrl);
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
        return Json.parse(body, pathOrUrl);
    }

    /**
     * Performs the request and returns the response untouched: transport failures
     * are wrapped, HTTP statuses are not interpreted.
     */
    public HttpResponse<byte[]> sendRaw(String method, String pathOrUrl, ApiRequest request) {
        ApiRequest req = request == null ? ApiRequest.empty() : request;
        String address = pathOrUrl.startsWith("http://") || pathOrUrl.startsWith("https://")
            ? pathOrUrl : baseUrl + requestPath(pathOrUrl);
        if (!req.queryParams().isEmpty()) {
            address += (address.contains("?") ? "&" : "?") + formEncode(req.queryParams());
        }
        final String target = address;
        Attempt first = attempt(method, target, req, null);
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
        Attempt second = attempt(method, target, req, fresh);
        second.response().headers().firstValue(DpopProofSigner.NONCE_HEADER).ifPresent(n -> dpop.setNonce(target, n));
        return second.response();
    }

    /** One request on the wire, and whether it carried a DPoP proof. */
    private record Attempt(HttpResponse<byte[]> response, boolean proofSent) {
    }

    private Attempt attempt(String method, String target, ApiRequest req, String nonce) {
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
            throw new LumoAuthValidationException("could not build the request for " + target + ": " + e.getMessage(), e);
        }
        String verb = method.toUpperCase(Locale.ROOT);
        builder.method(verb, publisher)
            .timeout(req.timeoutOverride() != null ? req.timeoutOverride() : timeout)
            .header("Accept", "application/json")
            .header("User-Agent", userAgent);
        if (contentType != null) {
            builder.header("Content-Type", contentType);
        }
        // The client's own headers: none for another server, and no credential where the request says so.
        Map<String, String> merged = new LinkedHashMap<>(req.isExternal() ? Map.of() : headers);
        if (req.isNoCredentials()) {
            merged.keySet().removeIf(HttpTransport::isCredentialHeader);
        }
        merged.putAll(attemptHeaders);
        final boolean hasBodyType = contentType != null;
        merged.forEach((k, v) -> {
            if (!hasBodyType || !"Content-Type".equalsIgnoreCase(k)) {
                builder.setHeader(k, v);
            }
        });
        String boundToken = injectCredentials(builder, merged, req);
        boolean proofSent = false;
        if (dpop != null && (boundToken != null || req.wantsDpopProof())) {
            builder.setHeader("DPoP", dpop.createProof(verb, target, boundToken, nonce));
            proofSent = true;
        }

        try {
            HttpClient client = req.isExternal() ? noRedirectClient() : httpClient;
            return new Attempt(client.send(builder.build(), HttpResponse.BodyHandlers.ofByteArray()), proofSent);
        } catch (IOException e) {
            throw new LumoAuthNetworkException("request to " + target + " failed: " + e.getMessage(), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new LumoAuthNetworkException("request to " + target + " was interrupted", e);
        }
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
        Optional<String> bearer = bearerToken();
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

    private static boolean isCredentialHeader(String name) {
        return name.equalsIgnoreCase("Authorization") || name.equalsIgnoreCase("X-API-Key");
    }

    /**
     * The HTTP client for a request that must not be sent on to another address. The SDK's own client
     * follows no redirect. A client that the caller supplied may: java.net.http has no policy per request,
     * so such a request goes through a twin with the same TLS, proxy, timeout and executor settings that
     * follows none. The caller's client and its other requests are not changed.
     */
    private HttpClient noRedirectClient() {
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
        Duration retryAfter = status == 429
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
