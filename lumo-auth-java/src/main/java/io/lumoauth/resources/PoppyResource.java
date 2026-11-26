package io.lumoauth.resources;

import com.fasterxml.jackson.databind.JsonNode;
import io.lumoauth.Routes;
import io.lumoauth.errors.LumoAuthConfigException;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.internal.ApiRequest;
import io.lumoauth.internal.HttpTransport;
import io.lumoauth.internal.Json;
import io.lumoauth.model.PoppyAccount;
import io.lumoauth.model.PoppyRelayResponse;
import io.lumoauth.model.PoppyRequest;
import io.lumoauth.model.PoppySession;
import io.lumoauth.model.PoppySessionStatus;
import io.lumoauth.model.PoppyVerification;
import io.lumoauth.model.PoppyVerifyOptions;

import java.net.URI;
import java.net.URISyntaxException;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Personal Agent Protocol: verify the requests that personal agents send to your API.
 *
 * <p>A personal agent sends the {@code Poppy-Session} header to your API, not to LumoAuth.
 * {@link #verifyRequest} forwards the method, the public address and the protocol's headers of such
 * a request to LumoAuth. LumoAuth answers who the request is from, or gives the exact response that
 * the personal agent must get.
 *
 * <pre>{@code
 * LumoAuth lumo = LumoAuth.builder()
 *     .orgId("acme-corp")
 *     .clientId(System.getenv("LUMOAUTH_CLIENT_ID"))
 *     .clientSecret(System.getenv("LUMOAUTH_CLIENT_SECRET"))
 *     .build();
 *
 * PoppyVerification who = lumo.poppy().verifyRequest(
 *     PoppyRequest.of("GET", "https://shop.example.com/api/orders", headers),
 *     PoppyVerifyOptions.of("orders:read"));
 * if (!who.active()) {
 *     // answer with who.response(): its status, its headers and its body, unchanged
 * }
 * }</pre>
 *
 * <p><b>Credentials.</b> These calls authenticate with HTTP Basic: the client ID and the client
 * secret of a confidential application of your organization. The allowed scopes of the application
 * must include {@code poppy:verify}. The client's API key or bearer token is never sent on these calls.
 *
 * <p><b>Errors.</b> A refusal is a result with {@code active} set to false. An exception is always
 * about your own service: its credentials (401), its scope (403), the organization's switch (404),
 * its own rate limit (429), the network, or an answer that the SDK does not accept. Never pass an
 * exception on to the personal agent. Answer it with a 5xx status.
 */
public final class PoppyResource {

    /** The scope that the calling application needs among its allowed scopes. */
    public static final String VERIFY_SCOPE = "poppy:verify";

    /** The request headers that the protocol reads, in lower case. The SDK sends LumoAuth no other header. */
    public static final List<String> FORWARDED_HEADERS =
        List.of("poppy-session", "poppy-version", "poppy-extensions", "authorization", "dpop");

    private static final String PUBLIC_ORIGIN_HINT =
        "the address that personal agents call, for example \"https://shop.example.com\"";

    private final HttpTransport http;
    private final String clientId;
    private final String clientSecret;

    public PoppyResource(HttpTransport http, String clientId, String clientSecret) {
        this.http = http;
        this.clientId = clientId == null || clientId.isBlank() ? null : clientId;
        this.clientSecret = clientSecret == null || clientSecret.isEmpty() ? null : clientSecret;
    }

    /** Whether the client has the client ID and the client secret that these calls need. */
    public boolean hasCredentials() {
        return clientId != null && clientSecret != null;
    }

    // ── Calls ─────────────────────────────────────────────────────────

    /** {@link #verifyRequest(PoppyRequest, PoppyVerifyOptions)} for an operation that needs no scope. */
    public PoppyVerification verifyRequest(PoppyRequest request) {
        return verifyRequest(request, PoppyVerifyOptions.NONE);
    }

    /**
     * Asks LumoAuth who a request is from.
     *
     * <p>Verify each request once. A second call with the same Session JWT is refused, unless you
     * pass {@code allowReplay}. Do not cache a result.
     *
     * @param request the request that your API received. The SDK sends only the headers of
     *                {@link #FORWARDED_HEADERS}.
     * @param options the scopes that the operation needs, the resource identifier of your service,
     *                and whether a replay is accepted
     * @return a verified result ({@code active} true) or a refusal ({@code active} false) whose
     *         {@code response} you return to the personal agent unchanged
     * @throws io.lumoauth.errors.LumoAuthApiException for every status other than 200
     * @throws LumoAuthValidationException            for a 200 answer that is neither a verified
     *                                                result nor a well-formed refusal
     */
    public PoppyVerification verifyRequest(PoppyRequest request, PoppyVerifyOptions options) {
        Map<String, Object> body = buildVerifyBody(request, options);
        Answer answer = post(Routes.POPPY_VERIFY_REQUEST, body);
        return decodeVerification(answer);
    }

    /**
     * Looks a Session up when the personal agent sent no request. A website that joined a browser
     * to a Session asks this on each page request.
     *
     * @param personalAgent the {@code clientId} of the personal agent, as the verification gave it
     * @param sid           the Session ID ({@code session().sid()} of the verification)
     * @return the state of the Session. An unknown Session is a result with the status {@code unknown}.
     */
    public PoppySessionStatus getSessionStatus(String personalAgent, String sid) {
        Answer answer = post(Routes.POPPY_GET_SESSION_STATUS, sessionBody(personalAgent, sid));
        JsonNode node = answer.object("the Session lookup");
        return new PoppySessionStatus(
            answer.requiredText(node, "status"),
            answer.optionalText(node, "user_id"),
            answer.optionalText(node, "agent_id"),
            answer.optionalText(node, "account"),
            answer.optionalBoolean(node, "signed_in", false),
            answer.optionalText(node, "last_seen_at"),
            Json.toMap(node));
    }

    /**
     * Ends a Session. Later requests with its {@code sid} are refused with {@code session_ended},
     * and the personal agent starts a new Session. The user stays signed in.
     *
     * @param personalAgent the {@code clientId} of the personal agent, as the verification gave it
     * @param sid           the Session ID
     * @return true when this call ended the Session, false when it had ended before
     * @throws io.lumoauth.errors.LumoAuthNotFoundException for an unknown Session
     */
    public boolean endSession(String personalAgent, String sid) {
        Answer answer = post(Routes.POPPY_END_SESSION, sessionBody(personalAgent, sid));
        JsonNode node = answer.object("ending the Session");
        JsonNode ended = node.get("ended");
        if (ended == null || !ended.isBoolean()) {
            throw answer.unusable("\"ended\" is not a boolean");
        }
        return ended.booleanValue();
    }

    // ── The request body (pure) ───────────────────────────────────────

    /**
     * Builds the JSON body of a verification call from a request as your server received it.
     * The function does no I/O. Framework helpers call it, and you can call it to see what the
     * SDK sends.
     *
     * @param publicOrigin the address that personal agents call, such as {@code https://shop.example.com}.
     *                     It may carry a base path. It comes from your configuration, never from
     *                     the {@code Host} header.
     * @param method       the method of the request, in any case
     * @param target       the raw request target as the client sent it: the full path, with or
     *                     without a query. The path is kept as received.
     * @param headers      the headers of the request as name and value pairs
     * @param options      the scopes, the resource and the replay switch; null for none
     */
    public static Map<String, Object> buildVerifyBody(String publicOrigin, String method, String target,
                                                      List<Map.Entry<String, String>> headers,
                                                      PoppyVerifyOptions options) {
        return buildVerifyBody(incomingRequest(publicOrigin, method, target, headers), options);
    }

    /** The JSON body that {@link #verifyRequest(PoppyRequest, PoppyVerifyOptions)} sends for this request. No I/O. */
    public static Map<String, Object> buildVerifyBody(PoppyRequest request, PoppyVerifyOptions options) {
        if (request == null) {
            throw new LumoAuthValidationException("a request is required: its method, its public address and its headers");
        }
        if (request.method() == null || request.method().isBlank()) {
            throw new LumoAuthValidationException("the method of the request is required");
        }
        if (request.url() == null || request.url().isBlank()) {
            throw new LumoAuthValidationException(
                "the address of the request is required: the public address that the personal agent called");
        }
        PoppyVerifyOptions opts = options == null ? PoppyVerifyOptions.NONE : options;
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("method", request.method().strip().toUpperCase(Locale.ROOT));
        body.put("url", withoutQuery(request.url().strip()));
        body.put("headers", forwardedHeaders(request.headers()));
        if (!opts.requiredScope().isEmpty()) {
            body.put("required_scope", String.join(" ", opts.requiredScope()));
        }
        if (opts.resource() != null) {
            body.put("resource", opts.resource());
        }
        if (opts.allowReplay()) {
            body.put("allow_replay", true);
        }
        return body;
    }

    /**
     * The request of a personal agent as LumoAuth must hear of it: the address is the public origin
     * followed by the raw path of the request target. No I/O.
     */
    public static PoppyRequest incomingRequest(String publicOrigin, String method, String target,
                                               List<Map.Entry<String, String>> headers) {
        if (publicOrigin == null || publicOrigin.isBlank()) {
            throw new LumoAuthConfigException("publicOrigin is required: " + PUBLIC_ORIGIN_HINT);
        }
        String origin = publicOrigin.strip();
        while (origin.endsWith("/")) {
            origin = origin.substring(0, origin.length() - 1);
        }
        String path = pathOfTarget(withoutQuery(target == null ? "" : target));
        return new PoppyRequest(method, origin + path, headers);
    }

    /**
     * The path of a request target. An absolute-form target (a full URL in the request line)
     * gives only its path: its scheme and host are never used, so a request cannot choose the
     * host of the address that LumoAuth verifies.
     */
    private static String pathOfTarget(String target) {
        String path = target;
        int scheme = path.indexOf("://");
        if (scheme > 0 && path.indexOf('/') > scheme) {
            int slash = path.indexOf('/', scheme + 3);
            path = slash < 0 ? "" : path.substring(slash);
        }
        return path.startsWith("/") ? path : "/" + path;
    }

    /**
     * Checks a public origin when your service starts: an absolute {@code https://} or
     * {@code http://} address with a host, and without a query, a fragment or credentials.
     *
     * @return the origin without trailing slashes
     * @throws LumoAuthConfigException when the origin is missing or is not such an address
     */
    public static String requirePublicOrigin(String publicOrigin) {
        if (publicOrigin == null || publicOrigin.isBlank()) {
            throw new LumoAuthConfigException("publicOrigin is required: " + PUBLIC_ORIGIN_HINT);
        }
        String origin = publicOrigin.strip();
        while (origin.endsWith("/")) {
            origin = origin.substring(0, origin.length() - 1);
        }
        URI uri;
        try {
            uri = new URI(origin);
        } catch (URISyntaxException e) {
            throw new LumoAuthConfigException("publicOrigin is not a valid address: " + PUBLIC_ORIGIN_HINT);
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!(scheme.equals("https") || scheme.equals("http")) || uri.getHost() == null || uri.getHost().isEmpty()
            || uri.getRawQuery() != null || uri.getRawFragment() != null || uri.getRawUserInfo() != null) {
            throw new LumoAuthConfigException("publicOrigin must be an absolute https:// or http:// address with a"
                + " host, and without a query, a fragment or credentials: " + PUBLIC_ORIGIN_HINT);
        }
        return origin;
    }

    /** Only the protocol's headers, under their lower-case names. A repeated header is joined with ", ". */
    private static Map<String, String> forwardedHeaders(List<Map.Entry<String, String>> headers) {
        Map<String, String> out = new LinkedHashMap<>();
        for (String name : FORWARDED_HEADERS) {
            List<String> values = new ArrayList<>();
            for (Map.Entry<String, String> header : headers) {
                String value = header.getValue();
                if (name.equalsIgnoreCase(header.getKey()) && value != null && !value.isBlank()) {
                    values.add(value);
                }
            }
            if (!values.isEmpty()) {
                out.put(name, String.join(", ", values));
            }
        }
        return out;
    }

    private static String withoutQuery(String value) {
        int end = value.length();
        for (char c : new char[] {'?', '#'}) {
            int at = value.indexOf(c);
            if (at >= 0 && at < end) {
                end = at;
            }
        }
        return value.substring(0, end);
    }

    private static Map<String, Object> sessionBody(String personalAgent, String sid) {
        if (personalAgent == null || personalAgent.isBlank()) {
            throw new LumoAuthValidationException(
                "a personal agent is required: the clientId of the verification result");
        }
        if (sid == null || sid.isBlank()) {
            throw new LumoAuthValidationException("a Session ID (sid) is required");
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("personal_agent", personalAgent);
        body.put("sid", sid);
        return body;
    }

    // ── Transport ─────────────────────────────────────────────────────

    /**
     * Sends one call with HTTP Basic and nothing else: no bearer token and no API key. Only a 200
     * comes back. Every other status is the SDK's usual API exception.
     */
    private Answer post(String routeName, Map<String, Object> body) {
        String basic = basicCredentials();
        Routes.Route route = http.resolve(routeName, null);
        HttpResponse<byte[]> response = http.sendRaw(route.method(), route.path(),
            ApiRequest.json(body).noAuth().header("Authorization", basic));
        if (response.statusCode() != 200) {
            throw HttpTransport.errorFromResponse(response);
        }
        byte[] bytes = response.body();
        Answer answer = new Answer(route.path(), null);
        if (bytes == null || new String(bytes, StandardCharsets.UTF_8).isBlank()) {
            throw answer.unusable("the body is empty");
        }
        return new Answer(route.path(), Json.parse(bytes, route.path()));
    }

    /** {@code Basic base64(clientId ":" clientSecret)} with the raw values: the server does not percent-decode them. */
    private String basicCredentials() {
        if (!hasCredentials()) {
            throw new LumoAuthConfigException(
                "the Personal Agent Protocol calls need the client ID and the client secret of a confidential"
                    + " application whose allowed scopes include \"" + VERIFY_SCOPE + "\": pass clientId and"
                    + " clientSecret to the builder, or set LUMOAUTH_CLIENT_ID and LUMOAUTH_CLIENT_SECRET");
        }
        byte[] pair = (clientId + ":" + clientSecret).getBytes(StandardCharsets.UTF_8);
        return "Basic " + Base64.getEncoder().encodeToString(pair);
    }

    // ── Decoding (fail closed) ────────────────────────────────────────

    private static PoppyVerification decodeVerification(Answer answer) {
        JsonNode node = answer.object("the Session verification");
        JsonNode active = node.get("active");
        if (active == null || !active.isBoolean()) {
            throw answer.unusable("\"active\" is not a boolean");
        }
        return active.booleanValue() ? verified(answer, node) : refused(answer, node);
    }

    private static PoppyVerification verified(Answer answer, JsonNode node) {
        JsonNode sessionNode = node.get("session");
        if (sessionNode == null || !sessionNode.isObject()) {
            throw answer.unusable("a verified answer has no \"session\"");
        }
        JsonNode id = sessionNode.get("id");
        if (id == null || !id.isIntegralNumber() || !id.canConvertToLong()) {
            throw answer.unusable("\"session.id\" is not an integer");
        }
        PoppySession session = new PoppySession(
            id.longValue(),
            answer.requiredText(sessionNode, "sid"),
            answer.optionalBoolean(sessionNode, "new", false),
            answer.optionalText(sessionNode, "started_at"));

        PoppyAccount account = null;
        JsonNode accountNode = node.get("account");
        if (accountNode != null && !accountNode.isNull()) {
            if (!accountNode.isObject()) {
                throw answer.unusable("\"account\" is not an object");
            }
            String scope = answer.optionalText(accountNode, "scope");
            JsonNode exp = accountNode.get("exp");
            if (exp != null && !exp.isNull() && !(exp.isIntegralNumber() && exp.canConvertToLong())) {
                throw answer.unusable("\"account.exp\" is not an integer");
            }
            account = new PoppyAccount(
                answer.requiredText(accountNode, "sub"),
                scope == null ? "" : scope,
                answer.textList(accountNode, "aud"),
                exp == null || exp.isNull() ? 0 : exp.longValue(),
                answer.optionalText(accountNode, "token_type"));
        }
        boolean signedIn = answer.optionalBoolean(node, "signed_in", account != null);
        if (signedIn != (account != null)) {
            throw answer.unusable("\"signed_in\" and \"account\" disagree");
        }

        Map<String, String> extensions = new LinkedHashMap<>();
        JsonNode extensionsNode = node.get("extensions");
        if (extensionsNode != null && extensionsNode.isObject()) {
            for (Map.Entry<String, JsonNode> e : extensionsNode.properties()) {
                extensions.put(e.getKey(), e.getValue().isTextual() ? e.getValue().textValue() : e.getValue().toString());
            }
        }

        return new PoppyVerification(true,
            answer.requiredText(node, "client_id"),
            answer.optionalText(node, "client_name"),
            answer.requiredText(node, "user_id"),
            answer.optionalText(node, "agent_id"),
            session, signedIn, account,
            answer.optionalText(node, "version"),
            extensions,
            null, null, null, null,
            Json.toMap(node));
    }

    private static PoppyVerification refused(Answer answer, JsonNode node) {
        JsonNode responseNode = node.get("response");
        if (responseNode == null || !responseNode.isObject()) {
            throw answer.unusable("a refusal has no \"response\" to relay");
        }
        JsonNode status = responseNode.get("status");
        if (status == null || !status.isIntegralNumber() || !status.canConvertToInt()
            || status.intValue() < 400 || status.intValue() > 599) {
            throw answer.unusable("\"response.status\" is not a status from 400 to 599");
        }
        Map<String, String> headers = new LinkedHashMap<>();
        JsonNode headersNode = responseNode.get("headers");
        if (headersNode != null && headersNode.isObject()) {
            for (Map.Entry<String, JsonNode> e : headersNode.properties()) {
                if (!e.getValue().isTextual() || e.getKey().isBlank()) {
                    throw answer.unusable("\"response.headers\" is not an object of strings");
                }
                headers.put(e.getKey(), e.getValue().textValue());
            }
        } else if (headersNode != null && !headersNode.isNull() && !(headersNode.isArray() && headersNode.isEmpty())) {
            throw answer.unusable("\"response.headers\" is not an object of strings");
        }
        JsonNode bodyNode = responseNode.get("body");
        Map<String, Object> body = null;
        if (bodyNode != null && !bodyNode.isNull()) {
            if (!bodyNode.isObject()) {
                throw answer.unusable("\"response.body\" is neither an object nor null");
            }
            body = Json.toMap(bodyNode);
        }
        return new PoppyVerification(false,
            null, null, null, null, null, false, null, null, Map.of(),
            answer.requiredText(node, "error"),
            answer.optionalText(node, "error_description"),
            answer.optionalText(node, "scope"),
            new PoppyRelayResponse(status.intValue(), headers, body),
            Json.toMap(node));
    }

    /**
     * A 200 answer and the strict readers for it. A member of the wrong type is an exception, never
     * a guess: a string {@code "true"} is not {@code true}.
     */
    private record Answer(String path, JsonNode node) {

        JsonNode object(String what) {
            if (node == null || !node.isObject()) {
                throw unusable("the answer to " + what + " is not a JSON object");
            }
            return node;
        }

        LumoAuthValidationException unusable(String why) {
            return new LumoAuthValidationException("could not use the response from " + path + ": " + why
                + ". The SDK accepts only an answer of the documented shape, so the request is not verified.");
        }

        String requiredText(JsonNode parent, String name) {
            JsonNode value = parent.get(name);
            if (value == null || !value.isTextual() || value.textValue().isEmpty()) {
                throw unusable("\"" + name + "\" is not a string");
            }
            return value.textValue();
        }

        String optionalText(JsonNode parent, String name) {
            JsonNode value = parent.get(name);
            if (value == null || value.isNull()) {
                return null;
            }
            if (!value.isTextual()) {
                throw unusable("\"" + name + "\" is not a string");
            }
            return value.textValue();
        }

        boolean optionalBoolean(JsonNode parent, String name, boolean fallback) {
            JsonNode value = parent.get(name);
            if (value == null || value.isNull()) {
                return fallback;
            }
            if (!value.isBoolean()) {
                throw unusable("\"" + name + "\" is not a boolean");
            }
            return value.booleanValue();
        }

        List<String> textList(JsonNode parent, String name) {
            JsonNode value = parent.get(name);
            List<String> out = new ArrayList<>();
            if (value == null || value.isNull()) {
                return out;
            }
            if (value.isTextual()) {
                out.add(value.textValue());
                return out;
            }
            if (!value.isArray()) {
                throw unusable("\"" + name + "\" is not a list of strings");
            }
            for (JsonNode item : value) {
                if (!item.isTextual()) {
                    throw unusable("\"" + name + "\" is not a list of strings");
                }
                out.add(item.textValue());
            }
            return out;
        }
    }
}
