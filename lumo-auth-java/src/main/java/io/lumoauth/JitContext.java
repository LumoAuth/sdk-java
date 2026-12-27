package io.lumoauth;

import com.fasterxml.jackson.databind.JsonNode;
import io.lumoauth.errors.ErrorCodes;
import io.lumoauth.errors.LumoAuthConfigException;
import io.lumoauth.errors.LumoAuthNetworkException;
import io.lumoauth.errors.LumoAuthPermissionDeniedException;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.internal.ApiRequest;
import io.lumoauth.internal.HttpTransport;
import io.lumoauth.internal.Json;
import io.lumoauth.model.CreateTaskRequest;
import io.lumoauth.model.EvaluateTaskRequest;
import io.lumoauth.model.JitRequest;
import io.lumoauth.model.JitTask;
import io.lumoauth.model.PermissionRequest;
import io.lumoauth.model.TokenExchangeRequest;
import io.lumoauth.model.WaitOptions;

import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Manages one ephemeral task and the scoped permissions requested under it.
 *
 * <p>The lifecycle is: create a task, request permissions against it, exchange
 * approved requests for short-lived tokens, then complete the task, which
 * revokes every token issued under it. {@code JitContext} is
 * {@link AutoCloseable}, so try-with-resources makes that cleanup automatic:
 *
 * <pre>{@code
 * try (JitContext jit = new JitContext(agent)) {
 *     jit.createTask(CreateTaskRequest.named("Analyse Q4 report"));
 *     JitRequest result = jit.requestPermission(Map.of(
 *         "type", "file_access", "actions", List.of("read"), "identifier", "report_q4.pdf"));
 *     if (result.approved()) {
 *         String token = jit.token(result.requestId());
 *         // present the token to the resource
 *     }
 * }
 * }</pre>
 *
 * A {@code JitContext} tracks one task at a time and is not thread-safe; use
 * one per unit of work.
 */
public final class JitContext implements AutoCloseable {

    /**
     * Tunes a JIT permission request.
     *
     * @param justification   the human-readable reason shown to an approver
     * @param ttl             the requested token lifetime in seconds, capped at {@link PermissionRequest#MAX_TTL}
     * @param waitForDecision whether to poll a pending request until a human decides (default true)
     * @param polling         the polling parameters while waiting; defaults to {@link WaitOptions#JIT_DEFAULTS}
     * @param taskId          overrides the context's current task
     * @param allowedDetails what {@link JitContext#callWithEscalation} may request, or null
     * @param allowDetails            asked before {@link JitContext#callWithEscalation} requests a permission, or null
     * @param allowedOrigins  other origins that {@link JitContext#callWithEscalation} may send the agent's token to
     */
    public record RequestOptions(String justification, int ttl, boolean waitForDecision, WaitOptions polling, String taskId,
                                 List<Map<String, Object>> allowedDetails, EscalationPolicy allowDetails, List<String> allowedOrigins) {

        public RequestOptions {
            allowedOrigins = allowedOrigins == null ? List.of() : List.copyOf(allowedOrigins);
            allowedDetails = allowedDetails == null ? null : List.copyOf(allowedDetails);
        }

        /** The options without a limit for {@link JitContext#callWithEscalation}. */
        public RequestOptions(String justification, int ttl, boolean waitForDecision, WaitOptions polling, String taskId) {
            this(justification, ttl, waitForDecision, polling, taskId, null, null, null);
        }

        public static final RequestOptions DEFAULTS = new RequestOptions(null, 0, true, null, null);

        public static RequestOptions justification(String value) {
            return new RequestOptions(value, 0, true, null, null);
        }

        public RequestOptions ttl(int seconds) {
            return new RequestOptions(justification, seconds, waitForDecision, polling, taskId, allowedDetails, allowDetails, allowedOrigins);
        }

        /** Return a pending request immediately instead of polling for the human decision. */
        public RequestOptions noWait() {
            return new RequestOptions(justification, ttl, false, polling, taskId, allowedDetails, allowDetails, allowedOrigins);
        }

        public RequestOptions polling(WaitOptions value) {
            return new RequestOptions(justification, ttl, waitForDecision, value, taskId, allowedDetails, allowDetails, allowedOrigins);
        }

        public RequestOptions taskId(String value) {
            return new RequestOptions(justification, ttl, waitForDecision, polling, value, allowedDetails, allowDetails, allowedOrigins);
        }

        /**
         * The permissions that {@link JitContext#callWithEscalation} may request when the called API asks for
         * one. The request must be no broader than one entry of this list: the same {@code type}, only
         * {@code actions}, {@code locations} and other list values that the entry names, and the same value for
         * every other member. A request that leaves out a member of the entry, or has a member that the entry
         * does not name, is refused. There is no wildcard.
         *
         * <pre>{@code
         * RequestOptions.DEFAULTS.allowedDetails(List.of(
         *     Map.of("type", "payment_initiation", "actions", List.of("initiate"))));
         * }</pre>
         */
        public RequestOptions allowedDetails(List<Map<String, Object>> allowed) {
            return new RequestOptions(justification, ttl, waitForDecision, polling, taskId, allowed, allowDetails, allowedOrigins);
        }

        /**
         * A check of your own before {@link JitContext#callWithEscalation} requests a permission. With
         * {@link #allowedDetails} too, both must allow the request.
         */
        public RequestOptions allowDetails(EscalationPolicy policy) {
            return new RequestOptions(justification, ttl, waitForDecision, polling, taskId, allowedDetails, policy, allowedOrigins);
        }

        /**
         * Other origins that {@link JitContext#callWithEscalation} may send the agent's token to, for example
         * {@code https://api.example.com}. Without them, the token goes to LumoAuth only. An entry is an exact
         * origin without a path: {@code https}, or {@code http} for {@code localhost}, {@code 127.0.0.1} and
         * {@code [::1]}. Write the origins in your code, and never build one from the URL of the call.
         */
        public RequestOptions allowedOrigins(String... origins) {
            return new RequestOptions(justification, ttl, waitForDecision, polling, taskId, allowedDetails, allowDetails,
                List.of(origins));
        }
    }

    /** Says whether an API may make this agent request a permission. See {@link RequestOptions#allowDetails}. */
    @FunctionalInterface
    public interface EscalationPolicy {

        /**
         * @param authorizationDetails the permission that the API asks for (an RFC 9396 entry, read-only)
         * @param origin               the origin of the API, for example {@code https://api.example.com}
         * @return true to request the permission
         */
        boolean allows(Map<String, Object> authorizationDetails, String origin);
    }

    /** The RFC 9396 members that are lists of strings. */
    private static final Set<String> LIST_MEMBERS = Set.of("actions", "locations", "datatypes", "privileges");

    private final TokenSource source;
    private final LumoAuth client;
    private volatile String delegatedToken;
    private volatile String taskId;
    private volatile String caepSessionId;

    /** A JIT context over an authenticated token source (normally a {@link LumoAgent}). */
    public JitContext(TokenSource source) {
        this(source, null);
    }

    /**
     * A JIT context that makes its calls under an on-behalf-of token (from
     * {@link #delegateOnBehalfOf} or a {@link DelegationChain}) instead of the source's own.
     */
    public JitContext(TokenSource source, String delegatedToken) {
        if (source == null) {
            throw new LumoAuthConfigException("a token source is required (pass a LumoAgent)");
        }
        if (delegatedToken != null && delegatedToken.isBlank()) {
            throw new LumoAuthConfigException("the delegated token is empty: give a token, or leave it out to use the agent's own");
        }
        this.source = source;
        this.delegatedToken = delegatedToken;
        if (source instanceof LumoAgent agent && agent.usesApiKey() && (delegatedToken == null || delegatedToken.isEmpty())) {
            // An agent with an API key has no access token to hand over. Its own client sends the key to
            // LumoAuth, and that is all the task and request routes need.
            this.client = agent.client();
            return;
        }
        this.client = LumoAuth.builder()
            .baseUrl(source.baseUrl())
            .customDomain(source.customDomain())
            .orgId(source.orgId())
            .apiKey(null)
            .tokenProvider(this::bearer)
            .dpop(source.dpop())
            .traceparentProvider(source.traceparentProvider())
            .build();
    }

    /** The current task's ID, when a task is open. */
    public Optional<String> taskId() {
        return Optional.ofNullable(taskId);
    }

    /** The CAEP session ID for the current task, when the server issued one. */
    public Optional<String> caepSessionId() {
        return Optional.ofNullable(caepSessionId);
    }

    private String bearer() {
        String delegated = delegatedToken;
        if (delegated != null && !delegated.isEmpty()) {
            return delegated;
        }
        String token = source.accessToken();
        if (token == null || token.isEmpty()) {
            throw new LumoAuthConfigException("no access token available - authenticate first");
        }
        return token;
    }

    // ── Delegation ────────────────────────────────────────────────────

    /**
     * Exchanges the agent's token and a user's token for a delegated one (RFC
     * 8693) and uses it for subsequent JIT calls. The delegated token carries an
     * {@code act} claim, so the audit trail names both the user and the agent.
     */
    public void delegateOnBehalfOf(String userToken) {
        if (userToken == null || userToken.isBlank()) {
            throw new LumoAuthValidationException("a user token is required");
        }
        String agentToken = source.accessToken();
        delegatedToken = client.auth().tokenExchange(
            TokenExchangeRequest.of(userToken).actorToken(agentToken)).accessToken();
    }

    // ── Task lifecycle ────────────────────────────────────────────────

    /** Opens an ephemeral task and makes it the context's current task. */
    public JitTask createTask(CreateTaskRequest params) {
        JitTask task = client.jit().createTask(params);
        taskId = task.taskId();
        caepSessionId = task.caepSessionId();
        return task;
    }

    public JitTask createTask() {
        return createTask(CreateTaskRequest.EMPTY);
    }

    /**
     * Opens a sub-task of {@code parentTaskId} and makes it the context's current task. LumoAuth
     * records the link between the two tasks.
     */
    public JitTask createSubTask(String parentTaskId, CreateTaskRequest params) {
        return createTask((params == null ? CreateTaskRequest.EMPTY : params).parentTaskId(parentTaskId));
    }

    /**
     * Closes the current task and revokes its JIT tokens. A no-op when no task is
     * open; the task is cleared either way, so a failed cleanup cannot strand the
     * context on a dead task.
     */
    public void completeTask() {
        String current = taskId;
        if (current == null) {
            return;
        }
        taskId = null;
        caepSessionId = null;
        client.jit().completeTask(current);
    }

    /** {@link #completeTask} under the name try-with-resources expects. */
    @Override
    public void close() {
        completeTask();
    }

    /**
     * Runs the risk evaluation of a task (the current one when {@code id} is null); see
     * {@link io.lumoauth.resources.JitResource#evaluateTask}. LumoAuth accepts it only from a user with the
     * {@code jit:approve} scope. The context of a {@link LumoAgent} gets a 401: call it on a client that holds
     * the reviewer's token.
     */
    public Map<String, Object> evaluateTask(String id, EvaluateTaskRequest params) {
        String target = id == null || id.isBlank() ? taskId : id;
        if (target == null) {
            throw new LumoAuthConfigException("no active task - call createTask first");
        }
        return client.jit().evaluateTask(target, params);
    }

    // ── Permission requests ───────────────────────────────────────────

    /**
     * Asks for a Just-in-Time permission against the current task. Low-risk
     * requests come back approved. Higher-risk ones enter human-in-the-loop
     * review; by default this polls until the request resolves or the deadline
     * passes and returns the last state seen, so a still-pending result means the
     * wait timed out, not a denial. Use {@link RequestOptions#noWait()} to poll yourself.
     */
    public JitRequest requestPermission(Map<String, Object> authorizationDetails) {
        return requestPermission(authorizationDetails, RequestOptions.DEFAULTS);
    }

    public JitRequest requestPermission(Map<String, Object> authorizationDetails, RequestOptions options) {
        RequestOptions opts = options == null ? RequestOptions.DEFAULTS : options;
        String target = opts.taskId() == null || opts.taskId().isBlank() ? taskId : opts.taskId();
        if (target == null) {
            throw new LumoAuthConfigException("no active task - call createTask first");
        }
        JitRequest result = client.jit().request(PermissionRequest.of(target, authorizationDetails)
            .justification(opts.justification())
            .ttl(opts.ttl()));
        if (result.pending() && opts.waitForDecision()) {
            return waitForApproval(result, opts.polling());
        }
        return result;
    }

    private JitRequest waitForApproval(JitRequest initial, WaitOptions options) {
        WaitOptions opts = (options == null ? WaitOptions.JIT_DEFAULTS : options).orDefaults(WaitOptions.JIT_DEFAULTS);
        Instant deadline = Instant.now().plus(opts.timeout());
        JitRequest last = initial;
        while (Instant.now().isBefore(deadline)) {
            sleep(opts.pollInterval());
            last = client.jit().status(initial.requestId());
            if (!last.pending()) {
                return last;
            }
        }
        return last; // still pending
    }

    /** The current state of a permission request. */
    public JitRequest status(String requestId) {
        return client.jit().status(requestId);
    }

    /** Exchanges an approved request for a short-lived JIT access token. */
    public String token(String requestId) {
        return client.jit().token(requestId).accessToken();
    }

    /**
     * The requests awaiting human approval. LumoAuth accepts it only from a user with the {@code jit:approve}
     * scope. The context of a {@link LumoAgent} gets a 401: call {@code jit().pending()} on a client that holds
     * the reviewer's token.
     */
    public List<JitRequest> pendingRequests() {
        return client.jit().pending();
    }

    // ── Making calls with JIT tokens ──────────────────────────────────

    /** Makes a request to any URL using a JIT token. */
    public HttpResponse<byte[]> call(String jitToken, String method, String url, Object body) {
        if (jitToken == null || jitToken.isBlank()) {
            throw new LumoAuthValidationException("a JIT token is required");
        }
        return client.transport().sendRaw(method, url, requestWith(body, jitToken));
    }

    /**
     * Makes a request and, if the server answers 403 with an
     * {@code Insufficient-Authorization-Details} header, requests the permission that
     * header names, obtains a JIT token, and retries once.
     *
     * <p>The called API names the permission, so you say which ones it may name:
     * {@link RequestOptions#allowedDetails} lists them, and
     * {@link RequestOptions#allowDetails} is a check of your own. When the escalation is
     * not approved, or the header cannot be read, the original 403 is returned unchanged.
     *
     * <p>The request carries the agent's access token, so {@code url} must use {@code https://}
     * ({@code http://} only for {@code localhost}, {@code 127.0.0.1} and {@code [::1]}), and no
     * redirect is followed. The token goes to LumoAuth, and to the origins that
     * {@link RequestOptions#allowedOrigins} lists.
     *
     * @throws LumoAuthValidationException       the URL is not such an address, or its origin is not listed;
     *                                           nothing was sent
     * @throws LumoAuthPermissionDeniedException the API asks for a permission that the options do not allow, or
     *                                           the options have no limit; no permission was requested
     */
    public HttpResponse<byte[]> callWithEscalation(String method, String url, Object body, RequestOptions options) {
        String origin = escalationOrigin(url);
        client.transport().requireTokenDestination(url, options == null ? List.of() : options.allowedOrigins());
        boolean bound = client.transport().dpop().isPresent();
        HttpResponse<byte[]> response = client.transport().sendRaw(method, url,
            bodyOf(body).accessToken(bearer(), bound).noRedirects());
        if (response.statusCode() != 403) {
            return response;
        }
        Optional<String> header = response.headers().firstValue("Insufficient-Authorization-Details");
        if (header.isEmpty()) {
            return response;
        }
        Map<String, Object> required;
        try {
            required = decodeAuthorizationDetails(header.get());
        } catch (LumoAuthValidationException e) {
            // The server's hint is unusable; hand back the original 403.
            return response;
        }
        RequestOptions opts = options == null ? RequestOptions.DEFAULTS : options;
        requireAllowed(required, origin, opts);
        if (opts.justification() == null || opts.justification().isBlank()) {
            opts = new RequestOptions("The API at " + origin + " asked for this permission", opts.ttl(), opts.waitForDecision(),
                opts.polling(), opts.taskId());
        }
        JitRequest result = requestPermission(required, opts);
        if (!result.approved()) {
            return response; // escalation refused: the original 403 stands
        }
        // A JIT token is not bound to a key, so it goes out as a bearer token also for an agent with DPoP.
        return client.transport().sendRaw(method, url, requestWith(body, token(result.requestId())).noRedirects());
    }

    /**
     * {@link #callWithEscalation(String, String, Object, RequestOptions)} without options. It calls LumoAuth
     * only, and it allows no escalation: a 403 that asks for a permission throws {@link LumoAuthPermissionDeniedException}.
     */
    public HttpResponse<byte[]> callWithEscalation(String method, String url, Object body) {
        return callWithEscalation(method, url, body, null);
    }

    /** The origin of the called API, without a default port. Only https, and http on this machine, is accepted. */
    private String escalationOrigin(String url) {
        boolean path = url != null && url.startsWith("/");
        String origin = HttpTransport.origin(path ? client.baseUrl() : url);
        if (origin == null || !origin.startsWith("https://")
            && !origin.matches("http://(localhost|127\\.0\\.0\\.1|\\[::1]):\\d+")) {
            throw new LumoAuthValidationException("callWithEscalation sends the agent's access token, so the URL must use "
                + "https:// (http:// only for localhost, 127.0.0.1 and [::1])");
        }
        return origin.startsWith("https://") ? origin.replaceFirst(":443$", "") : origin.replaceFirst(":80$", "");
    }

    private static void requireAllowed(Map<String, Object> required, String origin, RequestOptions options) {
        List<Map<String, Object>> allowed = options.allowedDetails();
        EscalationPolicy policy = options.allowDetails();
        String reason;
        if (allowed == null && policy == null) {
            reason = "no permission is allowed for this call";
        } else if (allowed != null && allowed.stream().noneMatch(entry -> withinLimits(required, entry))) {
            reason = "allowedDetails does not contain it";
        } else if (policy != null && !policy.allows(Collections.unmodifiableMap(required), origin)) {
            reason = "allowDetails refused it";
        } else {
            return;
        }
        String asked = Json.encodeToString(required);
        throw new LumoAuthPermissionDeniedException(403, ErrorCodes.PERMISSION_DENIED, "the API at " + origin
            + " asks for the permission " + (asked.length() > 500 ? asked.substring(0, 500) + "..." : asked) + ", and "
            + reason + ". To allow it, set RequestOptions.allowedDetails or RequestOptions.allowDetails", null);
    }

    /**
     * Whether the permission is no broader than {@code allowed}: the same members, each within the allowed
     * value. This is stricter than the coverage check of a JIT token, which ignores a member that it does not
     * know: here that member goes into the request.
     */
    private static boolean withinLimits(Map<String, Object> required, Map<String, Object> allowed) {
        return required.get("type") instanceof String type && !type.isBlank()
            && required.keySet().equals(allowed.keySet())
            && required.entrySet().stream().allMatch(e -> memberWithin(e.getKey(), e.getValue(), allowed.get(e.getKey())));
    }

    private static boolean memberWithin(String name, Object asked, Object limit) {
        if (LIST_MEMBERS.contains(name)
            && !(asked instanceof List<?> values && values.stream().allMatch(String.class::isInstance))) {
            return false;
        }
        if (name.equals("identifier") && !(asked instanceof String id && !id.isBlank())) {
            return false;
        }
        if (asked instanceof List<?> values) {
            return !values.isEmpty() && limit instanceof List<?> most
                && values.stream().allMatch(value -> most.stream().anyMatch(one -> sameValue(one, value)));
        }
        return sameValue(limit, asked);
    }

    /** Compares two values as JSON, so that the integer 5 of the caller equals the 5 of an answer. */
    private static boolean sameValue(Object limit, Object asked) {
        return limit != null && asked != null && jsonOf(limit).equals(jsonOf(asked));
    }

    private static JsonNode jsonOf(Object value) {
        return Json.tryParse(Json.encodeVerbatimToString(value).getBytes(StandardCharsets.UTF_8));
    }

    private static ApiRequest bodyOf(Object body) {
        return body == null ? ApiRequest.empty() : ApiRequest.json(body);
    }

    private static ApiRequest requestWith(Object body, String bearer) {
        return bodyOf(body).accessToken(bearer, false);
    }

    /** Reads the base64-encoded RFC 9396 object a resource server sends in Insufficient-Authorization-Details. */
    static Map<String, Object> decodeAuthorizationDetails(String header) {
        byte[] decoded;
        try {
            decoded = Base64.getDecoder().decode(header.strip());
        } catch (IllegalArgumentException e) {
            try {
                decoded = Base64.getMimeDecoder().decode(header.strip());
            } catch (IllegalArgumentException inner) {
                throw new LumoAuthValidationException(
                    "could not base64-decode Insufficient-Authorization-Details: " + inner.getMessage(), inner);
            }
        }
        Map<String, Object> details = Json.toMap(Json.parse(decoded, "Insufficient-Authorization-Details"));
        if (details.isEmpty()) {
            throw new LumoAuthValidationException("could not decode Insufficient-Authorization-Details as a JSON object");
        }
        return details;
    }

    private static void sleep(Duration interval) {
        try {
            Thread.sleep(interval.toMillis());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new LumoAuthNetworkException("JIT approval polling interrupted", e);
        }
    }
}
