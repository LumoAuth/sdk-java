package io.lumoauth.resources;

import io.lumoauth.Routes;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.internal.ApiRequest;
import io.lumoauth.internal.HttpTransport;
import com.fasterxml.jackson.databind.JsonNode;
import io.lumoauth.internal.Json;
import io.lumoauth.model.AgentAskResult;
import io.lumoauth.model.AgentConnection;
import io.lumoauth.model.AgentEnrollment;
import io.lumoauth.model.EnrollmentCapability;
import io.lumoauth.model.EnrollmentPoll;
import io.lumoauth.model.EnrollmentRequest;
import io.lumoauth.model.EnrollmentStart;
import io.lumoauth.model.ConnectionToken;
import io.lumoauth.model.WorkloadToken;
import io.lumoauth.model.AgentBudget;
import io.lumoauth.model.AgentIdentity;
import io.lumoauth.model.AgentMcpToolDecision;
import io.lumoauth.model.AgentRegistration;
import io.lumoauth.model.RegisterAgentRequest;
import io.lumoauth.model.ToolCallReceipt;
import io.lumoauth.model.UsageReportResult;
import io.lumoauth.model.UserInfo;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Agent identity: the Ask API for preflight authorization, self-inspection,
 * and registration.
 *
 * <pre>{@code
 * AgentAskResult decision = lumo.agents().ask("document:read", Map.of("id", "doc_99"));
 * if (!decision.allowed()) { throw new IllegalStateException(decision.reason()); }
 * }</pre>
 */
public final class AgentsResource {

    private final HttpTransport http;
    private final AuthResource auth;

    public AgentsResource(HttpTransport http, AuthResource auth) {
        this.http = http;
        this.auth = auth;
    }

    /**
     * Asks whether the agent may perform an action. Writes an audit record either way.
     * {@code ip}, {@code userAgent}, {@code requestMethod} and {@code requestPath} in the context always
     * describe the request LumoAuth received; values you pass under those names are kept under {@code pep}.
     */
    public AgentAskResult ask(String action) {
        return ask(action, null);
    }

    public AgentAskResult ask(String action, Map<String, Object> context) {
        return ask(action, context, null);
    }

    /**
     * {@link #ask(String, Map)} with a W3C {@code traceparent} for this one call, for example
     * {@code 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01}. LumoAuth writes its trace ID into
     * the audit entries of the decision, so they line up with the agent's own trace. Every request
     * carries a {@code traceparent} also without this argument: see {@link io.lumoauth.TraceContext}.
     * A value that is not valid is not sent, and the client's other sources are asked.
     */
    public AgentAskResult ask(String action, Map<String, Object> context, String traceparent) {
        AgentAskResult result = Json.convert(askNode(action, context, traceparent), AgentAskResult.class, "agents.ask");
        if (result == null) {
            throw new LumoAuthValidationException("the Ask API returned no decision");
        }
        return result;
    }

    private JsonNode askNode(String action, Map<String, Object> context, String traceparent) {
        if (action == null || action.isBlank()) {
            throw new LumoAuthValidationException("an action is required");
        }
        ApiRequest request = ApiRequest.empty().traceparent(traceparent);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("action", action);
        if (context != null && !context.isEmpty()) {
            body.put("context", context);
        }
        return http.callNode(Routes.AGENTS_ASK, null, request.withJson(body));
    }

    // ── Token Vault ───────────────────────────────────────────────────

    /**
     * The Token Vault connections that the calling agent may use, with their grant state. Agent
     * credentials only; no secret is returned.
     */
    public List<AgentConnection> listConnections() {
        JsonNode node = http.callNode(Routes.AGENTS_LIST_CONNECTIONS, null, ApiRequest.empty());
        List<AgentConnection> out = new ArrayList<>();
        JsonNode items = node == null ? null : node.has("connections") ? node.get("connections") : node.get("data");
        if (items != null && items.isArray()) {
            for (JsonNode item : items) {
                out.add(Json.convert(item, AgentConnection.class, "agents.listConnections"));
            }
        }
        return List.copyOf(out);
    }

    /**
     * A live access token of an outside API for a machine connection. Never log it. A narrowed agent
     * token, a portal test token or a spent budget is refused ({@code insufficient_scope},
     * {@code test_token_not_accepted}, {@code budget_exceeded}).
     *
     * @throws io.lumoauth.errors.LumoAuthNotFoundException {@code connection_not_found} or {@code grant_not_found}
     * @throws io.lumoauth.errors.LumoAuthPermissionDeniedException {@code agent_not_allowed}, {@code connection_disabled}, ...
     */
    public ConnectionToken getConnectionToken(String connectionId) {
        return getConnectionToken(connectionId, null);
    }

    /**
     * {@link #getConnectionToken(String)} for a user-delegated connection: the token of the account that
     * {@code userId} (a user ID or e-mail address) linked. Issued only when the agent may act on behalf
     * of users and that user allowed this agent on the grant ({@code delegation_not_permitted},
     * {@code delegation_not_allowed}); an unknown user gets {@code grant_not_found}.
     */
    public ConnectionToken getConnectionToken(String connectionId, String userId) {
        if (connectionId == null || connectionId.isBlank()) {
            throw new LumoAuthValidationException("a connection ID is required");
        }
        Map<String, Object> body = new LinkedHashMap<>();
        if (userId != null && !userId.isBlank()) {
            body.put("user_id", userId);
        }
        ConnectionToken token = http.call(Routes.AGENTS_GET_CONNECTION_TOKEN, Map.of("connectionId", connectionId),
            ApiRequest.json(body), ConnectionToken.class);
        if (token == null || token.accessToken() == null || token.accessToken().isEmpty()) {
            throw new LumoAuthValidationException("the token vault returned no access_token");
        }
        return token;
    }

    // ── Workload attestation ──────────────────────────────────────────

    /**
     * Workload attestation: trades the workload's own OIDC token (GitHub Actions, GCP, AWS, Kubernetes,
     * Azure, SPIFFE, ...) for a short-lived access token of the agent, with no client secret anywhere. No
     * credential of this client is sent. With a DPoP signer on the client, the request carries a proof
     * (one retry on {@code use_dpop_nonce}) and the token comes back bound to the key ({@code DPoP}).
     *
     * <pre>{@code
     * LumoAuth lumo = LumoAuth.builder().orgId("acme-corp").withoutCredential().dpop(DpopProofSigner.generate()).build();
     * WorkloadToken token = lumo.agents().attest("agt_0123456789abcdef", System.getenv("ACTIONS_ID_TOKEN"));
     * }</pre>
     *
     * @param scopes optionally fewer scope values than the agent's capabilities; a value that the agent
     *               does not hold is {@code 400 invalid_scope}
     */
    public WorkloadToken attest(String agentId, String attestationToken, String... scopes) {
        if (agentId == null || agentId.isBlank() || attestationToken == null || attestationToken.isBlank()) {
            throw new LumoAuthValidationException("an agent ID and an attestation token are required");
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("attestation_token", attestationToken);
        if (scopes != null && scopes.length > 0) {
            body.put("scope", io.lumoauth.model.Models.joinScopes(List.of(scopes)));
        }
        WorkloadToken token = http.call(Routes.AGENTS_ATTEST, Map.of("agentId", agentId),
            ApiRequest.json(body).noAuth().dpopProof(), WorkloadToken.class);
        if (token == null || token.accessToken() == null || token.accessToken().isEmpty()) {
            throw new LumoAuthValidationException("the attestation endpoint returned no access_token");
        }
        return token;
    }

    /**
     * Report the model tokens and cost that the agent used.
     *
     * <p>LumoAuth does not see the agent's model calls, so token and cost limits
     * ({@code max_tokens_per_day}, {@code max_cost_per_month_usd}, ...) count only the usage
     * reported here. Report after each model call, or batch a few. The report is not a metered
     * call and is accepted when the budget is spent; the result's budget says whether it is.
     * Agent credentials only.
     *
     * @param tokens  model tokens since the last report (0 or more)
     * @param costUsd cost in USD since the last report (0 or more)
     */
    public UsageReportResult reportUsage(long tokens, double costUsd) {
        if (tokens < 0) {
            throw new LumoAuthValidationException("tokens must not be negative");
        }
        if (costUsd < 0 || !Double.isFinite(costUsd)) {
            throw new LumoAuthValidationException("costUsd must be a non-negative number");
        }
        if (tokens == 0 && costUsd == 0) {
            throw new LumoAuthValidationException("report tokens or costUsd greater than zero");
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("tokens", tokens);
        body.put("cost_usd", costUsd);
        return http.call(Routes.AGENTS_REPORT_USAGE, null, ApiRequest.json(body), UsageReportResult.class);
    }

    /**
     * {@link #ask} reduced to a boolean. True only when LumoAuth answers with the JSON boolean
     * {@code "allowed": true}. A deny, a missing member and a value of another type are false. A failed
     * call (an error status, a spent budget, no connection) throws, so it is never read as permission.
     */
    public boolean isAllowed(String action) {
        return isAllowed(action, null);
    }

    public boolean isAllowed(String action, Map<String, Object> context) {
        return Json.isTrue(askNode(action, context, null), "allowed");
    }

    /**
     * The calling agent's own identity, capabilities, and workspace. For an agent credential the
     * capabilities are the agent's capability roles; a user access token without {@code authz:read}
     * gets an empty list.
     */
    public AgentIdentity me() {
        return http.call(Routes.AGENTS_ME, null, null, AgentIdentity.class);
    }

    /**
     * Asks whether the calling agent may run one tool on a registered MCP server. Use the agent's own
     * credential (an agent access token or an {@code agk_} key). A deny returns {@code allowed == false}
     * and does not throw. An unknown server throws {@link io.lumoauth.errors.LumoAuthNotFoundException}.
     *
     * @param serverId the registered MCP server ID, e.g. {@code mcp_0123456789abcdef01234567}, not its URL
     * @param tool     the tool name, at most 80 bytes of UTF-8, without {@code / : # *} and without a
     *                 control character
     */
    public AgentMcpToolDecision authorizeMcpTool(String serverId, String tool) {
        McpResource.requireToolPart("server ID", serverId);
        McpResource.requireToolName(tool);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("server_id", serverId);
        body.put("tool", tool);
        return McpResource.decision(http, Routes.AGENTS_AUTHORIZE_MCP_TOOL, null, body, AgentMcpToolDecision.class);
    }

    /** Creates or updates the agent's record in the organization directory. */
    public AgentRegistration register(RegisterAgentRequest params) {
        return http.call(Routes.AGENTS_REGISTER, null, ApiRequest.json(params.toBody()), AgentRegistration.class);
    }

    /** The agent's claims from the UserInfo endpoint: capabilities and the budget policy. */
    public UserInfo info() {
        return auth.userinfo();
    }

    /** The capability slugs granted to the agent. */
    public List<String> capabilities() {
        return info().capabilities();
    }

    /** The agent's budget policy; {@link AgentBudget#NONE} when there is none. */
    public AgentBudget budget() {
        AgentBudget budget = info().budgetPolicy();
        return budget == null ? AgentBudget.NONE : budget;
    }

    // ── Tool-call receipts ────────────────────────────────────────────

    /** The most receipts that one request carries. */
    public static final int TOOL_CALL_RECEIPTS_PER_REQUEST = 50;

    /**
     * Tells LumoAuth which tool calls the agent made and how each was decided, so that the audit trail
     * holds one entry per call. A receipt holds no arguments and no results. The SDK sends receipts
     * only when you call this method. Agent credentials only.
     *
     * <p>A list of more than 50 receipts goes out as several requests, in order. An empty list makes
     * no request. Every receipt is checked before the first request. The method does not try again
     * and keeps no queue: an error of a request is thrown, and the receipts of that request and of the
     * later ones were not recorded.
     *
     * @return how many receipts LumoAuth recorded
     * @throws LumoAuthValidationException a receipt that is not valid (before any request)
     */
    public int reportToolCalls(List<ToolCallReceipt> receipts) {
        if (receipts == null || receipts.isEmpty()) {
            return 0;
        }
        List<Map<String, Object>> calls = new ArrayList<>();
        for (ToolCallReceipt receipt : receipts) {
            if (receipt == null) {
                throw new LumoAuthValidationException("a tool-call receipt must not be null");
            }
            calls.add(receipt.toBody());
        }
        int recorded = 0;
        for (int from = 0; from < calls.size(); from += TOOL_CALL_RECEIPTS_PER_REQUEST) {
            List<Map<String, Object>> chunk = calls.subList(from, Math.min(from + TOOL_CALL_RECEIPTS_PER_REQUEST, calls.size()));
            JsonNode answer = http.callNode(Routes.AGENTS_REPORT_TOOL_CALLS, null, ApiRequest.json(Map.of("calls", chunk)));
            JsonNode count = answer == null ? null : answer.get("recorded");
            if (count != null && count.isIntegralNumber()) {
                recorded += count.intValue();
            }
        }
        return recorded;
    }

    /** {@link #reportToolCalls(List)} for a few receipts. */
    public int reportToolCalls(ToolCallReceipt... receipts) {
        return reportToolCalls(receipts == null ? List.of() : java.util.Arrays.asList(receipts));
    }

    // ── Enrollment by code ────────────────────────────────────────────

    private static final List<String> ENROLLMENT_HOSTS = List.of("other", "openclaw", "hermes");
    private static final int ENROLLMENT_TEXT_LIMIT = 100;
    private static final int ENROLLMENT_CAPABILITY_LIMIT = 200;

    /**
     * Starts an agent enrollment: the machine sends the public key of a key pair that it created, and
     * gets a code that a signed-in person approves on the portal page. The request carries no
     * credential. Most applications call {@code LumoAgent.enroll}, which also creates the key, waits
     * for the approval and stores the result.
     *
     * <p>The enrollment code of the answer is the secret of the flow. Use it for
     * {@link #pollEnrollment} only.
     *
     * @throws LumoAuthValidationException before any request: no name or a name of more than 100
     *                                     characters, an unknown host, no public key, an empty
     *                                     capability list, more than 200 capabilities, a repeated
     *                                     scope, or a scope with a dot and no colon
     */
    public EnrollmentStart startEnrollment(EnrollmentRequest request) {
        if (request == null) {
            throw new LumoAuthValidationException("an enrollment request is required");
        }
        JsonNode node = http.callNode(Routes.AGENTS_START_ENROLLMENT, null,
            ApiRequest.json(enrollmentBody(request)).noCredentials());
        EnrollmentStart start = Json.convert(node, EnrollmentStart.class, "enrollment start");
        if (isBlank(start.enrollmentCode()) || isBlank(start.userCode()) || isBlank(start.verificationUri())) {
            throw new LumoAuthValidationException(
                "the server did not return an enrollment code, a user code and a verification address");
        }
        return start;
    }

    /** The JSON body of the start request. Only public members of the key are in it. */
    static Map<String, Object> enrollmentBody(EnrollmentRequest request) {
        if (isBlank(request.name())) {
            throw new LumoAuthValidationException("name is required for an enrollment");
        }
        if (request.name().length() > ENROLLMENT_TEXT_LIMIT) {
            throw new LumoAuthValidationException("name must have at most 100 characters");
        }
        if (request.hostLabel() != null && request.hostLabel().length() > ENROLLMENT_TEXT_LIMIT) {
            throw new LumoAuthValidationException("hostLabel must have at most 100 characters");
        }
        String host = isBlank(request.host()) ? EnrollmentRequest.HOST_OTHER : request.host();
        if (!ENROLLMENT_HOSTS.contains(host)) {
            throw new LumoAuthValidationException("host must be one of other, openclaw and hermes");
        }
        io.lumoauth.aauth.Jwk key = request.publicKey();
        if (key == null || isBlank(key.kty())) {
            throw new LumoAuthValidationException("the public key of the agent is required for an enrollment");
        }
        List<EnrollmentCapability> capabilities = request.capabilities();
        if (capabilities.isEmpty()) {
            throw new LumoAuthValidationException("an enrollment needs at least one capability, such as \"invoices:read\"");
        }
        if (capabilities.size() > ENROLLMENT_CAPABILITY_LIMIT) {
            throw new LumoAuthValidationException("an enrollment takes at most 200 capabilities");
        }
        List<Map<String, Object>> list = new ArrayList<>();
        java.util.Set<String> seen = new java.util.HashSet<>();
        for (EnrollmentCapability capability : capabilities) {
            String scope = capability == null ? null : capability.scope();
            if (isBlank(scope)) {
                throw new LumoAuthValidationException("a capability needs a scope, written <resource>:<action>");
            }
            if (scope.contains(".") && !scope.contains(":")) {
                throw new LumoAuthValidationException("the capability \"" + scope + "\" must be written <resource>:<action>, "
                    + "with a colon: \"" + scope.replaceFirst("\\.", ":") + "\"");
            }
            if (!seen.add(scope)) {
                throw new LumoAuthValidationException("the capability \"" + scope + "\" is listed twice");
            }
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("scope", scope);
            entry.put("risk", isBlank(capability.risk()) ? "read" : capability.risk());
            entry.put("label", isBlank(capability.label()) ? scope : capability.label());
            entry.put("checked", capability.checked());
            list.add(entry);
        }
        // The key is copied member by member: a private member cannot reach the request.
        Map<String, Object> jwk = new LinkedHashMap<>();
        jwk.put("kty", key.kty());
        putIfPresent(jwk, "crv", key.crv());
        putIfPresent(jwk, "x", key.x());
        putIfPresent(jwk, "y", key.y());
        putIfPresent(jwk, "n", key.n());
        putIfPresent(jwk, "e", key.e());
        jwk.put("kid", isBlank(key.kid()) ? new io.lumoauth.aauth.Jwk(key.kty(), key.crv(), key.x(), key.y(), key.n(), key.e(),
            null, null, null).thumbprint() : key.kid());
        jwk.put("use", "sig");
        jwk.put("alg", isBlank(key.alg()) ? "ES256" : key.alg());

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("name", request.name());
        body.put("host", host);
        if (!isBlank(request.hostLabel())) {
            body.put("host_label", request.hostLabel());
        }
        body.put("jwks", Map.of("keys", List.of(jwk)));
        body.put("capabilities", list);
        body.put("delegation", request.delegation());
        return body;
    }

    /**
     * One poll of an agent enrollment. The request carries no credential.
     *
     * @param enrollmentCode the enrollment code of {@link #startEnrollment}
     * @return the result when the person approved; else the state {@code PENDING} or {@code SLOW_DOWN}
     * @throws io.lumoauth.errors.LumoAuthApprovalDeniedException  the person refused
     * @throws io.lumoauth.errors.LumoAuthApprovalTimeoutException the enrollment expired, or its
     *                                                             result was fetched before
     * @throws LumoAuthValidationException                         an approved answer without an agent id,
     *                                                             an issuer or a token endpoint
     */
    public EnrollmentPoll pollEnrollment(String enrollmentCode) {
        if (isBlank(enrollmentCode)) {
            throw new LumoAuthValidationException("enrollmentCode is required");
        }
        JsonNode node;
        try {
            node = http.callNode(Routes.AGENTS_POLL_ENROLLMENT, null,
                ApiRequest.json(Map.of("enrollment_code", enrollmentCode)).noCredentials());
        } catch (io.lumoauth.errors.LumoAuthApiException e) {
            String code = e.code() == null ? "" : e.code();
            switch (code) {
                case "authorization_pending":
                    return new EnrollmentPoll(EnrollmentPoll.Status.PENDING, null);
                case "slow_down":
                    return new EnrollmentPoll(EnrollmentPoll.Status.SLOW_DOWN, null);
                case "access_denied":
                    throw new io.lumoauth.errors.LumoAuthApprovalDeniedException(
                        "the person refused the agent enrollment", e);
                case "expired_token":
                    throw new io.lumoauth.errors.LumoAuthApprovalTimeoutException(
                        "the agent enrollment expired before a person approved it, or its result was fetched before", e);
                default:
                    // The enrollment code is a secret of the flow: an answer that repeats it is not passed on.
                    if (String.valueOf(e.body()).contains(enrollmentCode) || String.valueOf(e.getMessage()).contains(enrollmentCode)) {
                        throw io.lumoauth.errors.LumoAuthApiException.of(e.statusCode(), e.code(),
                            "HTTP " + e.statusCode() + ": the enrollment poll was refused", null, null);
                    }
                    throw e;
            }
        }
        if (!hasText(node, "agent_id") || !hasText(node, "issuer") || !hasText(node, "token_endpoint")) {
            throw new LumoAuthValidationException(
                "the enrollment answer has no agent_id, issuer or token_endpoint: nothing was stored");
        }
        return new EnrollmentPoll(EnrollmentPoll.Status.APPROVED, Json.convert(node, AgentEnrollment.class, "agent enrollment"));
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    private static boolean hasText(JsonNode node, String member) {
        JsonNode value = node == null ? null : node.get(member);
        return value != null && value.isTextual() && !value.textValue().isBlank();
    }

    private static void putIfPresent(Map<String, Object> target, String name, Object value) {
        if (value != null) {
            target.put(name, value);
        }
    }
}
