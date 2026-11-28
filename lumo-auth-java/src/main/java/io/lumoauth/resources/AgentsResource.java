package io.lumoauth.resources;

import io.lumoauth.Routes;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.internal.ApiRequest;
import io.lumoauth.internal.HttpTransport;
import com.fasterxml.jackson.databind.JsonNode;
import io.lumoauth.internal.Json;
import io.lumoauth.model.AgentAskResult;
import io.lumoauth.model.AgentConnection;
import io.lumoauth.model.ConnectionToken;
import io.lumoauth.model.WorkloadToken;
import io.lumoauth.model.AgentBudget;
import io.lumoauth.model.AgentIdentity;
import io.lumoauth.model.AgentMcpToolDecision;
import io.lumoauth.model.AgentRegistration;
import io.lumoauth.model.RegisterAgentRequest;
import io.lumoauth.model.UsageReportResult;
import io.lumoauth.model.UserInfo;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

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

    /** W3C Trace Context: version-traceid-parentid-flags. Version ff and all-zero IDs are invalid. */
    private static final Pattern TRACEPARENT = Pattern.compile("^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$",
        Pattern.CASE_INSENSITIVE);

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
     * {@link #ask(String, Map)} with the W3C {@code traceparent} of the caller's current span, for example
     * {@code 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01}. LumoAuth writes its trace ID into
     * the audit entries of the decision, so they line up with the agent's own trace.
     *
     * @throws LumoAuthValidationException for a malformed {@code traceparent}, before any request
     */
    public AgentAskResult ask(String action, Map<String, Object> context, String traceparent) {
        if (action == null || action.isBlank()) {
            throw new LumoAuthValidationException("an action is required");
        }
        ApiRequest request = ApiRequest.empty();
        if (traceparent != null) {
            request.header("traceparent", checkTraceparent(traceparent));
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("action", action);
        if (context != null && !context.isEmpty()) {
            body.put("context", context);
        }
        return http.call(Routes.AGENTS_ASK, null, request.withJson(body), AgentAskResult.class);
    }

    /** A W3C traceparent value, or a validation exception. */
    static String checkTraceparent(String value) {
        Matcher m = TRACEPARENT.matcher(value);
        if (!m.matches() || m.group(1).equalsIgnoreCase("ff") || m.group(2).matches("0+") || m.group(3).matches("0+")) {
            throw new LumoAuthValidationException(
                "traceparent must be a W3C trace context header: 00-<32 hex trace id>-<16 hex parent id>-<2 hex flags>");
        }
        return value;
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

    /** {@link #ask} reduced to a boolean. */
    public boolean isAllowed(String action) {
        return ask(action, null).allowed();
    }

    public boolean isAllowed(String action, Map<String, Object> context) {
        return ask(action, context).allowed();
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
     * @param tool     the tool name, at most 80 characters, without {@code / : # *}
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
}
