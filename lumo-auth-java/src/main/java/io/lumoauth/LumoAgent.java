package io.lumoauth;

import com.fasterxml.jackson.databind.JsonNode;
import io.lumoauth.errors.LumoAuthBudgetExceededException;
import io.lumoauth.errors.LumoAuthConfigException;
import io.lumoauth.errors.LumoAuthPermissionDeniedException;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.jose.ClientAssertionSigner;
import io.lumoauth.jose.DpopProofSigner;
import io.lumoauth.model.AgentAskResult;
import io.lumoauth.model.AgentConnection;
import io.lumoauth.model.ClientAuthentication;
import io.lumoauth.model.ConnectionToken;
import io.lumoauth.model.AgentBudget;
import io.lumoauth.model.AgentIdentity;
import io.lumoauth.model.AgentMcpToolDecision;
import io.lumoauth.model.AgentRegistration;
import io.lumoauth.model.RedeemWorkloadGrantRequest;
import io.lumoauth.model.RegisterAgentRequest;
import io.lumoauth.model.TokenResponse;
import io.lumoauth.model.UsageReportResult;
import io.lumoauth.model.UserInfo;
import io.lumoauth.model.WorkloadGrant;
import io.lumoauth.model.WorkloadGrantRequest;
import io.lumoauth.resources.AgentsResource;
import io.lumoauth.resources.ApprovalsResource;
import io.lumoauth.resources.DelegationResource;
import io.lumoauth.resources.JitResource;
import io.lumoauth.resources.McpResource;
import io.lumoauth.resources.PermissionsResource;

import java.net.http.HttpClient;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.locks.ReentrantLock;

/**
 * The client for an AI agent acting under its own identity.
 *
 * <p>It owns an OAuth 2.0 client-credentials token and refreshes it
 * transparently, so no call has to be preceded by an explicit login:
 *
 * <pre>{@code
 * LumoAgent agent = LumoAgent.fromEnvironment(); // AGENT_CLIENT_ID, AGENT_CLIENT_SECRET, LUMOAUTH_*
 *
 * boolean allowed = agent.isAllowed("document:read", Map.of("id", "doc_99"));
 * agent.requireCapability("web:search");          // throws LumoAuthPermissionDeniedException
 * ApprovalResult approval = agent.approvals().require(
 *     ApprovalRequest.builder("wire-001", "Wire $4,500 to INV-7741", "ada@acme.com")
 *         .impact(ApprovalImpact.HIGH).build());
 * }</pre>
 *
 * An agent registered with the <b>Private key JWT</b> identity type has no secret: give it its key
 * ({@link Builder#privateKey(ClientAssertionSigner)}, or {@code AGENT_PRIVATE_KEY} and {@code AGENT_KEY_ID}),
 * and every token request carries a new signed client assertion. With a DPoP signer
 * ({@link Builder#dpop}) every token is bound to that key and every call carries a proof.
 *
 * For the AAuth protocol (cryptographic agent identity and RFC 9421 message
 * signing) use {@link io.lumoauth.aauth.AAuthClient} instead.
 *
 * <p>A {@code LumoAgent} is safe for concurrent use; concurrent callers share
 * one in-flight token request, and the token is renewed a minute before it expires.
 */
public final class LumoAgent implements ConfidentialClient {

    public static final String ENV_CLIENT_ID = "AGENT_CLIENT_ID";
    public static final String ENV_CLIENT_SECRET = "AGENT_CLIENT_SECRET";
    /** The PEM private key of a {@code private_key_jwt} agent. */
    public static final String ENV_PRIVATE_KEY = "AGENT_PRIVATE_KEY";
    /** The {@code kid} of the registered public key of a {@code private_key_jwt} agent. */
    public static final String ENV_KEY_ID = "AGENT_KEY_ID";

    /** Subtracted from expires_in so the agent refreshes before the token actually expires. */
    static final Duration REFRESH_BUFFER = Duration.ofSeconds(60);

    private final String baseUrl;
    private final String customDomain;
    private final String orgId;
    private final String clientId;
    private final String clientSecret;
    private final String redirectUri;
    private final List<String> scopes;
    private final ClientAssertionSigner assertionSigner;
    private final DpopProofSigner dpop;
    private final LumoAuth client;

    private final ReentrantLock refreshLock = new ReentrantLock();
    private volatile String accessToken;
    private volatile Instant refreshAt = Instant.EPOCH;
    private volatile List<String> tokenScopes = List.of();
    private volatile String tokenType;
    private volatile AgentIdentity identity;
    private volatile UserInfo info;

    private LumoAgent(Builder b) {
        String url = firstNonBlank(b.baseUrl, System.getenv(LumoAuth.ENV_BASE_URL), LumoAuth.DEFAULT_BASE_URL);
        while (url.endsWith("/")) {
            url = url.substring(0, url.length() - 1);
        }
        String domain = firstNonBlank(b.customDomain, System.getenv(LumoAuth.ENV_CUSTOM_DOMAIN), null);
        this.orgId = firstNonBlank(b.orgId, System.getenv(LumoAuth.ENV_ORG_ID), null);
        this.clientId = firstNonBlank(b.clientId, System.getenv(ENV_CLIENT_ID), null);
        if (b.assertionSigner != null) {
            this.assertionSigner = b.assertionSigner;
        } else {
            String pem = firstNonBlank(b.privateKeyPem, b.clientSecret == null ? System.getenv(ENV_PRIVATE_KEY) : null, null);
            this.assertionSigner = pem == null ? null
                : ClientAssertionSigner.fromPem(pem, firstNonBlank(b.keyId, System.getenv(ENV_KEY_ID), null));
        }
        // A private key JWT agent has no secret: an AGENT_CLIENT_SECRET left in the environment must
        // not become a second method.
        this.clientSecret = assertionSigner != null ? b.clientSecret
            : firstNonBlank(b.clientSecret, System.getenv(ENV_CLIENT_SECRET), null);
        this.redirectUri = b.redirectUri;
        this.scopes = b.scopes == null ? List.of() : List.copyOf(b.scopes);
        this.dpop = b.dpop;
        if (clientId == null || clientSecret == null && assertionSigner == null) {
            throw new LumoAuthConfigException(
                "agent credentials are required: set AGENT_CLIENT_ID and AGENT_CLIENT_SECRET (or AGENT_PRIVATE_KEY "
                    + "for a private key JWT agent), or pass clientId with clientSecret or privateKey to the builder");
        }
        if (clientSecret != null && assertionSigner != null) {
            throw new LumoAuthConfigException("pass clientSecret or privateKey, not both: an agent authenticates with one method");
        }
        LumoAuth.Builder clientBuilder = LumoAuth.builder()
            .baseUrl(url)
            .customDomain(domain)
            .orgId(orgId)
            .apiKey(null)
            .tokenProvider(this::accessToken)
            .timeout(b.timeout)
            .httpClient(b.httpClient)
            .skipCertValidation(b.skipCertValidation)
            .dpop(b.dpop);
        if (b.userAgent != null) {
            clientBuilder.userAgent(b.userAgent);
        }
        this.client = clientBuilder.build();
        // With a custom domain the client's base URL is that domain.
        this.baseUrl = client.baseUrl();
        this.customDomain = client.customDomain().orElse(null);
    }

    public static Builder builder() {
        return new Builder();
    }

    /** An agent configured entirely from environment variables. */
    public static LumoAgent fromEnvironment() {
        return builder().build();
    }

    // ── Namespaces ────────────────────────────────────────────────────

    public AgentsResource agents() {
        return client.agents();
    }

    public JitResource jit() {
        return client.jit();
    }

    public DelegationResource delegation() {
        return client.delegation();
    }

    public ApprovalsResource approvals() {
        return client.approvals();
    }

    public McpResource mcp() {
        return client.mcp();
    }

    public PermissionsResource permissions() {
        return client.permissions();
    }

    /** The underlying general-purpose client, for the other namespaces (Zanzibar, ABAC, Auth) and the escape hatch. */
    public LumoAuth client() {
        return client;
    }

    /** The address that every request goes to: the custom domain when one is set, else the instance URL. */
    @Override
    public String baseUrl() {
        return baseUrl;
    }

    /** The organization's custom domain as {@code https://host[:port]}, or null when none is set. */
    @Override
    public String customDomain() {
        return customDomain;
    }

    @Override
    public String orgId() {
        return orgId;
    }

    @Override
    public String clientId() {
        return clientId;
    }

    /** The agent's client secret, or null for a {@code private_key_jwt} agent. */
    @Override
    public String clientSecret() {
        return clientSecret;
    }

    /** The organization's issuer: the audience of the agent's client assertions. */
    public String issuer() {
        return client.issuer();
    }

    /**
     * How this agent authenticates at LumoAuth's OAuth endpoints: its secret, or a new client assertion
     * per request. Use it where an agent authenticates as a client, for example to introspect a token:
     * {@code agent.client().auth().introspect(token, agent.clientAuthentication())}.
     */
    public ClientAuthentication clientAuthentication() {
        return assertionSigner != null
            ? ClientAuthentication.privateKeyJwt(clientId, assertionSigner)
            : ClientAuthentication.secretPost(clientId, clientSecret);
    }

    /** A new {@code private_key_jwt} client assertion for the organization's issuer (single use). */
    public String createClientAssertion() {
        if (assertionSigner == null) {
            throw new LumoAuthConfigException("this agent authenticates with a client secret, not a private key");
        }
        return assertionSigner.create(clientId, issuer());
    }

    /** The DPoP signer of this agent, or null. */
    @Override
    public DpopProofSigner dpop() {
        return dpop;
    }

    public String redirectUri() {
        return redirectUri;
    }

    // ── Authentication ────────────────────────────────────────────────

    /**
     * Performs the client-credentials grant and caches the token. Every API call
     * does this on demand, so call it directly only to fail fast at startup or to
     * request non-default scopes.
     */
    public String authenticate(String... requestedScopes) {
        List<String> requested = requestedScopes == null || requestedScopes.length == 0
            ? scopes : Arrays.asList(requestedScopes);
        TokenResponse token = client.auth().clientCredentials(clientAuthentication(), requested);
        Duration expiresIn = token.expiresIn() > 0 ? Duration.ofSeconds(token.expiresIn()) : Duration.ofHours(1);
        refreshLock.lock();
        try {
            this.accessToken = token.accessToken();
            this.refreshAt = Instant.now().plus(expiresIn).minus(REFRESH_BUFFER);
            this.tokenScopes = token.scopes();
            this.tokenType = token.tokenType() == null || token.tokenType().isBlank() ? "Bearer" : token.tokenType();
            return token.accessToken();
        } finally {
            refreshLock.unlock();
        }
    }

    /**
     * A valid access token, authenticating or refreshing when the cached one is
     * missing or within a minute of expiry. Doubles as the token provider for the
     * underlying client. Concurrent callers collapse onto a single token request.
     */
    @Override
    public String accessToken() {
        String cached = cachedToken();
        if (cached != null) {
            return cached;
        }
        refreshLock.lock();
        try {
            cached = cachedToken();
            if (cached != null) {
                return cached;
            }
            return authenticate(tokenScopes.toArray(new String[0]));
        } finally {
            refreshLock.unlock();
        }
    }

    private String cachedToken() {
        String token = accessToken;
        return token != null && !token.isEmpty() && Instant.now().isBefore(refreshAt) ? token : null;
    }

    /** The scopes granted by the last authentication. */
    public List<String> tokenScopes() {
        return tokenScopes;
    }

    /**
     * The {@code token_type} of the last authentication: {@code DPoP} when the token is bound to the
     * agent's DPoP key, else {@code Bearer}; null before the first one.
     */
    public String tokenType() {
        return tokenType;
    }

    // ── Ask API and self-inspection ───────────────────────────────────

    /** Asks whether the agent may perform an action: the preflight check before an LLM tool call. */
    public AgentAskResult ask(String action, Map<String, Object> context) {
        return client.agents().ask(action, context);
    }

    public AgentAskResult ask(String action) {
        return ask(action, null);
    }

    /** {@link #ask(String, Map)} with the W3C {@code traceparent} of the current span, for the audit trail. */
    public AgentAskResult ask(String action, Map<String, Object> context, String traceparent) {
        return client.agents().ask(action, context, traceparent);
    }

    /** {@link #ask} reduced to a boolean. */
    public boolean isAllowed(String action, Map<String, Object> context) {
        return ask(action, context).allowed();
    }

    public boolean isAllowed(String action) {
        return isAllowed(action, null);
    }

    /** The agent's own identity, capabilities, and workspace, cached after the first call. */
    public AgentIdentity identity() {
        return identity(false);
    }

    public AgentIdentity identity(boolean refresh) {
        AgentIdentity cached = identity;
        if (cached != null && !refresh) {
            return cached;
        }
        AgentIdentity fresh = client.agents().me();
        identity = fresh;
        return fresh;
    }

    /**
     * Report the model tokens and cost that the agent just used, for example the usage that the
     * model provider returned. LumoAuth does not see model calls, so token and cost limits count
     * only reported usage. The budget in the result also replaces the cached one, so
     * {@link #checkBudget()} reflects the report without another request.
     *
     * <pre>{@code
     * agent.reportUsage(response.usage().totalTokens(), 0.0042);
     * agent.checkBudget();   // LumoAuthBudgetExceededException once the budget is spent
     * }</pre>
     */
    public UsageReportResult reportUsage(long tokens, double costUsd) {
        UsageReportResult result = client.agents().reportUsage(tokens, costUsd);
        UserInfo cached = info;
        if (cached != null) {
            info = cached.withBudgetPolicy(result.budget());
        }
        return result;
    }

    /** The agent's UserInfo claims (capabilities, budget policy), cached after the first call. */
    public UserInfo info() {
        return info(false);
    }

    public UserInfo info(boolean refresh) {
        UserInfo cached = info;
        if (cached != null && !refresh) {
            return cached;
        }
        UserInfo fresh = client.agents().info();
        info = fresh;
        return fresh;
    }

    /** The agent's capability slugs. */
    public List<String> capabilities() {
        return info().capabilities();
    }

    /**
     * Whether the agent holds a capability. Names match as on the server:
     * {@code "Web:Search"} matches the held {@code web:search}, and a
     * held {@code web:*} covers it (see {@link Capabilities#covers}). This checks
     * only the agent's registered capabilities; the Ask API ({@link #ask}) also
     * applies your policies and the token's scope.
     */
    public boolean hasCapability(String capability) {
        return Capabilities.anyCovers(capabilities(), capability);
    }

    /**
     * The guard for a capability-gated method: returns normally when the agent
     * holds the capability and throws {@link LumoAuthPermissionDeniedException}
     * (with status 0, since no request was made) when it does not.
     *
     * <pre>{@code
     * agent.requireCapability("web:search");
     * }</pre>
     */
    public void requireCapability(String capability) {
        if (!hasCapability(capability)) {
            throw LumoAuthPermissionDeniedException.local(
                "agent lacks the required capability " + capability
                    + " - update the agent registration to include it");
        }
    }

    /** The agent's budget policy; {@link AgentBudget#NONE} when there is none. */
    public AgentBudget budget() {
        AgentBudget budget = info().budgetPolicy();
        return budget == null ? AgentBudget.NONE : budget;
    }

    /**
     * Throws {@link LumoAuthBudgetExceededException} when the agent's daily token
     * budget is spent. Budget state is cached with the rest of the agent info;
     * call {@code info(true)} first for a live reading.
     */
    public void checkBudget() {
        AgentBudget budget = budget();
        if (budget.exhausted()) {
            throw new LumoAuthBudgetExceededException(budget);
        }
    }

    /** Creates or updates this agent's record in the organization directory, using its own client ID when the request has none. */
    public AgentRegistration register(RegisterAgentRequest params) {
        RegisterAgentRequest request = params.clientId() == null || params.clientId().isBlank()
            ? params.withClientId(clientId) : params;
        return client.agents().register(request);
    }

    /**
     * Exchanges the agent's token for one bound to a secured MCP server. The server ID is the MCP server's
     * registered Resource URI (its https URL and RFC 8707 resource identifier), e.g.
     * {@code https://mcp.example.com/mcp}. The token names exactly one MCP server and works only at that
     * server: LumoAuth's own API rejects it. With a DPoP signer ({@link Builder#dpop}) the token is bound
     * to the key; {@link io.lumoauth.mcp.McpAuthorization} presents it with proofs.
     */
    public String mcpToken(String serverId) {
        return client.mcp().token(serverId);
    }

    /**
     * Asks whether this agent may run one tool on a registered MCP server. A deny returns
     * {@code allowed == false} and does not throw. See {@link AgentsResource#authorizeMcpTool}.
     *
     * @param serverId the registered MCP server ID, e.g. {@code mcp_0123456789abcdef01234567}, not its URL
     */
    public AgentMcpToolDecision authorizeMcpTool(String serverId, String tool) {
        return client.agents().authorizeMcpTool(serverId, tool);
    }

    // ── Workload Authorization Grant ──────────────────────────────────

    /** {@link #requestWorkloadGrant(String, List)} for every scope that is listed for the authorization server. */
    public WorkloadGrant requestWorkloadGrant(String audience) {
        return requestWorkloadGrant(audience, List.of());
    }

    /**
     * Asks LumoAuth for a grant that names this agent at another authorization server. The organization
     * lists that server under Agents › Agent platforms and names the agents that get a grant for it.
     * Present the grant at the server's token endpoint to get an access token there:
     *
     * <pre>{@code
     * WorkloadGrant grant = agent.requestWorkloadGrant("https://auth.tickets.example");
     * TokenResponse token = agent.redeemWorkloadGrant(RedeemWorkloadGrantRequest
     *     .of(grant, "https://tickets.example/mcp").tokenEndpoint("https://auth.tickets.example/oauth/token"));
     * }</pre>
     *
     * <p>The agent signs in first when it holds no token. Use the token that the agent gets without
     * scopes: LumoAuth refuses a scope-narrowed agent token here. When the agent's token is DPoP-bound
     * the request carries a proof of its key. A grant is valid for a few minutes and works once, so
     * request one each time a token is needed: the agent keeps none.
     *
     * @param audience the issuer identifier of the other authorization server, exactly as it is listed
     *                 (a trailing slash counts)
     * @param scopes   some of the scopes that are listed for that server; null or empty for all of them
     * @throws LumoAuthValidationException an empty audience (before any request)
     * @throws io.lumoauth.errors.LumoAuthApiException LumoAuth refused ({@code invalid_target},
     *                                     {@code invalid_scope}, {@code invalid_grant},
     *                                     {@code budget_exceeded}), or the agent could not sign in
     */
    public WorkloadGrant requestWorkloadGrant(String audience, List<String> scopes) {
        if (audience == null || audience.isBlank()) {
            throw new LumoAuthValidationException("audience is required: the issuer identifier of the authorization server");
        }
        String token = accessToken();
        WorkloadGrantRequest request = WorkloadGrantRequest.of(token, audience).scopes(scopes);
        // A DPoP-bound agent token is accepted only with a proof of its key; a bearer token needs none.
        return client.auth().requestWorkloadGrant("DPoP".equalsIgnoreCase(tokenType) ? request : request.withoutDpopProof());
    }

    /** {@link #redeemWorkloadGrant(RedeemWorkloadGrantRequest)} at the token endpoint of this agent's own organization. */
    public TokenResponse redeemWorkloadGrant(WorkloadGrant grant, String resource) {
        return redeemWorkloadGrant(RedeemWorkloadGrantRequest.of(grant, resource));
    }

    /** {@link #redeemWorkloadGrant(WorkloadGrant, String)} for a grant that is held as a string. */
    public TokenResponse redeemWorkloadGrant(String assertion, String resource) {
        return redeemWorkloadGrant(RedeemWorkloadGrantRequest.of(assertion, resource));
    }

    /**
     * Presents a grant at a token endpoint and gets an access token for the request's resource: the same
     * call as {@link io.lumoauth.resources.AuthResource#redeemWorkloadGrant(RedeemWorkloadGrantRequest)}.
     * The grant is the only credential, so the agent does not sign in for it. With a DPoP signer
     * ({@link Builder#dpop}) the request carries a proof and the issued token is bound to the agent's key
     * when the server supports DPoP: check {@link TokenResponse#tokenType()}. The answer never holds a
     * refresh token.
     */
    public TokenResponse redeemWorkloadGrant(RedeemWorkloadGrantRequest params) {
        return client.auth().redeemWorkloadGrant(params);
    }

    // ── Token Vault ───────────────────────────────────────────────────

    /** The Token Vault connections that this agent may use. See {@link AgentsResource#listConnections}. */
    public List<AgentConnection> listConnections() {
        return client.agents().listConnections();
    }

    /** A live token of an outside API for a machine connection. Never log it. */
    public ConnectionToken getConnectionToken(String connectionId) {
        return client.agents().getConnectionToken(connectionId);
    }

    /** A live token of the account that {@code userId} linked, for a user-delegated connection. */
    public ConnectionToken getConnectionToken(String connectionId, String userId) {
        return client.agents().getConnectionToken(connectionId, userId);
    }

    // ── Generic requests ──────────────────────────────────────────────

    /** Sends an authenticated request to any endpoint. See {@link LumoAuth#request}. */
    public <T> T request(String method, String path, Object body, Class<T> type) {
        return client.request(method, path, body, type);
    }

    public JsonNode requestNode(String method, String path, Object body) {
        return client.requestNode(method, path, body);
    }

    public HttpResponse<byte[]> requestRaw(String method, String path, Object body) {
        return client.requestRaw(method, path, body);
    }

    static String firstNonBlank(String... values) {
        for (String value : values) {
            if (value != null && !value.isBlank()) {
                return value;
            }
        }
        return null;
    }

    // ── Builder ───────────────────────────────────────────────────────

    /** Builds a {@link LumoAgent}. Every field falls back to an environment variable when left unset. */
    public static final class Builder {
        private String baseUrl;
        private String customDomain;
        private String orgId;
        private String clientId;
        private String clientSecret;
        private ClientAssertionSigner assertionSigner;
        private String privateKeyPem;
        private String keyId;
        private DpopProofSigner dpop;
        private List<String> scopes;
        private String redirectUri;
        private Duration timeout;
        private HttpClient httpClient;
        private boolean skipCertValidation;
        private String userAgent;

        private Builder() {
        }

        /** The LumoAuth instance. Defaults to {@code $LUMOAUTH_URL}, then the cloud instance. */
        public Builder baseUrl(String value) {
            this.baseUrl = value;
            return this;
        }

        /**
         * The organization's custom domain, such as {@code auth.acme.com}. It wins over
         * {@link #baseUrl}, no path then carries the organization, and the org ID is not needed.
         * Defaults to {@code $LUMOAUTH_CUSTOM_DOMAIN}.
         */
        public Builder customDomain(String value) {
            this.customDomain = value;
            return this;
        }

        /** The organization slug. Not needed with a {@link #customDomain}. Defaults to {@code $LUMOAUTH_ORG_ID}. */
        public Builder orgId(String value) {
            this.orgId = value;
            return this;
        }

        /** The agent's OAuth client. Defaults to {@code $AGENT_CLIENT_ID}. */
        public Builder clientId(String value) {
            this.clientId = value;
            return this;
        }

        /** The agent's OAuth secret. Defaults to {@code $AGENT_CLIENT_SECRET}. */
        public Builder clientSecret(String value) {
            this.clientSecret = value;
            return this;
        }

        /**
         * The key of a {@code private_key_jwt} agent: each token request then carries a new client
         * assertion instead of a secret. Register {@code signer.jwks()} on the agent.
         */
        public Builder privateKey(ClientAssertionSigner signer) {
            this.assertionSigner = signer;
            return this;
        }

        /** {@link #privateKey(ClientAssertionSigner)} from a PEM private key. Defaults to {@code $AGENT_PRIVATE_KEY}. */
        public Builder privateKeyPem(String pem) {
            this.privateKeyPem = pem;
            return this;
        }

        /** The {@code kid} of the registered public key, for {@link #privateKeyPem}. Defaults to {@code $AGENT_KEY_ID}. */
        public Builder keyId(String value) {
            this.keyId = value;
            return this;
        }

        /**
         * Binds the agent's tokens to a DPoP key: the client-credentials grant carries a proof, and every
         * call presents the token as {@code DPoP} with a proof. Needed for an agent that LumoAuth issues
         * DPoP-bound tokens only.
         */
        public Builder dpop(DpopProofSigner signer) {
            this.dpop = signer;
            return this;
        }

        /** Scopes requested at authentication. Leave empty to receive the agent's registered defaults. */
        public Builder scopes(List<String> value) {
            this.scopes = value;
            return this;
        }

        public Builder scopes(String... value) {
            this.scopes = value == null ? null : Arrays.asList(value);
            return this;
        }

        /** The OAuth callback for the delegation consent flow. */
        public Builder redirectUri(String value) {
            this.redirectUri = value;
            return this;
        }

        /** The per-request timeout. Default: 30 seconds. */
        public Builder timeout(Duration value) {
            this.timeout = value;
            return this;
        }

        public Builder httpClient(HttpClient value) {
            this.httpClient = value;
            return this;
        }

        /** Local development only. */
        public Builder skipCertValidation(boolean skip) {
            this.skipCertValidation = skip;
            return this;
        }

        public Builder userAgent(String value) {
            this.userAgent = value;
            return this;
        }

        /** Builds the agent. No network call is made until the first request. */
        public LumoAgent build() {
            return new LumoAgent(this);
        }
    }
}
