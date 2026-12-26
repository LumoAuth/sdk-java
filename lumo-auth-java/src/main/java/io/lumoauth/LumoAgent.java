package io.lumoauth;

import com.fasterxml.jackson.databind.JsonNode;
import io.lumoauth.errors.LumoAuthBudgetExceededException;
import io.lumoauth.errors.LumoAuthConfigException;
import io.lumoauth.errors.LumoAuthPermissionDeniedException;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.internal.Credentials;
import io.lumoauth.internal.EnrollmentStore;
import io.lumoauth.internal.Env;
import io.lumoauth.internal.HttpTransport;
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
import io.lumoauth.model.BackchannelAuthorization;
import io.lumoauth.model.ToolCallReceipt;
import io.lumoauth.model.TransactionToken;
import io.lumoauth.model.TransactionTokenRequest;
import io.lumoauth.model.UserAuthorizationPoll;
import io.lumoauth.model.UserAuthorizationRequest;
import io.lumoauth.model.UserAuthorizationToken;
import io.lumoauth.model.RedeemWorkloadGrantRequest;
import io.lumoauth.model.RegisterAgentRequest;
import io.lumoauth.model.StoredEnrollment;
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
import java.nio.file.Path;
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
 * LumoAgent agent = LumoAgent.fromEnvironment(); // LUMOAUTH_AGENT_CLIENT_ID, LUMOAUTH_AGENT_CLIENT_SECRET, LUMOAUTH_URL, LUMOAUTH_ORG_ID
 *
 * boolean allowed = agent.isAllowed("document:read", Map.of("id", "doc_99"));
 * agent.requireCapability("web:search");          // throws LumoAuthPermissionDeniedException
 * ApprovalResult approval = agent.approvals().require(
 *     ApprovalRequest.builder("wire-001", "Wire $4,500 to INV-7741", "ada@acme.com")
 *         .impact(ApprovalImpact.HIGH).build());
 * }</pre>
 *
 * An agent registered with the <b>Private key JWT</b> identity type has no secret: give it its key
 * ({@link Builder#privateKey(ClientAssertionSigner)}, or {@code LUMOAUTH_AGENT_PRIVATE_KEY} and {@code LUMOAUTH_AGENT_KEY_ID}),
 * and every token request carries a new signed client assertion. An agent that has no secret and no
 * key in its configuration loads the enrollment that {@link #enroll} stored on this machine. With a DPoP signer
 * ({@link Builder#dpop}) every token is bound to that key and every call carries a proof.
 *
 * For the AAuth protocol (cryptographic agent identity and RFC 9421 message
 * signing) use {@link io.lumoauth.aauth.AAuthClient} instead.
 *
 * <p>A {@code LumoAgent} is safe for concurrent use; concurrent callers share
 * one in-flight token request, and the token is renewed a minute before it expires.
 */
public final class LumoAgent implements ConfidentialClient {

    /** The client ID that the agent sends to the token endpoint. The earlier name {@code AGENT_CLIENT_ID} is still read. */
    public static final String ENV_CLIENT_ID = Env.AGENT_CLIENT_ID;
    /** The agent's client secret. The earlier name {@code AGENT_CLIENT_SECRET} is still read. */
    public static final String ENV_CLIENT_SECRET = Env.AGENT_CLIENT_SECRET;
    /** The PEM private key of a {@code private_key_jwt} agent. The earlier name {@code AGENT_PRIVATE_KEY} is still read. */
    public static final String ENV_PRIVATE_KEY = Env.AGENT_PRIVATE_KEY;
    /** The {@code kid} of the registered public key of a {@code private_key_jwt} agent. The earlier name {@code AGENT_KEY_ID} is still read. */
    public static final String ENV_KEY_ID = Env.AGENT_KEY_ID;
    /** The name of the stored enrollment that the agent loads. Default {@code default}. */
    public static final String ENV_PROFILE = Env.AGENT_PROFILE;
    /** The directory of LumoAuth's files on this machine. Default: {@code .lumoauth} in the user's home directory. */
    public static final String ENV_HOME = Env.HOME;

    /** Subtracted from expires_in so the agent refreshes before the token actually expires. */
    static final Duration REFRESH_BUFFER = Duration.ofSeconds(60);
    /** An agent API key: the prefix, then printable ASCII without a space. */
    private static final java.util.regex.Pattern API_KEY = java.util.regex.Pattern.compile("^agk_[\\x21-\\x7e]+$");
    /** The calls that work with an API key, for the error messages. */
    private static final String KEY_CALLS = "These calls work with the key: ask, isAllowed, capabilities, budget, "
        + "approvals(), reportToolCalls, reportUsage, jit() and the user authorization calls.";

    private final String baseUrl;
    private final String customDomain;
    private final String orgId;
    private final String clientId;
    private final String clientSecret;
    /** The key of an API-key agent ({@code agk_...}), or null. It is the credential of every request. */
    private final String apiKey;
    private final String redirectUri;
    private final List<String> scopes;
    private final ClientAssertionSigner assertionSigner;
    /** The audience of the client assertions of an enrolled agent: the issuer that the enrollment stored. */
    private final String assertionAudience;
    private final DpopProofSigner dpop;
    private final LumoAuth client;
    /** The usage tracker, or null when usage tracking is off. */
    private final UsageTracker usage;
    private final java.time.Clock clock;
    private final io.lumoauth.model.TokenPollOptions.Sleeper sleeper;
    /** The stored enrollment that this agent loaded, or null. */
    private final StoredEnrollment enrollment;
    /** Why the agent has no credential, for the first call that needs a token; null when it has one. */
    private final String missingCredential;

    private final ReentrantLock refreshLock = new ReentrantLock();
    private volatile String accessToken;
    private volatile Instant refreshAt = Instant.EPOCH;
    private volatile List<String> tokenScopes = List.of();
    private volatile String tokenType;
    private volatile AgentIdentity identity;
    private volatile UserInfo info;

    private LumoAgent(Builder b) {
        boolean urlGiven = firstNonBlank(b.baseUrl, Env.get(Env.URL)) != null;
        String url = firstNonBlank(b.baseUrl, Env.get(Env.URL), LumoAuth.DEFAULT_BASE_URL);
        while (url.endsWith("/")) {
            url = url.substring(0, url.length() - 1);
        }
        String domain = firstNonBlank(b.customDomain, Env.get(Env.CUSTOM_DOMAIN), null);
        String org = firstNonBlank(b.orgId, Env.get(Env.ORG_ID), null);
        String id = firstNonBlank(b.clientId, b.storedEnrollmentOnly ? null : Env.get(Env.AGENT_CLIENT_ID), null);
        ClientAssertionSigner signer = null;
        String secret = null;
        String key = null;
        String givenKey = b.storedEnrollmentOnly ? null : firstNonBlank(b.apiKey, null, null);
        if (!b.storedEnrollmentOnly) {
            if (b.assertionSigner != null) {
                signer = b.assertionSigner;
            } else {
                String pem = firstNonBlank(b.privateKeyPem,
                    b.clientSecret == null && givenKey == null ? Env.get(Env.AGENT_PRIVATE_KEY) : null, null);
                signer = pem == null ? null
                    : ClientAssertionSigner.fromPem(pem, firstNonBlank(b.keyId, Env.get(Env.AGENT_KEY_ID), null));
            }
            // A private key JWT agent has no secret: a client secret left in the environment must
            // not become a second method.
            secret = signer != null || givenKey != null ? firstNonBlank(b.clientSecret, null, null)
                : firstNonBlank(b.clientSecret, Env.get(Env.AGENT_CLIENT_SECRET), null);
            // The key of an API-key agent. The environment is read only when no other method was found.
            key = givenKey != null ? givenKey : signer == null && secret == null ? firstNonBlank(Env.get(Env.AGENT_API_KEY), null, null) : null;
        }
        if (key != null && !API_KEY.matcher(key).matches()) {
            // The value is not shown: it may be another credential that was put in the wrong place.
            throw new LumoAuthConfigException("the agent API key (apiKey or LUMOAUTH_AGENT_API_KEY) is not an agent API key: "
                + "it starts with \"agk_\" and has no space. Give the key of an agent with the API key identity type");
        }
        if ((secret != null ? 1 : 0) + (signer != null ? 1 : 0) + (key != null ? 1 : 0) > 1) {
            throw new LumoAuthConfigException(
                "pass one of clientSecret, privateKey and apiKey: an agent authenticates with one method");
        }
        if (key != null && b.dpop != null) {
            throw new LumoAuthConfigException(
                "an agent with an API key sends no DPoP proof: remove dpop, or give the agent a private key");
        }
        DpopProofSigner dpopSigner = b.dpop;
        StoredEnrollment stored = null;
        String missing = null;
        String assertionAudience = null;
        if (key != null) {
            // The key is the credential of every request: the agent needs no client id and no token request.
        } else if (secret == null && signer == null) {
            // No credential by argument or from the environment: the agent loads its stored enrollment.
            Path home = EnrollmentStore.home(b.home);
            String profile = EnrollmentStore.profile(b.profile);
            EnrollmentStore.Loaded loaded = loadEnrollment(home, profile, urlGiven ? url : null, org, domain);
            if (loaded != null) {
                stored = loaded.values();
                if (id != null && !id.equals(stored.agentId())) {
                    throw new LumoAuthConfigException("the configured client id is not the agent of the stored enrollment "
                        + loaded.location().json() + " (" + stored.agentId() + "): remove LUMOAUTH_AGENT_CLIENT_ID, or "
                        + "set LUMOAUTH_AGENT_PROFILE to the enrollment of that agent");
                }
                id = stored.agentId();
                signer = ClientAssertionSigner.of(loaded.key());
                assertionAudience = stored.issuer();
                // LumoAuth issues DPoP-bound tokens only to an enrolled agent. The proof key lives in
                // memory for this process.
                dpopSigner = dpopSigner != null ? dpopSigner : DpopProofSigner.generate();
                if (org == null && domain == null) {
                    url = stored.baseUrl() == null || stored.baseUrl().isBlank() ? url : stored.baseUrl();
                    org = stored.orgId();
                    domain = stored.customDomain();
                }
            } else {
                missing = "the agent has no credential. Looked for: a client secret (clientSecret or LUMOAUTH_AGENT_CLIENT_SECRET), "
                    + "a private key (privateKey or LUMOAUTH_AGENT_PRIVATE_KEY), an API key (apiKey or LUMOAUTH_AGENT_API_KEY), "
                    + "and a stored enrollment for the profile \""
                    + profile + "\" under " + home.resolve("agents") + ". Run LumoAgent.enroll(...) once on this machine to "
                    + "enroll the agent, or set one of these values";
            }
        } else if (id == null) {
            throw new LumoAuthConfigException(
                "the agent's client id is required: set LUMOAUTH_AGENT_CLIENT_ID or pass clientId to the builder");
        }
        this.orgId = org;
        this.clientId = id;
        this.assertionSigner = signer;
        this.assertionAudience = assertionAudience;
        this.clientSecret = Credentials.checkSecret("clientSecret", secret);
        this.apiKey = key;
        this.enrollment = stored;
        this.missingCredential = missing;
        this.redirectUri = b.redirectUri;
        this.scopes = b.scopes == null ? List.of() : List.copyOf(b.scopes);
        this.dpop = dpopSigner;
        LumoAuth.Builder clientBuilder = LumoAuth.builder()
            .baseUrl(url)
            .customDomain(domain)
            .orgId(orgId)
            .apiKey(null)
            .tokenProvider(this::credential)
            .timeout(b.timeout)
            .httpClient(b.httpClient)
            .skipCertValidation(b.skipCertValidation)
            .traceparentProvider(b.traceparentProvider)
            .dpop(dpopSigner);
        if (b.userAgent != null) {
            clientBuilder.userAgent(b.userAgent);
        }
        this.client = clientBuilder.build();
        this.clock = b.clock == null ? java.time.Clock.systemUTC() : b.clock;
        this.sleeper = b.sleeper != null ? b.sleeper : duration -> Thread.sleep(duration.toMillis());
        boolean tracking = b.reportUsage != null ? b.reportUsage : Env.isOn(Env.REPORT_USAGE);
        this.usage = tracking ? new UsageTracker(this::reportUsage, this.clock) : null;
        // With a custom domain the client's base URL is that domain.
        this.baseUrl = client.baseUrl();
        this.customDomain = client.customDomain().orElse(null);
    }

    /**
     * The stored enrollment of a profile: for a known organization its own directory, else the one
     * enrollment of that profile on this machine.
     */
    private static EnrollmentStore.Loaded loadEnrollment(Path home, String profile, String url, String org, String domain) {
        if (org != null || domain != null) {
            String base = url == null ? LumoAuth.DEFAULT_BASE_URL : url;
            String custom = domain == null ? null : HttpTransport.normalizeCustomDomain(domain);
            return EnrollmentStore.load(EnrollmentStore.locate(home, base, org, custom, profile));
        }
        List<EnrollmentStore.Location> found = EnrollmentStore.find(home, profile, url == null ? null : EnrollmentStore.deployment(url));
        if (found.isEmpty()) {
            return null;
        }
        if (found.size() > 1) {
            StringBuilder list = new StringBuilder();
            for (EnrollmentStore.Location location : found) {
                list.append(list.length() == 0 ? "" : ", ").append(location.json());
            }
            throw new LumoAuthConfigException("more than one stored agent enrollment has the profile \"" + profile + "\": "
                + list + ". Set LUMOAUTH_ORG_ID (and LUMOAUTH_URL) to choose one");
        }
        return EnrollmentStore.load(found.get(0));
    }

    public static Builder builder() {
        return new Builder();
    }

    /**
     * Gives this machine's agent its identity with no secret in an environment file, and returns the
     * ready agent client.
     *
     * <p>When an enrollment is stored for the LumoAuth URL, the organization and the profile, the
     * call loads it and makes no request. Otherwise it creates a P-256 key pair, sends the public key
     * to LumoAuth, shows a link, a code and the key's fingerprint, and waits until a signed-in person
     * approves on the portal page. It then stores the enrollment under
     * {@code ~/.lumoauth/agents/} (the key file with mode 0600) and returns the agent. The private
     * key never leaves the machine. From then on {@code LumoAgent.builder().build()} loads the
     * stored enrollment.
     *
     * <pre>{@code
     * LumoAgent agent = LumoAgent.enroll(EnrollOptions.capabilities("invoices:read").orgId("acme-corp"));
     * }</pre>
     *
     * @throws io.lumoauth.errors.LumoAuthApprovalDeniedException  the person refused
     * @throws io.lumoauth.errors.LumoAuthApprovalTimeoutException nobody approved in time
     * @throws LumoAuthValidationException                         invalid options (before any request), or
     *                                                             LumoAuth did not register this machine's key
     */
    public static LumoAgent enroll(EnrollOptions options) {
        return AgentEnroller.enroll(options);
    }

    /** {@link #enroll(EnrollOptions)} with the capabilities alone; the organization comes from the environment. */
    public static LumoAgent enroll(String... capabilities) {
        return AgentEnroller.enroll(EnrollOptions.capabilities(capabilities));
    }

    /** The stored enrollment that this agent loaded, when it signs in with an enrolled key. Public values only. */
    public java.util.Optional<StoredEnrollment> enrollment() {
        return java.util.Optional.ofNullable(enrollment);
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
        if (apiKey != null) {
            // The client id of such an agent would be the key, and no public call returns the key.
            throw new LumoAuthConfigException("an agent with an API key has no client authentication to give out: "
                + "the SDK sends the key to LumoAuth by itself. " + KEY_CALLS);
        }
        return clientAuth();
    }

    /** The client authentication for the SDK's own token requests. For an API-key agent the key is the client id. */
    private ClientAuthentication clientAuth() {
        if (missingCredential != null) {
            throw new LumoAuthConfigException(missingCredential);
        }
        if (apiKey != null) {
            return ClientAuthentication.none(apiKey);
        }
        if (assertionSigner == null) {
            return ClientAuthentication.secretPost(clientId, clientSecret);
        }
        if (assertionAudience != null) {
            String audience = assertionAudience;
            return ClientAuthentication.privateKeyJwt(clientId, () -> assertionSigner.create(clientId, audience));
        }
        return ClientAuthentication.privateKeyJwt(clientId, assertionSigner);
    }

    /** A new {@code private_key_jwt} client assertion for the organization's issuer (single use). */
    public String createClientAssertion() {
        if (missingCredential != null) {
            throw new LumoAuthConfigException(missingCredential);
        }
        if (assertionSigner == null) {
            throw new LumoAuthConfigException(apiKey != null
                ? "this agent authenticates with an API key, not a private key"
                : "this agent authenticates with a client secret, not a private key");
        }
        return assertionSigner.create(clientId, assertionAudience != null ? assertionAudience : issuer());
    }

    /** The DPoP signer of this agent, or null. */
    @Override
    public DpopProofSigner dpop() {
        return dpop;
    }

    public String redirectUri() {
        return redirectUri;
    }

    /** The function that was set with {@link Builder#traceparentProvider}, or null. */
    @Override
    public java.util.function.Supplier<String> traceparentProvider() {
        return client.transport().traceparentProvider().orElse(null);
    }

    // ── Authentication ────────────────────────────────────────────────

    /**
     * Performs the client-credentials grant and caches the token. Every API call
     * does this on demand, so call it directly only to fail fast at startup or to
     * request non-default scopes.
     *
     * @throws LumoAuthConfigException the agent authenticates with an API key: it has no access token,
     *                                 and this method never returns the key
     */
    public String authenticate(String... requestedScopes) {
        requireAccessToken();
        List<String> requested = requestedScopes == null || requestedScopes.length == 0
            ? scopes : Arrays.asList(requestedScopes);
        TokenResponse token = client.auth().clientCredentials(clientAuth(), requested);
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
     *
     * @throws LumoAuthConfigException the agent authenticates with an API key: it has no access token,
     *                                 and this method never returns the key
     */
    @Override
    public String accessToken() {
        requireAccessToken();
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

    /**
     * An agent with an API key has no OAuth access token, and its key is never a subject token or an
     * actor token.
     */
    private void requireOAuthToken(String what) {
        if (apiKey != null) {
            throw new LumoAuthConfigException("an agent with an API key cannot request " + what + ": this call needs the "
                + "agent's OAuth access token. Give the agent a client secret, a private key or an enrollment");
        }
    }

    private void requireAccessToken() {
        if (apiKey != null) {
            throw new LumoAuthConfigException("an agent with an API key has no access token. " + KEY_CALLS
                + " For an access token, give the agent a client secret, a private key or an enrollment");
        }
    }

    /** True when this agent authenticates with an API key. Such an agent has no access token. */
    public boolean usesApiKey() {
        return apiKey != null;
    }

    /** What the agent's own client sends to LumoAuth's origin: the API key, else the access token. */
    private String credential() {
        return apiKey != null ? apiKey : accessToken();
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
     * agent's DPoP key, else {@code Bearer}; null before the first one, and always null for an agent
     * with an API key, which has no token.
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

    /**
     * {@link #ask} reduced to a boolean. True only when LumoAuth answers with the JSON boolean
     * {@code "allowed": true}. A failed call throws, so it is never read as permission.
     */
    public boolean isAllowed(String action, Map<String, Object> context) {
        return client.agents().isAllowed(action, context);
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
        requireOAuthToken("a token for an MCP server");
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

    // ── Tool-call receipts ────────────────────────────────────────────

    /**
     * Tells LumoAuth which tool calls this agent made and how each was decided, so that the audit
     * trail holds one entry per call. A receipt holds no arguments and no results, only a digest of
     * the arguments. Nothing is reported unless you call this method.
     *
     * <pre>{@code
     * agent.reportToolCalls(ToolCallReceipt.of("github__create_issue", ToolCallReceipt.APPROVED)
     *     .outcome(ToolCallReceipt.SUCCEEDED).durationMs(840).arguments(toolArguments).auditId(verdict.auditId()));
     * }</pre>
     *
     * @return how many receipts LumoAuth recorded
     * @see AgentsResource#reportToolCalls(List)
     */
    public int reportToolCalls(List<ToolCallReceipt> receipts) {
        return client.agents().reportToolCalls(receipts);
    }

    /** {@link #reportToolCalls(List)} for a few receipts. */
    public int reportToolCalls(ToolCallReceipt... receipts) {
        return client.agents().reportToolCalls(receipts);
    }

    // ── Usage tracking ────────────────────────────────────────────────

    /** Whether usage tracking is on: {@link Builder#reportUsage}, else {@code LUMOAUTH_REPORT_USAGE}. Off by default. */
    public boolean reportsUsage() {
        return usage != null;
    }

    /**
     * Adds model tokens to the pending usage of this agent. With usage tracking on, the agent reports
     * the pending total to LumoAuth with a later call: when its first usage is 60 seconds old, when it
     * reaches 100,000 tokens, or when you call {@link #flushUsage()}. A failed report is kept for the
     * next one and is never thrown here. With usage tracking off (the default), the call does nothing.
     *
     * @throws LumoAuthValidationException a negative count, also when tracking is off
     */
    public void trackUsage(long tokens) {
        trackUsage(tokens, 0);
    }

    /** {@link #trackUsage(long)} with a cost in US dollars. */
    public void trackUsage(long tokens, double costUsd) {
        UsageTracker.validate(tokens, costUsd);
        if (usage != null) {
            usage.track(tokens, costUsd);
        }
    }

    /**
     * {@link #trackUsage(long)} for a model answer: the agent reads the total token count from the
     * answer ({@link UsageTracker#tokensFrom}) and keeps no reference to it.
     */
    public void trackUsage(Object modelAnswer) {
        if (usage != null) {
            usage.track(UsageTracker.tokensFrom(modelAnswer), 0);
        }
    }

    /**
     * Reports the pending usage now. Returns LumoAuth's answer, or nothing when the pending total is
     * zero or usage tracking is off. Call it before the process ends.
     *
     * @throws io.lumoauth.errors.LumoAuthException the report failed; the total is kept for the next report
     */
    public java.util.Optional<UsageReportResult> flushUsage() {
        return usage == null ? java.util.Optional.empty() : usage.flush();
    }

    // ── A user's authorization while the user is somewhere else (CIBA) ─

    /**
     * Asks a named user for authorization while the user is somewhere else, and returns the request to
     * poll. The agent signs in first when it holds no token. See {@link #requireUserAuthorization}
     * for the call that also waits.
     *
     * @throws LumoAuthValidationException before any request: not exactly one of the two hints, not
     *                                     exactly one authorization detail with a {@code type}, or a
     *                                     binding message of more than 255 characters
     */
    public BackchannelAuthorization startUserAuthorization(UserAuthorizationRequest request) {
        if (request == null) {
            throw new LumoAuthValidationException("a user authorization request is required");
        }
        boolean byLogin = request.loginHint() != null && !request.loginHint().isBlank();
        boolean byIdToken = request.idTokenHint() != null && !request.idTokenHint().isBlank();
        if (byLogin == byIdToken) {
            throw new LumoAuthValidationException("name the user with exactly one of loginHint and idTokenHint");
        }
        List<Map<String, Object>> details = request.authorizationDetails();
        if (details == null || details.size() != 1 || details.get(0) == null
            || !(details.get(0).get("type") instanceof String type) || type.isBlank()) {
            throw new LumoAuthValidationException(
                "authorizationDetails must be exactly one object with a \"type\", such as {\"type\": \"email_access\"}");
        }
        if (request.bindingMessage() != null && request.bindingMessage().length() > 255) {
            throw new LumoAuthValidationException("bindingMessage must have at most 255 characters");
        }
        Map<String, String> form = new java.util.LinkedHashMap<>();
        form.put(byLogin ? "login_hint" : "id_token_hint", byLogin ? request.loginHint() : request.idTokenHint());
        form.put("authorization_details", io.lumoauth.internal.Json.encodeToString(details.get(0)));
        if (request.bindingMessage() != null && !request.bindingMessage().isBlank()) {
            form.put("binding_message", request.bindingMessage());
        }
        if (request.requestedExpiry() > 0) {
            form.put("requested_expiry", Integer.toString(request.requestedExpiry()));
        }
        if (request.requestedTtl() > 0) {
            form.put("requested_ttl", Integer.toString(request.requestedTtl()));
        }
        // The agent is the initiator: its own token is the credential, and the form names no client.
        JsonNode answer = client.transport().callNode(Routes.OAUTH_BACKCHANNEL_AUTHORIZE, null,
            io.lumoauth.internal.ApiRequest.empty().withForm(form));
        JsonNode id = answer == null ? null : answer.get("auth_req_id");
        if (id == null || !id.isTextual() || id.textValue().isBlank()) {
            throw new LumoAuthValidationException("the server did not return an auth_req_id");
        }
        JsonNode expiresIn = answer.get("expires_in");
        JsonNode interval = answer.get("interval");
        return new BackchannelAuthorization(id.textValue(),
            expiresIn != null && expiresIn.isNumber() && expiresIn.intValue() > 0 ? expiresIn.intValue() : 300,
            interval != null && interval.isNumber() && interval.intValue() > 0 ? interval.intValue() : 5);
    }

    /**
     * One poll of the token endpoint for a request of {@link #startUserAuthorization}. An
     * {@code auth_req_id} works once: do not poll again after a token answer.
     *
     * @return the token when the request was approved; else the state {@code PENDING} or {@code SLOW_DOWN}
     * @throws io.lumoauth.errors.LumoAuthApprovalDeniedException  the user or a reviewer refused
     * @throws io.lumoauth.errors.LumoAuthApprovalTimeoutException the request expired
     * @throws LumoAuthValidationException                         a success answer without an access token
     */
    public UserAuthorizationPoll pollUserAuthorization(String authReqId) {
        if (authReqId == null || authReqId.isBlank()) {
            throw new LumoAuthValidationException("authReqId is required");
        }
        Map<String, String> form = new java.util.LinkedHashMap<>();
        form.put("grant_type", io.lumoauth.resources.AuthResource.GRANT_TYPE_CIBA);
        form.put("auth_req_id", authReqId);
        ClientAuthentication authentication = clientAuth();
        String issuer = issuer();
        JsonNode answer;
        try {
            answer = client.transport().callNode(Routes.OAUTH_TOKEN, null, io.lumoauth.internal.ApiRequest.empty()
                .withForm(form).authenticator((fields, headers) -> authentication.applyTo(fields, headers, issuer))
                .noAuth().dpopProof());
        } catch (io.lumoauth.errors.LumoAuthApiException e) {
            String code = e.code() == null ? "" : e.code();
            String description = e.bodyField("error_description").orElse(null);
            switch (code) {
                case "authorization_pending":
                    return new UserAuthorizationPoll(UserAuthorizationPoll.Status.PENDING, description, null);
                case "slow_down":
                    return new UserAuthorizationPoll(UserAuthorizationPoll.Status.SLOW_DOWN, description, null);
                case "access_denied":
                    throw new io.lumoauth.errors.LumoAuthApprovalDeniedException("the authorization request was refused", e);
                case "expired_token":
                    throw new io.lumoauth.errors.LumoAuthApprovalTimeoutException(
                        "the authorization request expired before it was approved", e);
                default:
                    throw e;
            }
        }
        JsonNode token = answer == null ? null : answer.get("access_token");
        if (token == null || !token.isTextual() || token.textValue().isBlank()) {
            throw new LumoAuthValidationException("the token endpoint returned no access_token");
        }
        TokenResponse parsed = io.lumoauth.internal.Json.convert(answer, TokenResponse.class, "token answer");
        JsonNode jitRequest = answer.get("jit_request_id");
        JsonNode task = answer.get("task_id");
        return new UserAuthorizationPoll(UserAuthorizationPoll.Status.APPROVED, null, new UserAuthorizationToken(
            parsed.accessToken(), parsed.tokenType(), parsed.expiresIn(), parsed.authorizationDetails(),
            jitRequest != null && jitRequest.isTextual() ? jitRequest.textValue() : null,
            task != null && task.isTextual() ? task.textValue() : null));
    }

    /** {@link #requireUserAuthorization(UserAuthorizationRequest, java.util.function.Consumer)} without a progress function. */
    public UserAuthorizationToken requireUserAuthorization(UserAuthorizationRequest request) {
        return requireUserAuthorization(request, null);
    }

    /**
     * Asks a named user for authorization, waits for the answer and returns the token. The call returns
     * only when the request was approved and a token was issued. Every other end throws.
     *
     * <pre>{@code
     * UserAuthorizationToken token = agent.requireUserAuthorization(UserAuthorizationRequest
     *     .forUser("ada@acme.com", Map.of("type", "email_access", "actions", List.of("send")))
     *     .bindingMessage("Send Q3 report to board list"));
     * }</pre>
     *
     * @param onPending receives the text of each pending answer, which says whether the request waits
     *                  for the user or for a reviewer; null for none
     * @throws io.lumoauth.errors.LumoAuthApprovalDeniedException  the user or a reviewer refused
     * @throws io.lumoauth.errors.LumoAuthApprovalTimeoutException the request expired, or the wait was interrupted
     */
    public UserAuthorizationToken requireUserAuthorization(UserAuthorizationRequest request,
                                                           java.util.function.Consumer<String> onPending) {
        try (TraceContext.Scope trace = TraceContext.Scope.open()) {
            BackchannelAuthorization started = startUserAuthorization(request);
            Duration interval = Duration.ofSeconds(started.interval());
            Instant deadline = clock.instant().plusSeconds(started.expiresIn());
            while (true) {
                try {
                    sleeper.sleep(interval);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new io.lumoauth.errors.LumoAuthApprovalTimeoutException(
                        "the wait for the user's authorization was interrupted", e);
                }
                if (!clock.instant().isBefore(deadline)) {
                    throw new io.lumoauth.errors.LumoAuthApprovalTimeoutException(
                        "nobody approved the authorization request before it expired", null);
                }
                UserAuthorizationPoll poll = pollUserAuthorization(started.authReqId());
                if (poll.approved()) {
                    return poll.result();
                }
                if (poll.status() == UserAuthorizationPoll.Status.SLOW_DOWN) {
                    interval = interval.plus(io.lumoauth.model.TokenPollOptions.SLOW_DOWN_STEP);
                }
                if (onPending != null && poll.description() != null) {
                    onPending.accept(poll.description());
                }
            }
        }
    }

    // ── Transaction tokens ────────────────────────────────────────────

    /** {@link #requestTransactionToken(TransactionTokenRequest)} for the scope of the subject token and no purpose. */
    public TransactionToken requestTransactionToken(String subjectToken) {
        return requestTransactionToken(TransactionTokenRequest.of(subjectToken));
    }

    /**
     * Exchanges the token of an incoming request for a transaction token, with this agent as the
     * client. See {@link io.lumoauth.resources.AuthResource#requestTransactionToken(TransactionTokenRequest)}.
     */
    public TransactionToken requestTransactionToken(TransactionTokenRequest request) {
        if (request == null) {
            throw new LumoAuthValidationException("a transaction token request is required");
        }
        requireOAuthToken("a transaction token");
        return client.auth().requestTransactionToken(request.client() != null ? request : request.client(clientAuthentication()));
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
        requireOAuthToken("a Workload Authorization Grant");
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
        private String apiKey;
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
        private java.util.function.Supplier<String> traceparentProvider;
        private String profile;
        private Path home;
        private boolean storedEnrollmentOnly;
        private Boolean reportUsage;
        private java.time.Clock clock;
        private io.lumoauth.model.TokenPollOptions.Sleeper sleeper;

        private Builder() {
        }

        /**
         * The name of the stored enrollment that the agent loads when it gets no client secret and no
         * private key. Defaults to {@code $LUMOAUTH_AGENT_PROFILE}, then {@code default}.
         */
        public Builder profile(String value) {
            this.profile = value;
            return this;
        }

        /**
         * The directory of LumoAuth's files on this machine. Defaults to {@code $LUMOAUTH_HOME}, then
         * {@code .lumoauth} in the user's home directory.
         */
        public Builder home(Path value) {
            this.home = value;
            return this;
        }

        /**
         * Switches usage tracking on or off: with it on, {@link LumoAgent#trackUsage} adds up the
         * model usage and the agent reports the total to LumoAuth. Defaults to
         * {@code $LUMOAUTH_REPORT_USAGE} ({@code 1} or {@code true}), then off: an agent reports
         * nothing about model usage unless you switch it on.
         */
        public Builder reportUsage(boolean value) {
            this.reportUsage = value;
            return this;
        }

        /** The clock of waits and of usage tracking, for tests. */
        Builder clock(java.time.Clock value) {
            this.clock = value;
            return this;
        }

        /** The pause between two polls, for tests. */
        Builder sleeper(io.lumoauth.model.TokenPollOptions.Sleeper value) {
            this.sleeper = value;
            return this;
        }

        /** Uses the stored enrollment and reads no credential from the environment: for {@link LumoAgent#enroll}. */
        Builder storedEnrollmentOnly() {
            this.storedEnrollmentOnly = true;
            return this;
        }

        /**
         * A function that gives the W3C {@code traceparent} header for each request, for an
         * application whose tracing is not OpenTelemetry. See {@link LumoAuth.Builder#traceparentProvider}.
         */
        public Builder traceparentProvider(java.util.function.Supplier<String> provider) {
            this.traceparentProvider = provider;
            return this;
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

        /** The agent's OAuth client. Defaults to {@code $LUMOAUTH_AGENT_CLIENT_ID}. */
        public Builder clientId(String value) {
            this.clientId = value;
            return this;
        }

        /** The agent's OAuth secret. Defaults to {@code $LUMOAUTH_AGENT_CLIENT_SECRET}. */
        public Builder clientSecret(String value) {
            this.clientSecret = value;
            return this;
        }

        /**
         * For an agent with the API key identity type: its key ({@code agk_...}). The key is the
         * credential of every request, so the agent requests no token and sends no DPoP proof.
         * Defaults to {@code $LUMOAUTH_AGENT_API_KEY}. Null means "not given", and an empty value is an error.
         */
        public Builder apiKey(String value) {
            this.apiKey = Credentials.optional("apiKey", value);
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

        /** {@link #privateKey(ClientAssertionSigner)} from a PEM private key. Defaults to {@code $LUMOAUTH_AGENT_PRIVATE_KEY}. */
        public Builder privateKeyPem(String pem) {
            this.privateKeyPem = pem;
            return this;
        }

        /** The {@code kid} of the registered public key, for {@link #privateKeyPem}. Defaults to {@code $LUMOAUTH_AGENT_KEY_ID}. */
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
