package io.lumoauth;

import io.lumoauth.errors.LumoAuthApiException;
import io.lumoauth.errors.LumoAuthConfigException;
import io.lumoauth.errors.LumoAuthException;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.internal.ApiRequest;
import io.lumoauth.model.AuthorizationUrlRequest;
import io.lumoauth.model.CodeExchangeRequest;
import io.lumoauth.model.ConsentApplication;
import io.lumoauth.model.RefreshTokenRequest;
import io.lumoauth.model.RevokeRequest;
import io.lumoauth.model.TokenResponse;
import io.lumoauth.resources.DelegationResource;
import io.lumoauth.web.Pkce;

import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Manages RFC 8693 token exchange for agents acting on behalf of users: the
 * Chain of Agency. It tracks one delegation per session ID through the full
 * lifecycle:
 *
 * <ol>
 *   <li><b>User consent</b>: the person signs in to an APPLICATION of the organization and consents
 *       ({@link #consentUrl} then {@link #handleConsentCallback}, with a {@link ConsentApplication}), or
 *       you register a token of the person that you already hold ({@link #setUserToken}). An agent never
 *       starts a sign-in: LumoAuth refuses an agent's client ID at the authorization endpoint.</li>
 *   <li><b>Token exchange</b>: {@link #exchange} combines the user's token (subject)
 *       with the agent's (actor) into a delegated token carrying an {@code act} claim.</li>
 *   <li><b>Delegated requests</b>: {@link #request} calls APIs as "agent acting for user".</li>
 *   <li><b>Nested delegation</b>: {@link #delegateToSubAgent} adds a link to the chain.</li>
 *   <li><b>Revocation</b>: {@link #revoke} ends the person's grant as the application.</li>
 * </ol>
 *
 * <pre>{@code
 * DelegationChain chain = new DelegationChain(agent,
 *     ConsentApplication.confidentialApplication(appClientId, "https://app.example.com/callback", appClientSecret));
 * String url = chain.consentUrl("session-1", List.of("documents:read"));
 * // ... the person signs in and consents; your callback receives `code` and `state` ...
 * chain.handleConsentCallback("session-1", code, state);
 * Map<String, Object> docs = chain.request("session-1", "GET", "/orgs/acme/api/v1/documents", null, Map.class);
 * }</pre>
 *
 * A {@code DelegationChain} is safe for concurrent use.
 */
public final class DelegationChain {

    private record UserTokens(String accessToken, String refreshToken, Instant expiresAt, List<String> scopes) {
        static UserTokens of(TokenResponse token) {
            Duration expiresIn = token.expiresIn() > 0 ? Duration.ofSeconds(token.expiresIn()) : Duration.ofHours(1);
            return new UserTokens(token.accessToken(), token.refreshToken(), Instant.now().plus(expiresIn), token.scopes());
        }

        @Override
        public String toString() {
            return "UserTokens[accessToken=" + io.lumoauth.model.Models.secret(accessToken) + ", refreshToken="
                + io.lumoauth.model.Models.secret(refreshToken) + ", expiresAt=" + expiresAt + ", scopes=" + scopes + "]";
        }

        boolean expired() {
            return expiresAt != null && Instant.now().isAfter(expiresAt);
        }
    }

    /** A consent that {@link #consentUrl} started: the PKCE verifier and the state of its URL. */
    private record PendingConsent(String verifier, String state) {
        @Override
        public String toString() {
            return "PendingConsent[verifier=present, state=" + io.lumoauth.model.Models.secret(state) + "]";
        }
    }

    private final ConfidentialClient agent;
    private final ConsentApplication application;
    private final LumoAuth client;
    private final DelegationResource resource;
    private final Map<String, UserTokens> userTokens = new ConcurrentHashMap<>();
    private final Map<String, String> delegatedTokens = new ConcurrentHashMap<>();
    private final Map<String, PendingConsent> pendingConsents = new ConcurrentHashMap<>();

    /**
     * A chain over an authenticated agent, for tokens of the person that you register with
     * {@link #setUserToken}. Without an application there is no consent flow and no renewal, and
     * {@link #revoke} only forgets local state.
     */
    public DelegationChain(ConfidentialClient agent) {
        this(agent, (ConsentApplication) null);
    }

    /**
     * A chain over an authenticated agent whose consent flow runs through {@code application}: the person
     * signs in to it and consents, and the application redeems the code, renews the person's token and
     * revokes the grant. The agent's own credentials play no part in that.
     */
    public DelegationChain(ConfidentialClient agent, ConsentApplication application) {
        this.agent = agent;
        this.application = application;
        this.client = LumoAuth.builder()
            .baseUrl(agent.baseUrl())
            .customDomain(agent.customDomain())
            .orgId(agent.orgId())
            .apiKey(null)
            .withoutCredential()
            .dpop(agent.dpop())
            .traceparentProvider(agent.traceparentProvider())
            .build();
        this.resource = client.delegation();
    }

    /**
     * The earlier chain over an agent and a redirect URI. It cannot run the consent flow: it built the
     * authorization URL with the agent's client ID, which LumoAuth refuses ("Unknown Application"), and it
     * redeemed the code with the agent's credentials. {@link #consentUrl} now throws
     * {@link LumoAuthConfigException} for it, and {@link #revoke} only forgets local state.
     *
     * @deprecated use {@link #DelegationChain(ConfidentialClient, ConsentApplication)} with the person's
     *             application, or {@link #DelegationChain(ConfidentialClient)} with {@link #setUserToken}
     */
    @Deprecated
    public DelegationChain(ConfidentialClient agent, String redirectUri) {
        this(agent, (ConsentApplication) null);
    }

    // ── Step 1: user consent ──────────────────────────────────────────

    /**
     * The URL where the person signs in to the application and lets the agent act for them: the
     * application's client ID and redirect URI, {@code openid}, the agent's {@code scopes} (each must be a
     * capability of the agent and one of the application's allowed scopes), {@code offline_access} unless
     * the application says otherwise, PKCE (S256) and a random {@code state}. {@code sessionId} correlates
     * the consent with the later exchange.
     *
     * @throws LumoAuthConfigException when the chain has no {@link ConsentApplication}
     */
    public String consentUrl(String sessionId, List<String> scopes) {
        return consentUrl(sessionId, scopes, null);
    }

    /** {@link #consentUrl(String, List)} with a {@code state} of your own (a random one when null or blank). */
    public String consentUrl(String sessionId, List<String> scopes, String state) {
        requireSession(sessionId);
        ConsentApplication app = requireApplication("the consent flow");
        String effectiveState = state == null || state.isBlank() ? Pkce.randomToken(24) : state;
        Pkce.Pair pkce = Pkce.generate();
        pendingConsents.put(sessionId, new PendingConsent(pkce.verifier(), effectiveState));
        List<String> requested = new ArrayList<>();
        requested.add("openid");
        for (String scope : scopes == null ? List.<String>of() : scopes) {
            if (scope != null && !scope.isBlank() && !requested.contains(scope)) {
                requested.add(scope);
            }
        }
        if (app.offlineAccess() && !requested.contains("offline_access")) {
            requested.add("offline_access");
        }
        return client.auth().authorizationUrl(AuthorizationUrlRequest.builder(app.clientId(), app.redirectUri())
            .scope(String.join(" ", requested))
            .state(effectiveState)
            .codeChallenge(pkce.challenge())
            .codeChallengeMethod("S256")
            .prompt("consent")
            .build());
    }

    /**
     * Redeems the code from the consent callback as the application (its client ID, its secret when it is
     * confidential, and the PKCE verifier of {@link #consentUrl}) and stores the person's tokens under the
     * session. Check the callback's {@code state} yourself, or use {@link #handleConsentCallback(String, String, String)}.
     */
    public void handleConsentCallback(String sessionId, String authorizationCode) {
        redeem(sessionId, authorizationCode, null, false);
    }

    /** {@link #handleConsentCallback(String, String)} that first checks the callback's {@code state} against the consent URL's. */
    public void handleConsentCallback(String sessionId, String authorizationCode, String state) {
        redeem(sessionId, authorizationCode, state, true);
    }

    private void redeem(String sessionId, String authorizationCode, String state, boolean checkState) {
        requireSession(sessionId);
        ConsentApplication app = requireApplication("the consent callback");
        if (authorizationCode == null || authorizationCode.isBlank()) {
            throw new LumoAuthValidationException("an authorization code is required");
        }
        PendingConsent pending = pendingConsents.get(sessionId);
        if (pending == null) {
            throw new LumoAuthValidationException("no consent was started for session \"" + sessionId + "\" - call consentUrl first");
        }
        if (checkState && (state == null || !java.security.MessageDigest.isEqual(
            state.getBytes(java.nio.charset.StandardCharsets.UTF_8), pending.state().getBytes(java.nio.charset.StandardCharsets.UTF_8)))) {
            throw new LumoAuthValidationException("the state of the consent callback does not match the consent URL");
        }
        pendingConsents.remove(sessionId);
        TokenResponse token = resource.exchangeCode(CodeExchangeRequest.of(authorizationCode, app.redirectUri(), app.clientId())
            .clientSecret(app.clientSecret()).codeVerifier(pending.verifier()));
        store(sessionId, UserTokens.of(token));
    }

    /**
     * Registers a user access token you already hold, skipping the consent
     * redirect. Without a refresh token the SDK cannot renew it, so the
     * delegation lasts only as long as the token does.
     */
    public void setUserToken(String sessionId, String accessToken) {
        requireSession(sessionId);
        if (accessToken == null || accessToken.isBlank()) {
            throw new LumoAuthValidationException("an access token is required");
        }
        store(sessionId, new UserTokens(accessToken, null, null, List.of()));
    }

    // ── Step 2: token exchange ────────────────────────────────────────

    /**
     * Produces a delegated token for a session, combining the user's token
     * (subject) with the agent's (actor). The result is cached; scopes may only
     * narrow what the user consented to.
     */
    public String exchange(String sessionId, String... scopes) {
        UserTokens user = ensureUserToken(sessionId);
        String agentToken = agent.accessToken();
        TokenResponse response = exchangeTokens(user.accessToken(), agentToken, scopes);
        // Another person may have taken over the session, or it may have ended, while the exchange ran.
        // The token is kept only for the person it was made for.
        userTokens.computeIfPresent(sessionId, (id, current) -> {
            if (current == user) {
                delegatedTokens.put(id, response.accessToken());
            }
            return current;
        });
        return response.accessToken();
    }

    private TokenResponse exchangeTokens(String userToken, String agentToken, String... scopes) {
        try {
            return resource.exchange(userToken, agentToken, scopes);
        } catch (LumoAuthApiException e) {
            throw annotate(e, "token exchange failed");
        }
    }

    /**
     * {@link #exchange} for one API: the delegated token's {@code aud} is {@code resource}, the absolute https
     * URL of that API (RFC 8707), so that the API accepts it. Without a resource the token is bound to this agent.
     * The token is not kept for the session: {@link #delegatedToken} and the request helpers keep using the
     * session's token for this agent.
     */
    public String exchangeForResource(String sessionId, String resource, String... scopes) {
        requireResource(resource);
        UserTokens user = ensureUserToken(sessionId);
        String agentToken = agent.accessToken();
        try {
            return exchangeFor(user.accessToken(), agentToken, resource, scopes).accessToken();
        } catch (LumoAuthApiException e) {
            throw annotate(e, "token exchange failed");
        }
    }

    /** The cached delegated token for a session, performing the exchange if there isn't one yet. */
    public String delegatedToken(String sessionId) {
        String token = delegatedTokens.get(sessionId);
        return token != null ? token : exchange(sessionId);
    }

    // ── Step 3: delegated requests ────────────────────────────────────

    /**
     * Makes a request to LumoAuth with a session's delegated token and decodes the JSON response (null type to
     * discard). {@code path} is a path, or a full URL on the configured LumoAuth address. The delegated token
     * is never sent to another address: for another API, get a token with {@link #exchangeForResource} and send
     * the request with your own HTTP client.
     *
     * @throws LumoAuthValidationException {@code path} is a URL of another address; nothing was sent
     */
    public <T> T request(String sessionId, String method, String path, Object body, Class<T> type) {
        client.transport().requireOwnAddress(path);
        return client.transport().send(method, path, requestWith(body, delegatedToken(sessionId)), type);
    }

    /** {@link #request} without response handling. */
    public HttpResponse<byte[]> requestRaw(String sessionId, String method, String path, Object body) {
        client.transport().requireOwnAddress(path);
        return client.transport().sendRaw(method, path, requestWith(body, delegatedToken(sessionId)));
    }

    // ── Step 4: nested delegation ─────────────────────────────────────

    /**
     * Mints a token for the chain user → this agent → sub-agent. Each hop may
     * only narrow scopes, and LumoAuth caps the chain at
     * {@link DelegationResource#MAX_DELEGATION_DEPTH} actors. {@code subAgentToken} is
     * the sub-agent's own client-credentials token.
     */
    public String delegateToSubAgent(String sessionId, String subAgentToken, String... scopes) {
        if (subAgentToken == null || subAgentToken.isBlank()) {
            throw new LumoAuthValidationException("the sub-agent's own access token is required");
        }
        String ourToken = delegatedToken(sessionId);
        try {
            return resource.exchange(ourToken, subAgentToken, scopes).accessToken();
        } catch (LumoAuthApiException e) {
            throw annotate(e, "nested delegation failed");
        }
    }

    /**
     * {@link #delegateToSubAgent} for one API: the token for the chain user → this agent → sub-agent has
     * {@code aud} = {@code resource}, the absolute https URL of the API that the sub-agent calls (RFC 8707).
     */
    public String delegateToSubAgentForResource(String sessionId, String subAgentToken, String resource, String... scopes) {
        if (subAgentToken == null || subAgentToken.isBlank()) {
            throw new LumoAuthValidationException("the sub-agent's own access token is required");
        }
        requireResource(resource);
        String ourToken = delegatedToken(sessionId);
        try {
            return exchangeFor(ourToken, subAgentToken, resource, scopes).accessToken();
        } catch (LumoAuthApiException e) {
            throw annotate(e, "nested delegation failed");
        }
    }

    private TokenResponse exchangeFor(String subjectToken, String actorToken, String resourceUrl, String... scopes) {
        return this.resource.exchangeForResource(subjectToken, actorToken, resourceUrl, scopes == null ? List.of() : Arrays.asList(scopes));
    }

    private static void requireResource(String resource) {
        if (resource == null || resource.isBlank()) {
            throw new LumoAuthValidationException("a resource (the https URL of the API) is required; use exchange() for a token bound to the agent");
        }
    }

    // ── Introspection ─────────────────────────────────────────────────

    /** The actors recorded in a delegated JWT, outermost first. Decoded without signature verification. */
    public List<String> actorChain(String token) {
        return DelegationResource.parseActorChain(token);
    }

    /** The session IDs holding user tokens. */
    public List<String> activeSessions() {
        return List.copyOf(userTokens.keySet());
    }

    /** Whether a delegated token is cached for a session. */
    public boolean hasDelegation(String sessionId) {
        return delegatedTokens.containsKey(sessionId);
    }

    // ── Step 5: revocation ────────────────────────────────────────────

    /**
     * Ends a delegation. With a {@link ConsentApplication} and a refresh token of the person (the consent
     * flow with {@code offline_access}), it revokes that refresh token at LumoAuth as the application, which
     * ends the whole grant: the person's tokens and every delegated token that the agent got from them.
     * Otherwise (a chain without an application, or a token registered with {@link #setUserToken}) it
     * <b>only forgets the local state</b>: the tokens stay valid at LumoAuth until they expire, because an
     * agent's own credentials cannot revoke the application's tokens. {@link #revokesAtServer} says which.
     * Local state is cleared even if the server call fails.
     */
    public void revoke(String sessionId) {
        UserTokens user = userTokens.remove(sessionId);
        delegatedTokens.remove(sessionId);
        pendingConsents.remove(sessionId);
        if (application == null || user == null || user.refreshToken() == null || user.refreshToken().isEmpty()) {
            return;
        }
        resource.revoke(RevokeRequest.refreshToken(user.refreshToken(), application.clientId(), application.clientSecret()));
    }

    /**
     * Whether {@link #revoke} ends the grant at LumoAuth for this session (the chain has an application and
     * holds the person's refresh token), rather than only forgetting the local state.
     */
    public boolean revokesAtServer(String sessionId) {
        UserTokens user = sessionId == null ? null : userTokens.get(sessionId);
        return application != null && user != null && user.refreshToken() != null && !user.refreshToken().isEmpty();
    }

    /** Revokes every active session, rethrowing the first failure after attempting the rest. */
    public void revokeAll() {
        LumoAuthException first = null;
        for (String sessionId : activeSessions()) {
            try {
                revoke(sessionId);
            } catch (LumoAuthException e) {
                if (first == null) {
                    first = e;
                }
            }
        }
        if (first != null) {
            throw first;
        }
    }

    // ── Internal ──────────────────────────────────────────────────────

    private UserTokens ensureUserToken(String sessionId) {
        UserTokens user = userTokens.get(sessionId);
        if (user == null) {
            throw new LumoAuthConfigException("no user token for session \"" + sessionId
                + "\" - complete the consent flow (consentUrl → handleConsentCallback) or register one with setUserToken");
        }
        if (application == null || !user.expired() || user.refreshToken() == null || user.refreshToken().isEmpty()) {
            // Not expired, or nothing to refresh with (the application renews the person's token, never
            // the agent): let the server decide.
            return user;
        }
        TokenResponse token = resource.refreshUserToken(
            RefreshTokenRequest.of(user.refreshToken(), application.clientId(), application.clientSecret()));
        UserTokens refreshed = UserTokens.of(token);
        if (refreshed.refreshToken() == null || refreshed.refreshToken().isEmpty()) {
            refreshed = new UserTokens(refreshed.accessToken(), user.refreshToken(), refreshed.expiresAt(), refreshed.scopes());
        }
        UserTokens renewed = refreshed;
        UserTokens now = userTokens.computeIfPresent(sessionId, (id, current) -> {
            if (current != user) {
                return current; // the session has other tokens since: they stand
            }
            delegatedTokens.remove(id); // the derived token is stale now
            return renewed;
        });
        if (now == null) {
            throw new LumoAuthConfigException("the delegation of session \"" + sessionId + "\" ended while its token was renewed");
        }
        return now;
    }

    /** Gives a session its person's tokens. A delegated token of the person before is dropped in the same step. */
    private void store(String sessionId, UserTokens tokens) {
        userTokens.compute(sessionId, (id, before) -> {
            delegatedTokens.remove(id);
            return tokens;
        });
    }

    private static ApiRequest requestWith(Object body, String bearer) {
        ApiRequest request = body == null ? ApiRequest.empty() : ApiRequest.json(body);
        return request.header("Authorization", "Bearer " + bearer);
    }

    private ConsentApplication requireApplication(String what) {
        if (application == null) {
            throw new LumoAuthConfigException(what + " needs the person's application: create the chain with "
                + "new DelegationChain(agent, ConsentApplication...). An agent's own client ID cannot start a sign-in.");
        }
        return application;
    }

    private static void requireSession(String sessionId) {
        if (sessionId == null || sessionId.isBlank()) {
            throw new LumoAuthValidationException("a session ID is required");
        }
    }

    /** LumoAuth's description of a refused exchange whose act chain would be too deep, with the limit. */
    private static final java.util.regex.Pattern DEPTH_REFUSAL =
        java.util.regex.Pattern.compile("^Delegation chain too deep.*?maximum of (\\d+)", java.util.regex.Pattern.CASE_INSENSITIVE);

    /**
     * Adds delegation context to an exchange failure, naming the depth limit when that is what the server rejected:
     * LumoAuth answers 400 {@code invalid_request} "Delegation chain too deep: act nesting depth 6 exceeds the maximum
     * of 5" (the older {@code delegation_depth_exceeded} code is still recognised).
     */
    private static LumoAuthException annotate(LumoAuthApiException e, String prefix) {
        if (e.bodyField("error").map("delegation_depth_exceeded"::equals).orElse(false)) {
            int maxDepth = e.bodyAsMap().map(m -> m.get("max_depth")).filter(Number.class::isInstance)
                .map(n -> ((Number) n).intValue()).orElse(DelegationResource.MAX_DELEGATION_DEPTH);
            return new LumoAuthValidationException("delegation chain too deep (maximum depth: " + maxDepth + ")", e);
        }
        String description = e.bodyField("error_description").orElse("");
        if (e.bodyField("error").map("invalid_request"::equals).orElse(false)
            && description.regionMatches(true, 0, "Delegation chain too deep", 0, "Delegation chain too deep".length())) {
            java.util.regex.Matcher limit = DEPTH_REFUSAL.matcher(description);
            int maxDepth = limit.find() ? Integer.parseInt(limit.group(1)) : DelegationResource.MAX_DELEGATION_DEPTH;
            return new LumoAuthValidationException("delegation chain too deep (maximum depth: " + maxDepth + "): " + description, e);
        }
        return LumoAuthApiException.of(e.statusCode(), e.code(), prefix + ": " + e.getMessage(), e.body(),
            e instanceof io.lumoauth.errors.LumoAuthRateLimitException r ? r.retryAfter().orElse(null) : null);
    }

    @SuppressWarnings("unused")
    private static List<String> list(String... values) {
        return values == null ? List.of() : Arrays.asList(values);
    }
}
