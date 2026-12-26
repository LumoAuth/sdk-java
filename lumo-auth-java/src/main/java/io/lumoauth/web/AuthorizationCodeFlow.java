package io.lumoauth.web;

import io.lumoauth.LumoAuth;
import io.lumoauth.errors.LumoAuthAuthenticationException;
import io.lumoauth.errors.LumoAuthConfigException;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.jose.SigningKey;
import io.lumoauth.model.AuthorizationResponse;
import io.lumoauth.model.AuthorizationUrlRequest;
import io.lumoauth.model.ClientAuthentication;
import io.lumoauth.model.Models;
import io.lumoauth.model.PushedAuthorizationResponse;
import io.lumoauth.model.CodeExchangeRequest;
import io.lumoauth.model.RefreshTokenRequest;
import io.lumoauth.model.RevokeRequest;
import io.lumoauth.model.TokenResponse;
import io.lumoauth.model.UserInfo;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * The OAuth 2.1 Authorization Code + PKCE flow as framework-neutral steps, for
 * web apps that are not on Spring (the Spring Boot starter wires Spring
 * Security's own OIDC login instead).
 *
 * <p>Options for high-assurance applications: {@link Builder#usePar} pushes each request first (RFC
 * 9126; the browser sees only the client ID and a reference), {@link Builder#requestObjectKey} signs the
 * request (JAR, RFC 9101), {@link Builder#responseMode} asks for a signed response ({@code jwt}: JARM),
 * which {@link #complete} verifies, and {@link Builder#clientAuthentication} authenticates the
 * application with a key instead of a secret.
 *
 * <pre>{@code
 * AuthorizationCodeFlow flow = AuthorizationCodeFlow.builder(lumo, clientId, "https://app.example.com/auth/callback")
 *     .clientSecret(clientSecret).build();
 *
 * // GET /auth/login
 * PendingLogin login = flow.start("/dashboard");
 * session.put("lumo_login", login);          // keep it server-side
 * response.redirect(login.authorizationUrl());
 *
 * // GET /auth/callback?code=...&state=...
 * SignedIn user = flow.complete(session.get("lumo_login"), request.queryParams());
 * session.put("lumo_user", user);
 * response.redirect(login.returnTo());
 * }</pre>
 */
public final class AuthorizationCodeFlow {

    /** The per-login state carried across the redirect. Store it server-side; it holds the PKCE verifier. */
    public record PendingLogin(String state, String codeVerifier, String redirectUri, String returnTo, String authorizationUrl) {
        /** The record without the state, the PKCE verifier and the query of the authorization URL. */
        @Override
        public String toString() {
            String address = authorizationUrl == null ? null
                : authorizationUrl.contains("?") ? authorizationUrl.substring(0, authorizationUrl.indexOf('?')) : authorizationUrl;
            return "PendingLogin[state=" + io.lumoauth.model.Models.secret(state) + ", codeVerifier="
                + io.lumoauth.model.Models.secret(codeVerifier) + ", redirectUri=" + redirectUri + ", returnTo=" + returnTo
                + ", authorizationUrl=" + address + "]";
        }
    }

    /** A signed-in user: their UserInfo claims and the tokens issued for them. */
    public record SignedIn(UserInfo user, TokenResponse tokens, Instant expiresAt) {
        public boolean expired() {
            return expiresAt != null && Instant.now().isAfter(expiresAt);
        }
    }

    private static final System.Logger LOG = System.getLogger("io.lumoauth.web");

    private final LumoAuth lumo;
    private final String clientId;
    private final String redirectUri;
    private final String scope;
    private final boolean usePar;
    private final ClientAuthentication clientAuthentication;
    private final String responseMode;
    private final SigningKey requestObjectKey;
    private final List<Map<String, Object>> authorizationDetails;

    private AuthorizationCodeFlow(Builder b) {
        if (b.lumo == null) {
            throw new LumoAuthConfigException("a LumoAuth client is required");
        }
        if (b.clientId == null || b.clientId.isBlank()) {
            throw new LumoAuthConfigException("clientId is required");
        }
        if (b.redirectUri == null || b.redirectUri.isBlank()) {
            throw new LumoAuthConfigException("redirectUri is required and must match a redirect URI registered on the OAuth client");
        }
        this.lumo = b.lumo;
        this.clientId = b.clientId;
        this.redirectUri = b.redirectUri;
        this.scope = b.scope == null || b.scope.isBlank() ? AuthorizationUrlRequest.DEFAULT_SCOPE : b.scope;
        this.usePar = b.usePar;
        this.responseMode = b.responseMode == null || b.responseMode.isBlank() ? null : b.responseMode;
        this.requestObjectKey = b.requestObjectKey;
        this.authorizationDetails = b.authorizationDetails;
        if (b.clientAuthentication != null) {
            this.clientAuthentication = b.clientAuthentication;
        } else if (b.clientSecret != null && !b.clientSecret.isBlank()) {
            this.clientAuthentication = ClientAuthentication.secretPost(b.clientId, b.clientSecret);
        } else {
            this.clientAuthentication = ClientAuthentication.none(b.clientId);
        }
    }

    public static Builder builder(LumoAuth lumo, String clientId, String redirectUri) {
        return new Builder(lumo, clientId, redirectUri);
    }

    /** Starts a login: generates PKCE and state and builds the authorization URL. {@code returnTo} is sanitised against open redirects. */
    public PendingLogin start(String returnTo) {
        Pkce.Pair pkce = Pkce.generate();
        String state = Pkce.randomToken(32);
        AuthorizationUrlRequest.Builder request = AuthorizationUrlRequest.builder(clientId, redirectUri)
            .scope(scope)
            .state(state)
            .codeChallenge(pkce.challenge())
            .authorizationDetails(authorizationDetails);
        if (responseMode != null) {
            request.extra("response_mode", responseMode);
        }
        AuthorizationUrlRequest params = request.build();
        String url;
        if (usePar) {
            PushedAuthorizationResponse pushed = requestObjectKey != null
                ? lumo.auth().pushAuthorizationRequest(lumo.auth().createRequestObject(params, requestObjectKey), clientAuthentication)
                : lumo.auth().pushAuthorizationRequest(params, clientAuthentication);
            url = lumo.auth().authorizationUrl(clientId, pushed.requestUri());
        } else if (requestObjectKey != null) {
            url = lumo.auth().authorizationUrl(AuthorizationUrlRequest.builder(clientId, redirectUri).scope(scope)
                .extra("request", lumo.auth().createRequestObject(params, requestObjectKey)).build());
        } else {
            url = lumo.auth().authorizationUrl(params);
        }
        return new PendingLogin(state, pkce.verifier(), redirectUri, sanitizeReturnTo(returnTo, "/"), url);
    }

    public PendingLogin start() {
        return start(null);
    }

    /**
     * Completes a login from the callback's query parameters: checks the error
     * and state parameters, exchanges the code, and fetches the user's claims.
     *
     * @throws LumoAuthAuthenticationException when the provider reported an error or the state does not match
     */
    public SignedIn complete(PendingLogin pending, Map<String, String> callbackParams) {
        return complete(pending, callbackParams, null);
    }

    /**
     * {@link #complete(PendingLogin, Map)} that asks the code exchange for a subset of the RFC 9396
     * authorization details the person approved (an empty list for none; null for all of them).
     */
    public SignedIn complete(PendingLogin pending, Map<String, String> callbackParams, List<? extends Map<String, ?>> authorizationDetails) {
        if (pending == null) {
            throw new LumoAuthAuthenticationException(0, null, "no login in progress", null);
        }
        String response = callbackParams.get("response");
        if (response != null && !response.isBlank()) {
            // JARM: the parameters come signed; the verification checks the state too.
            AuthorizationResponse verified = lumo.auth().verifyAuthorizationResponse(response, clientId, pending.state());
            Map<String, String> params = new java.util.LinkedHashMap<>();
            putIfSet(params, "code", verified.code());
            putIfSet(params, "state", verified.state());
            putIfSet(params, "error", verified.error());
            putIfSet(params, "error_description", verified.errorDescription());
            callbackParams = params;
        } else if (responseMode != null && responseMode.endsWith("jwt")) {
            throw new LumoAuthAuthenticationException(0, null, "the callback has no signed response although the request asked for one", null);
        }
        String error = callbackParams.get("error");
        if (error != null && !error.isBlank()) {
            String description = callbackParams.getOrDefault("error_description", "");
            throw new LumoAuthAuthenticationException(0, error, error + (description.isEmpty() ? "" : ": " + description), null);
        }
        String code = callbackParams.get("code");
        String state = callbackParams.get("state");
        if (code == null || code.isBlank() || state == null || state.isBlank()) {
            throw new LumoAuthValidationException("missing code or state");
        }
        if (!state.equals(pending.state())) {
            throw new LumoAuthAuthenticationException(0, null, "CSRF state mismatch", null);
        }
        CodeExchangeRequest exchange = CodeExchangeRequest.of(code, pending.redirectUri(), clientId).codeVerifier(pending.codeVerifier());
        if (authorizationDetails != null) {
            exchange = exchange.authorizationDetails(authorizationDetails);
        }
        TokenResponse tokens = lumo.auth().exchangeCode(exchange, clientAuthentication);
        UserInfo user = lumo.auth().userinfo(tokens.accessToken());
        return new SignedIn(user, tokens, expiry(tokens));
    }

    /**
     * Renews an expired session's access token with its refresh token, authenticating as the flow's
     * client; empty when there is nothing to refresh. The new token keeps the whole grant.
     */
    public Optional<SignedIn> refresh(SignedIn session) {
        return refresh(session, null);
    }

    /**
     * {@link #refresh(SignedIn)} that asks for a subset of the granted RFC 9396 authorization details
     * (an empty list for none; null for the whole grant).
     */
    public Optional<SignedIn> refresh(SignedIn session, List<? extends Map<String, ?>> authorizationDetails) {
        if (session == null || session.tokens().refreshToken() == null || session.tokens().refreshToken().isEmpty()) {
            return Optional.empty();
        }
        RefreshTokenRequest request = RefreshTokenRequest.of(session.tokens().refreshToken(), clientId, null);
        if (authorizationDetails != null) {
            request = request.authorizationDetails(authorizationDetails);
        }
        TokenResponse refreshed = lumo.auth().refreshToken(request, clientAuthentication);
        // A refresh answer may leave out the refresh token (no rotation) and the ID token: keep the earlier
        // ones, so the session can still be renewed and sign-out still sends id_token_hint. The
        // authorization details describe the new access token: LumoAuth leaves them out when it carries none.
        boolean keepRefresh = refreshed.refreshToken() == null || refreshed.refreshToken().isEmpty();
        boolean keepId = refreshed.idToken() == null || refreshed.idToken().isEmpty();
        if (keepRefresh || keepId) {
            refreshed = new TokenResponse(refreshed.accessToken(), keepRefresh ? session.tokens().refreshToken() : refreshed.refreshToken(),
                keepId ? session.tokens().idToken() : refreshed.idToken(), refreshed.tokenType(), refreshed.expiresIn(),
                refreshed.scope(), refreshed.issuedTokenType(), refreshed.authorizationDetails());
        }
        return Optional.of(new SignedIn(session.user(), refreshed, expiry(refreshed)));
    }

    /**
     * Best-effort server-side revocation of a session's refresh token, for sign-out, with the client
     * authentication of this flow. It never throws. A failure is logged as a warning on
     * {@code io.lumoauth.web}: the refresh token then stays valid until it expires.
     */
    public void revoke(SignedIn session) {
        if (session == null || session.tokens().refreshToken() == null || session.tokens().refreshToken().isEmpty()) {
            return;
        }
        try {
            lumo.auth().revoke(RevokeRequest.refreshToken(session.tokens().refreshToken(), clientId, null), clientAuthentication);
        } catch (RuntimeException e) {
            // A failure here must not strand the user in a session they asked to end.
            LOG.log(System.Logger.Level.WARNING, "could not revoke a refresh token at sign-out: " + e.getMessage());
        }
    }

    /** A client authenticated as the signed-in user, so authorization checks run under their identity. */
    public LumoAuth clientFor(SignedIn session) {
        return LumoAuth.builder()
            .baseUrl(lumo.baseUrl())
            .customDomain(lumo.customDomain().orElse(null))
            .orgId(lumo.orgId().orElse(null))
            .apiKey(null)
            .accessToken(session.tokens().accessToken())
            .httpClient(lumo.transport().httpClient())
            .timeout(lumo.transport().timeout())
            .build();
    }

    /** Blocks open redirects through a return-to parameter: only same-origin absolute paths pass. */
    public static String sanitizeReturnTo(String value, String fallback) {
        // Browsers read a backslash as a slash and drop tabs and line breaks, so a path with one of them can lead to
        // another host ("/" + tab + "/evil.com").
        if (value == null || !value.startsWith("/") || value.startsWith("//")
            || value.chars().anyMatch(c -> c == '\\' || Character.isISOControl(c))) {
            return fallback;
        }
        return value;
    }

    private static void putIfSet(Map<String, String> map, String key, String value) {
        if (value != null) {
            map.put(key, value);
        }
    }

    private static Instant expiry(TokenResponse tokens) {
        return tokens.expiresIn() > 0 ? Instant.now().plusSeconds(tokens.expiresIn()) : null;
    }

    public static final class Builder {
        private final LumoAuth lumo;
        private final String clientId;
        private final String redirectUri;
        private String clientSecret;
        private String scope;
        private boolean usePar;
        private ClientAuthentication clientAuthentication;
        private String responseMode;
        private SigningKey requestObjectKey;
        private List<Map<String, Object>> authorizationDetails = List.of();

        private Builder(LumoAuth lumo, String clientId, String redirectUri) {
            this.lumo = lumo;
            this.clientId = clientId;
            this.redirectUri = redirectUri;
        }

        /** Required for confidential clients; omit for public ones, which rely on PKCE alone. */
        public Builder clientSecret(String value) {
            this.clientSecret = value;
            return this;
        }

        /** Defaults to {@code openid profile email}. */
        public Builder scope(String value) {
            this.scope = value;
            return this;
        }

        /**
         * Pushes each authorization request to LumoAuth first (RFC 9126) and sends the browser with only
         * the client ID and the reference. Needed when the application has "Require PAR" or a FAPI profile.
         * Off by default.
         */
        public Builder usePar(boolean value) {
            this.usePar = value;
            return this;
        }

        /**
         * How the application authenticates at the PAR and token endpoints, instead of
         * {@link #clientSecret}: for example {@code ClientAuthentication.privateKeyJwt(clientId, signer)}.
         */
        public Builder clientAuthentication(ClientAuthentication value) {
            this.clientAuthentication = value;
            return this;
        }

        /**
         * The {@code response_mode}. {@code jwt}, {@code query.jwt}, {@code fragment.jwt} or
         * {@code form_post.jwt} asks for a signed response (JARM), which {@link AuthorizationCodeFlow#complete}
         * verifies; a callback without it is then refused.
         */
        public Builder responseMode(String value) {
            this.responseMode = value;
            return this;
        }

        /**
         * Signs each authorization request with this key (JAR, RFC 9101): pushed with {@link #usePar},
         * else sent as the {@code request} parameter. Register the key's public JWK on the application.
         */
        public Builder requestObjectKey(SigningKey value) {
            this.requestObjectKey = value;
            return this;
        }

        /**
         * RFC 9396 authorization details asked for at each sign-in (objects with a non-empty {@code type}):
         * in the authorization URL, the pushed request or the signed request object. What LumoAuth granted
         * comes back in {@link TokenResponse#authorizationDetails()} and stays across a refresh.
         */
        public Builder authorizationDetails(List<? extends Map<String, ?>> value) {
            this.authorizationDetails = Models.authorizationDetails(value);
            return this;
        }

        public AuthorizationCodeFlow build() {
            return new AuthorizationCodeFlow(this);
        }
    }
}
