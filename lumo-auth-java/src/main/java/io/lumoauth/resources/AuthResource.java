package io.lumoauth.resources;

import io.lumoauth.Routes;
import io.lumoauth.aauth.Jwk;
import io.lumoauth.errors.LumoAuthApiException;
import io.lumoauth.errors.LumoAuthApprovalDeniedException;
import io.lumoauth.errors.LumoAuthApprovalTimeoutException;
import io.lumoauth.errors.LumoAuthNetworkException;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.internal.ApiRequest;
import io.lumoauth.internal.HttpTransport;
import io.lumoauth.internal.Json;
import io.lumoauth.jose.Jws;
import io.lumoauth.jose.SigningKey;
import io.lumoauth.model.AuthorizationResponse;
import io.lumoauth.model.AuthorizationUrlRequest;
import io.lumoauth.model.BackchannelAuthorization;
import io.lumoauth.model.BackchannelAuthorizationRequest;
import io.lumoauth.model.ClientAuthentication;
import io.lumoauth.model.ClientRegistration;
import io.lumoauth.model.CodeExchangeRequest;
import io.lumoauth.model.DeviceAuthorization;
import io.lumoauth.model.DeviceAuthorizationRequest;
import io.lumoauth.model.IntrospectionResult;
import io.lumoauth.model.Models;
import io.lumoauth.model.PushedAuthorizationResponse;
import io.lumoauth.model.RefreshTokenRequest;
import io.lumoauth.model.RevokeRequest;
import io.lumoauth.model.TokenExchangeRequest;
import io.lumoauth.model.TokenPollOptions;
import io.lumoauth.model.TokenResponse;
import io.lumoauth.model.UserInfo;
import io.lumoauth.verify.IssuerKeys;
import io.lumoauth.verify.TokenVerificationException;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The org-scoped OAuth 2.1 and OpenID Connect endpoints: authorize (plain, pushed, signed), token
 * (every grant, with device and CIBA polling), device authorization, CIBA, introspection, dynamic
 * client registration, userinfo and revocation; and the JWTs around them (signed request objects,
 * JARM responses, client attestation PoPs).
 *
 * <p>Endpoints that authenticate a client take a {@link ClientAuthentication} and never carry the
 * SDK's default credential. With a DPoP signer on the client ({@code LumoAuth.builder().dpop(...)}),
 * token and PAR requests carry a proof, so what they issue is bound to the key.
 */
public final class AuthResource {

    public static final String GRANT_TYPE_TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";
    /** RFC 8693 token type: an opaque or at+jwt access token issued by the organization (the default). */
    public static final String TOKEN_TYPE_ACCESS_TOKEN = "urn:ietf:params:oauth:token-type:access_token";
    /** RFC 8693 token type: an at+jwt access token, or an external workload identity token presented by a registered agent. */
    public static final String TOKEN_TYPE_JWT = "urn:ietf:params:oauth:token-type:jwt";
    /** RFC 8693 token type: an OpenID Connect ID token issued by the organization to the exchanging client. */
    public static final String TOKEN_TYPE_ID_TOKEN = "urn:ietf:params:oauth:token-type:id_token";
    /**
     * RFC 8693 token type: a refresh token issued to the exchanging client. Refused as the subject when an agent acts
     * on a user's behalf (the actor token is an agent access token): 400 invalid_request.
     */
    public static final String TOKEN_TYPE_REFRESH_TOKEN = "urn:ietf:params:oauth:token-type:refresh_token";
    /** RFC 8628 device-code grant type. */
    public static final String GRANT_TYPE_DEVICE_CODE = "urn:ietf:params:oauth:grant-type:device_code";
    /** OpenID CIBA grant type. */
    public static final String GRANT_TYPE_CIBA = "urn:openid:params:grant-type:ciba";
    /** The {@code typ} of a signed request object (RFC 9101). */
    public static final String REQUEST_OBJECT_TYP = "oauth-authz-req+jwt";

    /** The RFC 9396 parameter and claim. */
    public static final String AUTHORIZATION_DETAILS = "authorization_details";
    /** The algorithms that LumoAuth accepts for a request object. */
    public static final Set<String> REQUEST_OBJECT_ALGORITHMS = Set.of(
        "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512");
    /** The lifetime of a request object when none is given. */
    public static final Duration DEFAULT_REQUEST_OBJECT_LIFETIME = Duration.ofMinutes(5);
    /** The longest lifetime this SDK signs a request object for. */
    public static final Duration MAX_REQUEST_OBJECT_LIFETIME = Duration.ofMinutes(10);
    /** The clock skew allowed for {@code exp} of a JARM response. */
    public static final Duration CLOCK_SKEW = Duration.ofSeconds(60);

    private final HttpTransport http;
    private volatile IssuerKeys issuerKeys;

    public AuthResource(HttpTransport http) {
        this.http = http;
    }

    /** The URL to redirect a user to in order to start the authorization-code flow. */
    public String authorizationUrl(AuthorizationUrlRequest params) {
        if (isBlank(params.clientId())) {
            throw new LumoAuthValidationException("clientId is required to build an authorization URL");
        }
        if (isBlank(params.redirectUri())) {
            throw new LumoAuthValidationException("redirectUri is required to build an authorization URL");
        }
        Routes.Route route = http.resolve(Routes.OAUTH_AUTHORIZE, null);
        return http.baseUrl() + route.path() + "?" + HttpTransport.formEncode(authorizeParameters(params));
    }

    /** Trades an authorization code for tokens. */
    public TokenResponse exchangeCode(CodeExchangeRequest params) {
        if (isBlank(params.code())) {
            throw new LumoAuthValidationException("code is required to exchange an authorization code");
        }
        Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", "authorization_code");
        form.put("code", params.code());
        form.put("redirect_uri", params.redirectUri());
        form.put("client_id", params.clientId());
        putIfPresent(form, "client_secret", params.clientSecret());
        putIfPresent(form, "code_verifier", params.codeVerifier());
        putDetailsIfPresent(form, params.authorizationDetails());
        return tokenRequest(form);
    }

    /**
     * Trades an authorization code for tokens, with any client authentication (a secret, a
     * {@code private_key_jwt} assertion, a client attestation, or {@code none} for a public client). The
     * request's own {@code clientSecret} is not used.
     */
    public TokenResponse exchangeCode(CodeExchangeRequest params, ClientAuthentication client) {
        if (isBlank(params.code())) {
            throw new LumoAuthValidationException("code is required to exchange an authorization code");
        }
        requireClient(client);
        Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", "authorization_code");
        form.put("code", params.code());
        form.put("redirect_uri", params.redirectUri());
        putIfPresent(form, "code_verifier", params.codeVerifier());
        putDetailsIfPresent(form, params.authorizationDetails());
        return tokenRequest(form, client);
    }

    /** Exchanges a refresh token for a new access token. */
    public TokenResponse refreshToken(RefreshTokenRequest params) {
        if (isBlank(params.refreshToken())) {
            throw new LumoAuthValidationException("refreshToken is required");
        }
        Map<String, String> form = refreshForm(params);
        form.put("client_id", params.clientId());
        putIfPresent(form, "client_secret", params.clientSecret());
        return tokenRequest(form);
    }

    /**
     * A refresh-token grant that authenticates as {@code client} (each attempt, so a DPoP nonce retry gets a
     * new assertion); {@code clientId} and {@code clientSecret} of {@code params} are not used.
     */
    public TokenResponse refreshToken(RefreshTokenRequest params, ClientAuthentication client) {
        if (isBlank(params.refreshToken())) {
            throw new LumoAuthValidationException("refreshToken is required");
        }
        requireClient(client);
        return tokenRequest(refreshForm(params), client);
    }

    private static Map<String, String> refreshForm(RefreshTokenRequest params) {
        Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", "refresh_token");
        form.put("refresh_token", params.refreshToken());
        if (!params.scopes().isEmpty()) {
            form.put("scope", Models.joinScopes(params.scopes()));
        }
        putDetailsIfPresent(form, params.authorizationDetails());
        return form;
    }

    /** A token request's {@code authorization_details}: absent for null (the whole grant), {@code []} for none. */
    private static void putDetailsIfPresent(Map<String, String> form, List<Map<String, Object>> details) {
        if (details != null) {
            form.put(AUTHORIZATION_DETAILS, Json.encodeVerbatimToString(details));
        }
    }

    /** The machine-to-machine client-credentials grant. No scopes means the client's defaults. */
    public TokenResponse clientCredentials(String clientId, String clientSecret, String... scopes) {
        return clientCredentials(clientId, clientSecret, scopes == null ? List.of() : Arrays.asList(scopes));
    }

    public TokenResponse clientCredentials(String clientId, String clientSecret, List<String> scopes) {
        if (isBlank(clientId) || isBlank(clientSecret)) {
            throw new LumoAuthValidationException(
                "clientId and clientSecret are both required for the client-credentials grant");
        }
        Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", "client_credentials");
        form.put("client_id", clientId);
        form.put("client_secret", clientSecret);
        if (scopes != null && !scopes.isEmpty()) {
            form.put("scope", Models.joinScopes(scopes));
        }
        return tokenRequest(form);
    }

    /**
     * An RFC 8693 exchange: the primitive behind delegation and MCP audience scoping. The subject must
     * still be an active principal: a deactivated or blocked user, or a suspended agent, gets
     * {@code invalid_grant}. A JIT task token is never accepted as the subject.
     *
     * <p>An agent that acts for a user sends its {@code actorToken}, which authenticates it. A confidential
     * application that exchanges a token of its own also authenticates itself: set
     * {@link TokenExchangeRequest#client(io.lumoauth.model.ClientAuthentication)}.
     */
    public TokenResponse tokenExchange(TokenExchangeRequest params) {
        if (isBlank(params.subjectToken())) {
            throw new LumoAuthValidationException("subjectToken is required for a token exchange");
        }
        Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", GRANT_TYPE_TOKEN_EXCHANGE);
        form.put("subject_token", params.subjectToken());
        form.put("subject_token_type", isBlank(params.subjectTokenType()) ? TOKEN_TYPE_ACCESS_TOKEN : params.subjectTokenType());
        if (!isBlank(params.actorToken())) {
            form.put("actor_token", params.actorToken());
            form.put("actor_token_type", isBlank(params.actorTokenType()) ? TOKEN_TYPE_ACCESS_TOKEN : params.actorTokenType());
        }
        putIfPresent(form, "audience", params.audience());
        putIfPresent(form, "resource", params.resource());
        if (!params.scopes().isEmpty()) {
            form.put("scope", Models.joinScopes(params.scopes()));
        }
        return tokenRequest(form, params.client());
    }

    /** Invalidates an access or refresh token. Revoking a refresh token also invalidates the tokens derived from it. */
    public void revoke(RevokeRequest params) {
        if (isBlank(params.token())) {
            throw new LumoAuthValidationException("token is required to revoke");
        }
        Map<String, String> form = new LinkedHashMap<>();
        form.put("token", params.token());
        putIfPresent(form, "token_type_hint", params.tokenTypeHint());
        putIfPresent(form, "client_id", params.clientId());
        putIfPresent(form, "client_secret", params.clientSecret());
        // The revocation endpoint authenticates through the form body.
        http.callNode(Routes.OAUTH_REVOKE, null, ApiRequest.empty().withForm(form).noAuth());
    }

    /** The OIDC UserInfo claims for the client's own credential. */
    public UserInfo userinfo() {
        return userinfo(null);
    }

    /** The OIDC UserInfo claims for an access token (null for the client's own credential). */
    public UserInfo userinfo(String accessToken) {
        ApiRequest request = ApiRequest.empty();
        if (!isBlank(accessToken)) {
            request.header("Authorization", "Bearer " + accessToken);
        }
        return http.call(Routes.OAUTH_USERINFO, null, request, UserInfo.class);
    }


    /**
     * The client-credentials grant with any client authentication: a secret, a {@code private_key_jwt}
     * assertion or a client attestation. No scopes means the client's defaults.
     */
    public TokenResponse clientCredentials(ClientAuthentication client, List<String> scopes) {
        return clientCredentials(client, scopes, null);
    }

    /**
     * {@link #clientCredentials(ClientAuthentication, List)} for one API: {@code resource} (RFC 8707)
     * becomes the token's {@code aud}, for example the Resource URI of an MCP server.
     */
    public TokenResponse clientCredentials(ClientAuthentication client, List<String> scopes, String resource) {
        requireClient(client);
        Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", "client_credentials");
        if (scopes != null && !scopes.isEmpty()) {
            form.put("scope", Models.joinScopes(scopes));
        }
        putIfPresent(form, "resource", resource);
        return tokenRequest(form, client);
    }

    // ── Device authorization (RFC 8628) ───────────────────────────────

    /**
     * Starts the device flow. Show the answer's user code and verification URI to the person, then
     * call {@link #pollDeviceToken}. A public client sends its {@code client_id} only
     * ({@link ClientAuthentication#none}); a confidential client authenticates as at the token endpoint.
     *
     * <pre>{@code
     * DeviceAuthorization device = lumo.auth().deviceAuthorization(
     *     DeviceAuthorizationRequest.publicClient(clientId).scopes("openid", "offline_access"));
     * System.out.println("Open " + device.verificationUri() + " and enter " + device.userCode());
     * TokenResponse tokens = lumo.auth().pollDeviceToken(device.deviceCode(), device.pollOptions(ClientAuthentication.none(clientId)));
     * }</pre>
     */
    public DeviceAuthorization deviceAuthorization(DeviceAuthorizationRequest params) {
        Map<String, String> form = new LinkedHashMap<>();
        if (!params.scopes().isEmpty()) {
            form.put("scope", Models.joinScopes(params.scopes()));
        }
        putIfPresent(form, "resource", params.resource());
        if (!params.authorizationDetails().isEmpty()) {
            form.put(AUTHORIZATION_DETAILS, Json.encodeVerbatimToString(params.authorizationDetails()));
        }
        DeviceAuthorization answer = http.call(Routes.OAUTH_DEVICE_AUTHORIZATION, null,
            authenticated(ApiRequest.empty().withForm(form), params.client()).noAuth(), DeviceAuthorization.class);
        if (answer == null || isBlank(answer.deviceCode()) || isBlank(answer.userCode())) {
            throw new LumoAuthValidationException("the device authorization endpoint returned no device_code or user_code");
        }
        return answer;
    }

    /**
     * Polls the token endpoint for a device code until the person approves, refuses, or the code
     * expires. Waits {@code interval} (5 s by default) before each request, keeps polling on
     * {@code authorization_pending} and adds 5 s on {@code slow_down}.
     *
     * @throws LumoAuthApprovalDeniedException  the person refused ({@code access_denied})
     * @throws LumoAuthApprovalTimeoutException the code expired ({@code expired_token}) or the deadline passed
     * @throws LumoAuthNetworkException         the thread was interrupted
     */
    public TokenResponse pollDeviceToken(String deviceCode, TokenPollOptions options) {
        if (isBlank(deviceCode)) {
            throw new LumoAuthValidationException("a device code is required");
        }
        Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", GRANT_TYPE_DEVICE_CODE);
        form.put("device_code", deviceCode);
        return poll(form, options, "the device code");
    }

    // ── Pushed authorization requests (RFC 9126) ──────────────────────

    /**
     * Pushes the parameters of an authorization request to LumoAuth and returns a reference to them.
     * Send the browser to {@link #authorizationUrl(String, String)} with it: the browser then sees only
     * the client ID and the reference. With a DPoP signer on the client the proof binds the code to the key.
     *
     * <pre>{@code
     * PushedAuthorizationResponse pushed = lumo.auth().pushAuthorizationRequest(
     *     AuthorizationUrlRequest.builder(clientId, redirectUri).state(state).codeChallenge(challenge).build(),
     *     ClientAuthentication.secretBasic(clientId, clientSecret));
     * response.sendRedirect(lumo.auth().authorizationUrl(clientId, pushed.requestUri()));
     * }</pre>
     */
    public PushedAuthorizationResponse pushAuthorizationRequest(AuthorizationUrlRequest params, ClientAuthentication client) {
        Map<String, String> form = authorizeParameters(params);
        form.remove("client_id");
        return push(form, client);
    }

    /**
     * Pushes a signed request object (JAR, RFC 9101) instead of plain parameters: the form for FAPI 2
     * Message Signing. Build it with {@link #createRequestObject}.
     */
    public PushedAuthorizationResponse pushAuthorizationRequest(String requestObject, ClientAuthentication client) {
        if (isBlank(requestObject)) {
            throw new LumoAuthValidationException("a request object is required");
        }
        Map<String, String> form = new LinkedHashMap<>();
        form.put("request", requestObject);
        return push(form, client);
    }

    private PushedAuthorizationResponse push(Map<String, String> form, ClientAuthentication client) {
        requireClient(client);
        PushedAuthorizationResponse answer = http.call(Routes.OAUTH_PAR, null,
            authenticated(ApiRequest.empty().withForm(form), client).noAuth().dpopProof(), PushedAuthorizationResponse.class);
        if (answer == null || isBlank(answer.requestUri())) {
            throw new LumoAuthValidationException("the PAR endpoint returned no request_uri");
        }
        return answer;
    }

    /** The authorization URL for a pushed request: it carries only {@code client_id} and {@code request_uri}. */
    public String authorizationUrl(String clientId, String requestUri) {
        if (isBlank(clientId) || isBlank(requestUri)) {
            throw new LumoAuthValidationException("clientId and requestUri are required for an authorization URL");
        }
        Map<String, String> query = new LinkedHashMap<>();
        query.put("client_id", clientId);
        query.put("request_uri", requestUri);
        return http.baseUrl() + http.resolve(Routes.OAUTH_AUTHORIZE, null).path() + "?" + HttpTransport.formEncode(query);
    }

    // ── Signed request objects (JAR, RFC 9101) and JARM ───────────────

    /** {@link #createRequestObject(AuthorizationUrlRequest, SigningKey, Duration)} valid for 5 minutes. */
    public String createRequestObject(AuthorizationUrlRequest params, SigningKey key) {
        return createRequestObject(params, key, null);
    }

    /**
     * A signed request object: the authorization parameters as JWT claims, plus {@code iss} = the client
     * ID, {@code aud} = the organization's issuer, {@code iat}, {@code nbf} = now, {@code exp} and a
     * {@code jti}. Header {@code typ: oauth-authz-req+jwt}, the key's {@code alg} (RS, PS or ES: LumoAuth
     * accepts no EdDSA here) and {@code kid}. Register the key's public JWK on the application. Send it
     * with {@link #pushAuthorizationRequest(String, ClientAuthentication)}, or as the {@code request}
     * parameter of an authorization URL.
     *
     * @param lifetime up to 10 minutes; null for 5 minutes
     */
    public String createRequestObject(AuthorizationUrlRequest params, SigningKey key, Duration lifetime) {
        if (key == null) {
            throw new LumoAuthValidationException("a signing key is required for a request object");
        }
        if (!REQUEST_OBJECT_ALGORITHMS.contains(key.algorithm())) {
            throw new LumoAuthValidationException("LumoAuth accepts request objects signed with "
                + String.join(", ", new java.util.TreeSet<>(REQUEST_OBJECT_ALGORITHMS)) + ", not " + key.algorithm());
        }
        Duration life = lifetime == null ? DEFAULT_REQUEST_OBJECT_LIFETIME : lifetime;
        if (life.isNegative() || life.isZero() || life.compareTo(MAX_REQUEST_OBJECT_LIFETIME) > 0) {
            throw new LumoAuthValidationException("a request object lives from 1 second to 10 minutes");
        }
        Map<String, Object> claims = new LinkedHashMap<>(authorizeParameters(params));
        if (claims.get(AUTHORIZATION_DETAILS) instanceof String text) {
            // A JSON array claim, not a string (RFC 9396 section 3), also when it came as an extra parameter.
            claims.put(AUTHORIZATION_DETAILS, requestObjectDetails(text));
        }
        long now = Instant.now().getEpochSecond();
        claims.put("iss", params.clientId());
        claims.put("aud", http.issuer());
        claims.put("iat", now);
        claims.put("nbf", now);
        claims.put("exp", now + life.toSeconds());
        claims.put("jti", Jws.randomId(24));
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("typ", REQUEST_OBJECT_TYP);
        return key.sign(header, claims);
    }

    /**
     * Verifies a JARM response JWT (the {@code response} parameter of a callback that used a
     * {@code *.jwt} response mode) and returns its parameters. Checks: a compact JWS with an asymmetric
     * {@code alg} (never {@code none} or HMAC) and a {@code kid}; the signature against the issuer's key
     * set from discovery; {@code iss} = the organization's issuer; {@code aud} = {@code clientId};
     * {@code exp} not passed (60 s skew); and the state, when {@code expectedState} is given. An error
     * response is returned, not thrown: check {@link AuthorizationResponse#isError()}.
     *
     * @throws TokenVerificationException (code {@code invalid_authorization_response}) when a check fails;
     *                                    {@code jwks_fetch_failed} when the keys cannot be read
     */
    public AuthorizationResponse verifyAuthorizationResponse(String responseJwt, String clientId, String expectedState) {
        if (isBlank(clientId)) {
            throw new LumoAuthValidationException("clientId is required to verify an authorization response");
        }
        String refused = TokenVerificationException.INVALID_AUTHORIZATION_RESPONSE;
        Jws.Decoded jwt;
        try {
            jwt = Jws.decode(responseJwt);
        } catch (LumoAuthValidationException e) {
            throw new TokenVerificationException(refused, "the authorization response is not a JWT");
        }
        String alg = jwt.headerString("alg");
        if (alg == null || !Jws.ALGORITHMS.contains(alg)) {
            throw new TokenVerificationException(refused, "the authorization response's alg " + alg + " is not allowed");
        }
        String kid = jwt.headerString("kid");
        if (isBlank(kid)) {
            throw new TokenVerificationException(refused, "the authorization response has no kid");
        }
        String issuer = stripSlash(http.issuer());
        if (!(jwt.claims().get("iss") instanceof String iss) || !stripSlash(iss).equals(issuer)) {
            throw new TokenVerificationException(refused, "the authorization response comes from another issuer");
        }
        Jwk key = issuerKeys().find(kid).orElseThrow(() ->
            new TokenVerificationException(refused, "no signing key with kid " + kid + " in the organization's keys"));
        if (key.use() != null && !"sig".equals(key.use()) || !Jws.keyFits(alg, key)) {
            throw new TokenVerificationException(refused, "the signing key does not fit alg " + alg);
        }
        if (!Jws.verify(jwt, key.toPublicKey())) {
            throw new TokenVerificationException(refused, "the authorization response signature is invalid");
        }
        Object aud = jwt.claims().get("aud");
        boolean forUs = clientId.equals(aud) || aud instanceof List<?> list && list.contains(clientId);
        if (!forUs) {
            throw new TokenVerificationException(refused, "the authorization response is for another client");
        }
        if (!(jwt.claims().get("exp") instanceof Number exp)
            || Instant.now().minus(CLOCK_SKEW).getEpochSecond() >= exp.longValue()) {
            throw new TokenVerificationException(refused, "the authorization response has expired");
        }
        String state = jwt.claimString("state");
        if (expectedState != null && (state == null || !MessageDigest.isEqual(
            state.getBytes(StandardCharsets.UTF_8), expectedState.getBytes(StandardCharsets.UTF_8)))) {
            throw new TokenVerificationException(refused, "the state of the authorization response does not match");
        }
        return new AuthorizationResponse(jwt.claimString("code"), state, jwt.claimString("iss"), jwt.claimString("error"),
            jwt.claimString("error_description"), jwt.claims());
    }

    /** {@link #verifyAuthorizationResponse(String, String, String)} without a state check. */
    public AuthorizationResponse verifyAuthorizationResponse(String responseJwt, String clientId) {
        return verifyAuthorizationResponse(responseJwt, clientId, null);
    }

    // ── Client attestation ────────────────────────────────────────────

    /**
     * The two headers of attestation-based client authentication ({@code attest_jwt_client_auth}):
     * {@code OAuth-Client-Attestation} with the attestation as given, and {@code OAuth-Client-Attestation-PoP}
     * with a new PoP JWT signed with the instance key ({@code iss} = the client ID from the attestation's
     * {@code sub}, {@code aud} = the issuer, {@code jti}, {@code iat}, {@code exp}, and {@code challenge}
     * when given). For requests that this SDK makes, use {@link ClientAuthentication#attestation} instead.
     */
    public Map<String, String> clientAttestationHeaders(String attestation, SigningKey instanceKey, String challenge) {
        String clientId;
        try {
            clientId = Jws.decode(attestation).claimString("sub");
        } catch (LumoAuthValidationException e) {
            throw new LumoAuthValidationException("the client attestation is not a JWT", e);
        }
        if (isBlank(clientId)) {
            throw new LumoAuthValidationException("the client attestation names no client (sub)");
        }
        Map<String, String> out = new LinkedHashMap<>();
        out.put(ClientAuthentication.ATTESTATION_HEADER, attestation);
        out.put(ClientAuthentication.ATTESTATION_POP_HEADER,
            ClientAuthentication.attestationPop(clientId, http.issuer(), instanceKey, challenge, Clock.systemUTC()));
        return out;
    }

    // ── CIBA (poll mode) ──────────────────────────────────────────────

    /**
     * Asks LumoAuth to authenticate a person out of band (OpenID CIBA, poll mode): by push to their
     * LumoAuth app, or by an e-mail that links to their sign-in requests. Then poll with
     * {@link #pollBackchannelToken}. The application needs CIBA turned on.
     */
    public BackchannelAuthorization backchannelAuthorize(BackchannelAuthorizationRequest params) {
        int hints = (isBlank(params.loginHint()) ? 0 : 1) + (isBlank(params.idTokenHint()) ? 0 : 1)
            + (isBlank(params.loginHintToken()) ? 0 : 1);
        if (hints != 1) {
            throw new LumoAuthValidationException("name the person with exactly one of loginHint, idTokenHint and loginHintToken");
        }
        if (params.scopes().isEmpty()) {
            throw new LumoAuthValidationException("a CIBA request needs scopes, for example openid");
        }
        Map<String, String> form = new LinkedHashMap<>();
        form.put("scope", Models.joinScopes(params.scopes()));
        putIfPresent(form, "login_hint", params.loginHint());
        putIfPresent(form, "id_token_hint", params.idTokenHint());
        putIfPresent(form, "login_hint_token", params.loginHintToken());
        putIfPresent(form, "binding_message", params.bindingMessage());
        putIfPresent(form, "acr_values", params.acrValues());
        if (params.requestedExpiry() > 0) {
            form.put("requested_expiry", Integer.toString(params.requestedExpiry()));
        }
        BackchannelAuthorization answer = http.call(Routes.OAUTH_BACKCHANNEL_AUTHORIZE, null,
            authenticated(ApiRequest.empty().withForm(form), params.client()).noAuth(), BackchannelAuthorization.class);
        if (answer == null || isBlank(answer.authReqId())) {
            throw new LumoAuthValidationException("the CIBA endpoint returned no auth_req_id");
        }
        return answer;
    }

    /**
     * Polls the token endpoint with the CIBA grant until the person approves or refuses, or the request
     * expires: the same rules and errors as {@link #pollDeviceToken}.
     */
    public TokenResponse pollBackchannelToken(String authReqId, TokenPollOptions options) {
        if (isBlank(authReqId)) {
            throw new LumoAuthValidationException("an auth_req_id is required");
        }
        Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", GRANT_TYPE_CIBA);
        form.put("auth_req_id", authReqId);
        return poll(form, options, "the authentication request");
    }

    // ── Introspection (RFC 7662) ──────────────────────────────────────

    /** {@link #introspect(String, String, ClientAuthentication)} without a token type hint. */
    public IntrospectionResult introspect(String token, ClientAuthentication client) {
        return introspect(token, null, client);
    }

    /**
     * Asks LumoAuth whether a token is live, and about whom. {@code active == false} is a normal result,
     * never an exception. Only the client that the token was issued to (or a resource in its {@code aud})
     * learns that a token is active. Agents authenticate with their own credential.
     *
     * @param tokenTypeHint {@code access_token}, {@code refresh_token} or null
     */
    public IntrospectionResult introspect(String token, String tokenTypeHint, ClientAuthentication client) {
        if (isBlank(token)) {
            throw new LumoAuthValidationException("a token is required to introspect");
        }
        requireClient(client);
        Map<String, String> form = new LinkedHashMap<>();
        form.put("token", token);
        putIfPresent(form, "token_type_hint", tokenTypeHint);
        IntrospectionResult result = http.call(Routes.OAUTH_INTROSPECT, null,
            authenticated(ApiRequest.empty().withForm(form), client).noAuth(), IntrospectionResult.class);
        return result == null ? IntrospectionResult.INACTIVE : result;
    }

    // ── Dynamic client registration (RFC 7591 / 7592) ─────────────────

    /**
     * Registers a client from RFC 7591 metadata ({@code client_name}, {@code redirect_uris},
     * {@code grant_types}, {@code token_endpoint_auth_method}, {@code jwks}, ...), where the organization
     * allows open registration, or with this client's API key when it holds
     * {@code admin:clients:register}. A bearer token of this client is never sent as an initial access token.
     */
    public ClientRegistration registerClient(Map<String, Object> metadata) {
        return registerClient(metadata, null);
    }

    /**
     * {@link #registerClient(Map)} with an initial access token ({@code Authorization: Bearer}).
     * The answer holds the client secret and the registration access token, shown once.
     */
    public ClientRegistration registerClient(Map<String, Object> metadata, String initialAccessToken) {
        if (metadata == null || metadata.isEmpty()) {
            throw new LumoAuthValidationException("client metadata is required to register a client");
        }
        ApiRequest request = ApiRequest.json(metadata).noAuth();
        if (!isBlank(initialAccessToken)) {
            request.header("Authorization", "Bearer " + initialAccessToken);
        } else {
            http.apiKey().ifPresent(key -> request.header("X-API-Key", key));
        }
        ClientRegistration answer = http.call(Routes.OAUTH_REGISTER_CLIENT, null, request, ClientRegistration.class);
        if (answer == null || isBlank(answer.clientId())) {
            throw new LumoAuthValidationException("the registration endpoint returned no client_id");
        }
        return answer;
    }

    /** The stored metadata of a registered client, read with its registration access token (RFC 7592 §2.1). */
    public ClientRegistration getClientConfiguration(String clientId, String registrationAccessToken) {
        if (isBlank(clientId) || isBlank(registrationAccessToken)) {
            throw new LumoAuthValidationException("clientId and registrationAccessToken are required");
        }
        ApiRequest request = ApiRequest.empty().noAuth().header("Authorization", "Bearer " + registrationAccessToken);
        return http.call(Routes.OAUTH_GET_CLIENT_CONFIGURATION, Map.of("clientId", clientId), request, ClientRegistration.class);
    }

    // ── Internal ──────────────────────────────────────────────────────

    /** The issuer's key cache that JARM verification uses (one per client). */
    IssuerKeys issuerKeys() {
        IssuerKeys keys = issuerKeys;
        if (keys == null) {
            synchronized (this) {
                if (issuerKeys == null) {
                    issuerKeys = IssuerKeys.forTransport(http);
                }
                keys = issuerKeys;
            }
        }
        return keys;
    }

    /** Sets the issuer keys that JARM verification uses (a test, or keys that you distribute yourself). */
    public void useIssuerKeys(IssuerKeys keys) {
        this.issuerKeys = keys;
    }

    private TokenResponse poll(Map<String, String> grant, TokenPollOptions options, String what) {
        if (options == null) {
            throw new LumoAuthValidationException("poll options with the client authentication are required");
        }
        Duration interval = options.interval();
        Instant deadline = options.clock().instant().plus(options.expiresIn());
        while (true) {
            try {
                options.sleeper().sleep(interval);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new LumoAuthNetworkException("polling for " + what + " was interrupted", e);
            }
            if (!options.clock().instant().isBefore(deadline)) {
                throw new LumoAuthApprovalTimeoutException("nobody approved " + what + " before the deadline", null);
            }
            try {
                return tokenRequest(new LinkedHashMap<>(grant), options.client());
            } catch (LumoAuthApiException e) {
                switch (e.code()) {
                    case "authorization_pending" -> {
                        // keep polling
                    }
                    case "slow_down" -> interval = interval.plus(TokenPollOptions.SLOW_DOWN_STEP);
                    case "access_denied" -> throw new LumoAuthApprovalDeniedException(
                        "the person refused " + what + ": " + e.getMessage(), e);
                    case "expired_token" -> throw new LumoAuthApprovalTimeoutException(
                        what + " expired before the person answered: " + e.getMessage(), e);
                    default -> throw e;
                }
            }
        }
    }

    /** The parameters of an authorization request, as query parameters or request-object claims. */
    private static Map<String, String> authorizeParameters(AuthorizationUrlRequest params) {
        if (isBlank(params.clientId())) {
            throw new LumoAuthValidationException("clientId is required for an authorization request");
        }
        if (isBlank(params.redirectUri())) {
            throw new LumoAuthValidationException("redirectUri is required for an authorization request");
        }
        Map<String, String> query = new LinkedHashMap<>();
        query.put("response_type", isBlank(params.responseType()) ? "code" : params.responseType());
        query.put("client_id", params.clientId());
        query.put("redirect_uri", params.redirectUri());
        query.put("scope", isBlank(params.scope()) ? AuthorizationUrlRequest.DEFAULT_SCOPE : params.scope());
        putIfPresent(query, "state", params.state());
        if (!isBlank(params.codeChallenge())) {
            query.put("code_challenge", params.codeChallenge());
            query.put("code_challenge_method", isBlank(params.codeChallengeMethod()) ? "S256" : params.codeChallengeMethod());
        }
        putIfPresent(query, "prompt", params.prompt());
        putIfPresent(query, "access_type", params.accessType());
        query.putAll(params.extra());
        if (!params.authorizationDetails().isEmpty()) {
            query.put(AUTHORIZATION_DETAILS, Json.encodeVerbatimToString(params.authorizationDetails()));
        }
        return query;
    }

    /** The {@code authorization_details} JSON text of a request as the array a request object carries. */
    private static List<Map<String, Object>> requestObjectDetails(String text) {
        Object value = Json.toValue(Json.tryParse(text.getBytes(StandardCharsets.UTF_8)));
        if (!(value instanceof List<?> list) || list.stream().anyMatch(entry -> !(entry instanceof Map))) {
            throw new LumoAuthValidationException("authorization_details must be a JSON array of objects");
        }
        List<Map<String, Object>> entries = new ArrayList<>();
        for (Object entry : list) {
            Map<String, Object> copy = new LinkedHashMap<>();
            ((Map<?, ?>) entry).forEach((k, v) -> copy.put(String.valueOf(k), v));
            entries.add(copy);
        }
        return Models.authorizationDetails(entries);
    }

    private static void requireClient(ClientAuthentication client) {
        if (client == null) {
            throw new LumoAuthValidationException("client authentication is required for this endpoint");
        }
    }

    private static String stripSlash(String value) {
        String out = value;
        while (out.endsWith("/")) {
            out = out.substring(0, out.length() - 1);
        }
        return out;
    }

    private TokenResponse tokenRequest(Map<String, String> form) {
        return tokenRequest(form, null);
    }

    /** A token request; {@code client} authenticates each attempt (a nonce retry gets a new assertion). */
    private TokenResponse tokenRequest(Map<String, String> form, ClientAuthentication client) {
        TokenResponse token = http.call(Routes.OAUTH_TOKEN, null, authenticated(ApiRequest.empty().withForm(form), client)
            .noAuth().dpopProof(), TokenResponse.class);
        if (token == null || isBlank(token.accessToken())) {
            throw new LumoAuthValidationException("the token endpoint returned no access_token");
        }
        return token;
    }

    /** Adds {@code client} as a per-attempt authenticator, for the organization's issuer. */
    private ApiRequest authenticated(ApiRequest request, ClientAuthentication client) {
        if (client != null) {
            String issuer = http.issuer();
            request.authenticator((form, headers) -> client.applyTo(form, headers, issuer));
        }
        return request;
    }

    private static void putIfPresent(Map<String, String> form, String key, String value) {
        if (!isBlank(value)) {
            form.put(key, value);
        }
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }
}
