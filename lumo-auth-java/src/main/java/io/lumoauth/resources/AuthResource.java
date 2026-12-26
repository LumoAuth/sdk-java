package io.lumoauth.resources;

import com.fasterxml.jackson.databind.JsonNode;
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
import io.lumoauth.model.IdentityAssertion;
import io.lumoauth.model.IdentityAssertionRequest;
import io.lumoauth.model.RedeemIdentityAssertionRequest;
import io.lumoauth.model.TransactionToken;
import io.lumoauth.model.TransactionTokenRequest;
import io.lumoauth.model.BackchannelAuthorizationRequest;
import io.lumoauth.model.ClientAuthentication;
import io.lumoauth.model.ClientRegistration;
import io.lumoauth.model.CodeExchangeRequest;
import io.lumoauth.model.DeviceAuthorization;
import io.lumoauth.model.DeviceAuthorizationRequest;
import io.lumoauth.model.IntrospectionResult;
import io.lumoauth.model.Models;
import io.lumoauth.model.PushedAuthorizationResponse;
import io.lumoauth.model.RedeemWorkloadGrantRequest;
import io.lumoauth.model.RefreshTokenRequest;
import io.lumoauth.model.RevokeRequest;
import io.lumoauth.model.TokenExchangeRequest;
import io.lumoauth.model.TokenPollOptions;
import io.lumoauth.model.TokenResponse;
import io.lumoauth.model.UserInfo;
import io.lumoauth.model.WorkloadGrant;
import io.lumoauth.model.WorkloadGrantRequest;
import io.lumoauth.verify.IssuerKeys;
import io.lumoauth.verify.TokenVerificationException;

import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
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

    // Workload Authorization Grant (draft-carleton-workload-authz-grant-02; sdk-contract/vectors/workload-grant.json).
    /** The {@code grant_type} that presents a Workload Authorization Grant at a token endpoint (RFC 7523). */
    public static final String JWT_BEARER_GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer";
    /**
     * RFC 8693 token type of a Workload Authorization Grant: the {@code requested_token_type} that asks
     * LumoAuth for a grant, and the {@code issued_token_type} of the answer. It is never a subject or
     * actor token type.
     */
    public static final String WORKLOAD_GRANT_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:wag";
    /** The {@code typ} header of a Workload Authorization Grant. */
    public static final String WORKLOAD_GRANT_ASSERTION_TYPE = "oauth-wag+jwt";
    /**
     * The value that an authorization server lists in its metadata member
     * {@code authorization_grant_profiles_supported} when it accepts Workload Authorization Grants.
     */
    public static final String WORKLOAD_GRANT_PROFILE = "urn:ietf:params:oauth:grant-profile:wag";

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

    /** The hosts that a caller-named token endpoint may use with {@code http://}. */
    private static final Set<String> LOOPBACK_HOSTS = Set.of("localhost", "127.0.0.1", "[::1]");

    private final HttpTransport http;
    private volatile IssuerKeys issuerKeys;

    /** The client ID and secret of the {@code LumoAuth} client, or null: the default of the calls that need one. */
    private final ClientAuthentication ownClient;

    public AuthResource(HttpTransport http) {
        this(http, null);
    }

    /**
     * @param ownClient how the application of this client authenticates, or null. The calls that
     *                  always need a client credential use it when the request names none.
     */
    public AuthResource(HttpTransport http, ClientAuthentication ownClient) {
        this.http = http;
        this.ownClient = ownClient;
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

    // ── Transaction tokens ────────────────────────────────────────────

    /** The token type of a transaction token (draft-ietf-oauth-transaction-tokens). */
    public static final String TRANSACTION_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:txn_token";
    /** The {@code typ} header of a transaction token. */
    public static final String TRANSACTION_TOKEN_TYP = "txn_token+jwt";
    /** The audience of a transaction token is the organization's issuer followed by this suffix. */
    public static final String TRANSACTION_TOKEN_AUDIENCE_SUFFIX = "/txn";

    private static final java.util.regex.Pattern PURPOSE = java.util.regex.Pattern.compile("^[\\x21-\\x7e]{1,64}$");

    /** {@link #requestTransactionToken(TransactionTokenRequest)} for the scope of the subject token and no purpose. */
    public TransactionToken requestTransactionToken(String subjectToken) {
        return requestTransactionToken(TransactionTokenRequest.of(subjectToken));
    }

    /**
     * Exchanges the token of an incoming request for a transaction token: a signed token that lasts a
     * few minutes and carries the user, the scope, the purpose and the requesting workload to the
     * internal services behind the entry service. The organization turns the feature on. An internal
     * service verifies the token with {@code TransactionTokenVerifier}.
     *
     * <p>The application authenticates with {@link TransactionTokenRequest#client}, else with the
     * client ID and secret of the {@code LumoAuth} client.
     *
     * @throws LumoAuthValidationException an empty subject token, a refresh token as the subject, or a
     *                                     purpose that is not 1 to 64 printable ASCII characters
     *                                     without a space (before any request); or an answer that
     *                                     is not a transaction token
     * @throws io.lumoauth.errors.LumoAuthConfigException no client credential (before any request)
     */
    public TransactionToken requestTransactionToken(TransactionTokenRequest params) {
        if (params == null || isBlank(params.subjectToken())) {
            throw new LumoAuthValidationException("subjectToken is required: the token of the incoming request");
        }
        String subjectType = isBlank(params.subjectTokenType()) ? TOKEN_TYPE_ACCESS_TOKEN : params.subjectTokenType();
        if (TOKEN_TYPE_REFRESH_TOKEN.equals(subjectType)) {
            throw new LumoAuthValidationException("a refresh token cannot be exchanged for a transaction token");
        }
        if (params.purpose() != null && !PURPOSE.matcher(params.purpose()).matches()) {
            throw new LumoAuthValidationException(
                "purpose must be 1 to 64 printable ASCII characters without a space, such as \"schedule-meeting\"");
        }
        ClientAuthentication client = clientFor(params.client(), "a transaction token");
        Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", GRANT_TYPE_TOKEN_EXCHANGE);
        form.put("subject_token", params.subjectToken());
        form.put("subject_token_type", subjectType);
        form.put("requested_token_type", TRANSACTION_TOKEN_TYPE);
        if (params.purpose() != null) {
            form.put("purpose", params.purpose());
        }
        String scope = grantScope(params.scopes());
        if (scope != null) {
            form.put("azd", Json.encodeToString(Map.of("scope", scope)));
        }
        JsonNode answer = http.callNode(Routes.OAUTH_TOKEN, null,
            authenticated(ApiRequest.empty().withForm(form), client).noAuth().dpopProof());
        String token = text(answer, "access_token");
        if (token == null || !TRANSACTION_TOKEN_TYPE.equals(text(answer, "issued_token_type"))) {
            // A token of another type is never handed out as a transaction token.
            throw new LumoAuthValidationException(
                "unexpected answer to a transaction token request: no token of type " + TRANSACTION_TOKEN_TYPE);
        }
        JsonNode expiresIn = answer.get("expires_in");
        return new TransactionToken(token, expiresIn != null && expiresIn.isNumber() ? expiresIn.intValue() : 0,
            TRANSACTION_TOKEN_TYPE);
    }

    // ── Identity Assertion Authorization Grant (ID-JAG) ───────────────

    /** The token type of an identity assertion (draft-ietf-oauth-identity-assertion-authz-grant). */
    public static final String IDENTITY_ASSERTION_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:id-jag";
    /** The {@code typ} header of an identity assertion. */
    public static final String IDENTITY_ASSERTION_TYP = "oauth-id-jag+jwt";
    /** The value in {@code authorization_grant_profiles_supported} of a server that accepts identity assertions. */
    public static final String IDENTITY_ASSERTION_GRANT_PROFILE = "urn:ietf:params:oauth:grant-profile:id-jag";

    /** {@link #requestIdentityAssertion(IdentityAssertionRequest)} with no scope and no resource. */
    public IdentityAssertion requestIdentityAssertion(String idToken, String audience) {
        return requestIdentityAssertion(IdentityAssertionRequest.of(idToken, audience));
    }

    /**
     * Exchanges the user's ID token for an identity assertion that names the authorization server of
     * another application (Cross App Access). The application then presents the assertion there
     * ({@link #redeemIdentityAssertion}) and gets an access token, with no second consent screen.
     * An assertion works once and lasts a few minutes: request one each time a token is needed.
     *
     * @throws LumoAuthValidationException an empty ID token or audience (before any request), or an
     *                                     answer that is not an identity assertion
     * @throws io.lumoauth.errors.LumoAuthConfigException no client credential (before any request)
     */
    public IdentityAssertion requestIdentityAssertion(IdentityAssertionRequest params) {
        if (params == null || isBlank(params.idToken())) {
            throw new LumoAuthValidationException("idToken is required: the user's ID token");
        }
        if (isBlank(params.audience())) {
            throw new LumoAuthValidationException("audience is required: the issuer of the other authorization server");
        }
        ClientAuthentication client = clientFor(params.client(), "an identity assertion");
        Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", GRANT_TYPE_TOKEN_EXCHANGE);
        form.put("requested_token_type", IDENTITY_ASSERTION_TOKEN_TYPE);
        form.put("subject_token", params.idToken());
        form.put("subject_token_type", TOKEN_TYPE_ID_TOKEN);
        // The audience goes out as it was given: a trailing slash counts.
        form.put("audience", params.audience());
        putIfPresent(form, "scope", grantScope(params.scopes()));
        putIfPresent(form, "resource", params.resource());
        JsonNode answer = http.callNode(Routes.OAUTH_TOKEN, null,
            authenticated(ApiRequest.empty().withForm(form), client).noAuth());
        String assertion = text(answer, "access_token");
        if (assertion == null || !IDENTITY_ASSERTION_TOKEN_TYPE.equals(text(answer, "issued_token_type"))) {
            // A token of another type is never handed out as an assertion.
            throw new LumoAuthValidationException(
                "unexpected answer to an identity assertion request: no assertion of type " + IDENTITY_ASSERTION_TOKEN_TYPE);
        }
        JsonNode expiresIn = answer.get("expires_in");
        return new IdentityAssertion(assertion,
            expiresIn != null && expiresIn.isNumber() ? Integer.valueOf(expiresIn.intValue()) : null,
            text(answer, "scope"), params.audience());
    }

    /** {@link #redeemIdentityAssertion(RedeemIdentityAssertionRequest)} for the scope of the assertion. */
    public TokenResponse redeemIdentityAssertion(String assertion) {
        return redeemIdentityAssertion(RedeemIdentityAssertionRequest.of(assertion));
    }

    /**
     * Presents an identity assertion at the token endpoint of the organization that this client is
     * configured for, and returns the access token. The application authenticates as a confidential
     * client of this organization. With a DPoP signer on the client, the token is bound to its key.
     * The answer has no refresh token: when the access token expires, request a new assertion.
     *
     * @throws LumoAuthValidationException an empty assertion (before any request)
     * @throws io.lumoauth.errors.LumoAuthConfigException no client credential (before any request)
     */
    public TokenResponse redeemIdentityAssertion(RedeemIdentityAssertionRequest params) {
        if (params == null || isBlank(params.assertion())) {
            throw new LumoAuthValidationException("assertion is required: the identity assertion");
        }
        ClientAuthentication client = clientFor(params.client(), "the redemption of an identity assertion");
        Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", JWT_BEARER_GRANT);
        form.put("assertion", params.assertion());
        putIfPresent(form, "scope", grantScope(params.scopes()));
        return tokenRequest(form, client);
    }

    /** The client authentication of a call that always needs one: the request's, else the client's own. */
    private ClientAuthentication clientFor(ClientAuthentication given, String what) {
        ClientAuthentication client = given != null ? given : ownClient;
        if (client == null) {
            throw new io.lumoauth.errors.LumoAuthConfigException("a client credential is required for " + what
                + ": set LUMOAUTH_CLIENT_ID and LUMOAUTH_CLIENT_SECRET, or pass client(ClientAuthentication) on the request");
        }
        return client;
    }

    private static String text(JsonNode node, String member) {
        JsonNode value = node == null ? null : node.get(member);
        return value != null && value.isTextual() && !value.textValue().isBlank() ? value.textValue() : null;
    }

    // ── Workload Authorization Grant ──────────────────────────────────

    /** {@link #requestWorkloadGrant(WorkloadGrantRequest)} for every scope that is listed for the authorization server. */
    public WorkloadGrant requestWorkloadGrant(String subjectToken, String audience) {
        return requestWorkloadGrant(WorkloadGrantRequest.of(subjectToken, audience));
    }

    /** {@link #requestWorkloadGrant(WorkloadGrantRequest)} for some of the scopes that are listed for the authorization server. */
    public WorkloadGrant requestWorkloadGrant(String subjectToken, String audience, List<String> scopes) {
        return requestWorkloadGrant(WorkloadGrantRequest.of(subjectToken, audience).scopes(scopes));
    }

    /**
     * Asks LumoAuth for a Workload Authorization Grant for an agent. The organization is the agent's
     * platform and LumoAuth its Workload Identity Provider: the answer is a short-lived signed statement
     * that names the agent at one other authorization server. The agent presents it there
     * ({@link #redeemWorkloadGrant(RedeemWorkloadGrantRequest)}) and gets an access token from that server.
     *
     * <p>The subject token is the agent's own access token. It is the credential of this call, so the SDK
     * sends no client authentication, no API key and no {@code Authorization} header. The audience is the
     * issuer identifier of the other authorization server, exactly as the organization lists it under
     * Agents › Agent platforms (a trailing slash counts): the SDK sends it unchanged. Scopes ask for some
     * of the scopes that are listed for that server; without them the grant carries all of them.
     *
     * <p>With a DPoP signer on the client the request carries a proof, as every token request does. An
     * agent whose token is DPoP-bound needs it. {@code LumoAgent.requestWorkloadGrant} does all of this
     * with the agent's own token.
     *
     * <pre>{@code
     * WorkloadGrant grant = lumo.auth().requestWorkloadGrant(agentAccessToken, "https://auth.tickets.example");
     * }</pre>
     *
     * @throws LumoAuthValidationException an empty token or audience (before any request), or an answer
     *                                     that is not a grant
     * @throws LumoAuthApiException        LumoAuth refused: {@code invalid_target} (the server is not listed,
     *                                     or the agent is not named for it), {@code invalid_scope},
     *                                     {@code invalid_grant}, {@code budget_exceeded}
     */
    public WorkloadGrant requestWorkloadGrant(WorkloadGrantRequest params) {
        if (params == null || isBlank(params.subjectToken())) {
            throw new LumoAuthValidationException("subjectToken is required: the agent's own access token");
        }
        if (isBlank(params.audience())) {
            throw new LumoAuthValidationException("audience is required: the issuer identifier of the authorization server");
        }
        Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", GRANT_TYPE_TOKEN_EXCHANGE);
        form.put("requested_token_type", WORKLOAD_GRANT_TOKEN_TYPE);
        form.put("audience", params.audience());
        form.put("subject_token", params.subjectToken());
        form.put("subject_token_type", isBlank(params.subjectTokenType()) ? TOKEN_TYPE_ACCESS_TOKEN : params.subjectTokenType());
        putIfPresent(form, "scope", grantScope(params.scopes()));
        ApiRequest request = ApiRequest.empty().withForm(form).noCredentials();
        if (params.dpopProof()) {
            request.dpopProof();
        }
        JsonNode answer = http.callNode(Routes.OAUTH_TOKEN, null, request);
        JsonNode grant = answer == null ? null : answer.get("access_token");
        JsonNode issued = answer == null ? null : answer.get("issued_token_type");
        if (grant == null || !grant.isTextual() || grant.textValue().isBlank()
            || issued == null || !issued.isTextual() || !WORKLOAD_GRANT_TOKEN_TYPE.equals(issued.textValue())) {
            // A token of another type is never handed out as a grant.
            throw new LumoAuthValidationException(
                "unexpected answer to a Workload Authorization Grant request: no grant of type " + WORKLOAD_GRANT_TOKEN_TYPE);
        }
        JsonNode expiresIn = answer.get("expires_in");
        JsonNode scope = answer.get("scope");
        return new WorkloadGrant(grant.textValue(),
            expiresIn != null && expiresIn.isNumber() ? Integer.valueOf(expiresIn.intValue()) : null,
            scope != null && scope.isTextual() ? scope.textValue() : null,
            params.audience());
    }

    /** {@link #redeemWorkloadGrant(RedeemWorkloadGrantRequest)} at the token endpoint of the client's own organization. */
    public TokenResponse redeemWorkloadGrant(String assertion, String resource) {
        return redeemWorkloadGrant(RedeemWorkloadGrantRequest.of(assertion, resource));
    }

    /** {@link #redeemWorkloadGrant(String, String)} with the answer of {@link #requestWorkloadGrant} in place of the string. */
    public TokenResponse redeemWorkloadGrant(WorkloadGrant grant, String resource) {
        return redeemWorkloadGrant(RedeemWorkloadGrantRequest.of(grant, resource));
    }

    /**
     * Presents a Workload Authorization Grant at a token endpoint and gets an access token for one
     * resource (RFC 8707): the API or MCP server that the token is for. Scopes narrow what the
     * authorization server would give.
     *
     * <p>Without {@link RedeemWorkloadGrantRequest#tokenEndpoint(String)} the grant goes to the token
     * endpoint of the organization that this client is configured for: use that when the organization
     * registered the agent's platform. With it the grant goes to that URL and to no other address: the
     * token endpoint of the authorization server that the grant was requested for. The SDK checks the URL
     * first (absolute {@code https://} in lower case, no fragment, no {@code user:password@}, no white
     * space; {@code http://} only for localhost, 127.0.0.1 and [::1]), sends none of the client's own
     * headers there, and does not follow a redirect.
     *
     * <p>The grant is the only credential of this call. The SDK sends no client ID, no secret, no client
     * assertion, no API key and no {@code Authorization} header, also when the client has them. With a
     * DPoP signer on the client the request carries a proof for the endpoint it goes to, and the issued
     * token is bound to the key when the server supports DPoP (check {@link TokenResponse#tokenType()}).
     * A grant works once, and the answer never holds a refresh token: request a new grant when the access
     * token expires. The SDK does not retry a refused grant.
     *
     * <pre>{@code
     * TokenResponse token = lumo.auth().redeemWorkloadGrant(RedeemWorkloadGrantRequest
     *     .of(grant, "https://tickets.example/mcp").tokenEndpoint("https://auth.tickets.example/oauth/token"));
     * }</pre>
     *
     * @throws LumoAuthValidationException an empty grant or resource, or a token endpoint that is not an
     *                                     acceptable URL (all before any request)
     * @throws LumoAuthApiException        the authorization server refused the grant; a redirect answer of a
     *                                     token endpoint that the caller named
     */
    public TokenResponse redeemWorkloadGrant(RedeemWorkloadGrantRequest params) {
        if (params == null || isBlank(params.assertion())) {
            throw new LumoAuthValidationException("assertion is required: the Workload Authorization Grant");
        }
        if (isBlank(params.resource())) {
            throw new LumoAuthValidationException("resource is required: the one API or MCP server the token is for");
        }
        Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", JWT_BEARER_GRANT);
        form.put("assertion", params.assertion());
        form.put("resource", params.resource());
        putIfPresent(form, "scope", grantScope(params.scopes()));
        ApiRequest request = ApiRequest.empty().withForm(form).noCredentials().dpopProof();
        TokenResponse token;
        if (params.tokenEndpoint() == null) {
            token = http.call(Routes.OAUTH_TOKEN, null, request, TokenResponse.class);
        } else {
            // Another authorization server: this URL and no other (a redirect is an error, not a second
            // request with the grant).
            token = http.send("POST", externalTokenEndpoint(params.tokenEndpoint()), request.external(), TokenResponse.class);
        }
        if (token == null || isBlank(token.accessToken())) {
            throw new LumoAuthValidationException("the token endpoint returned no access_token");
        }
        return token;
    }

    /** The scopes of a grant call as one value, in the caller's order; null for none. */
    private static String grantScope(List<String> scopes) {
        List<String> named = scopes == null ? List.of()
            : scopes.stream().filter(scope -> scope != null && !scope.isEmpty()).toList();
        return named.isEmpty() ? null : String.join(" ", named);
    }

    /**
     * Checks a token endpoint that the caller names for a grant. A grant is a credential, so it goes only
     * to an absolute https URL (http for localhost, 127.0.0.1 and [::1]) without a fragment, without user
     * information and without white space or control characters, with its scheme in lower case. The URL
     * is refused, never repaired: it is not trimmed and its scheme is not rewritten.
     */
    private static String externalTokenEndpoint(String url) {
        // The raw string first: a parser may drop or encode what is checked here.
        boolean clean = (url.startsWith("https://") || url.startsWith("http://"))
            && url.chars().noneMatch(c -> c <= 0x20 || c == 0x7F);
        URI uri = null;
        if (clean) {
            try {
                uri = new URI(url);
            } catch (URISyntaxException e) {
                // refused below
            }
        }
        String host = uri == null || uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.ROOT);
        if (host.isEmpty()
            || url.startsWith("http://") && !LOOPBACK_HOSTS.contains(host)
            || uri.getRawUserInfo() != null
            || url.indexOf('#') >= 0) {
            // The message does not repeat the URL: user information in it is a secret.
            throw new LumoAuthValidationException("tokenEndpoint must be an absolute https:// URL (the scheme in lower "
                + "case) without a fragment, without user information and without white space (http:// only for "
                + "localhost, 127.0.0.1 and [::1])");
        }
        return url;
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

    /** {@link #revoke(RevokeRequest, ClientAuthentication, Duration)} with the client's own timeout. */
    public void revoke(RevokeRequest params, ClientAuthentication client) {
        revoke(params, client, null);
    }

    /**
     * Invalidates a token as {@link #revoke(RevokeRequest)} does, with any client authentication, for example
     * {@code private_key_jwt}. The client ID and the secret of {@code params} are not used.
     *
     * @param timeout how long to wait at most, for example 5 seconds in a sign-out; null for the client's own timeout
     */
    public void revoke(RevokeRequest params, ClientAuthentication client, Duration timeout) {
        if (isBlank(params.token())) {
            throw new LumoAuthValidationException("token is required to revoke");
        }
        requireClient(client);
        Map<String, String> form = new LinkedHashMap<>();
        form.put("token", params.token());
        putIfPresent(form, "token_type_hint", params.tokenTypeHint());
        ApiRequest request = authenticated(ApiRequest.empty().withForm(form), client).noAuth();
        http.callNode(Routes.OAUTH_REVOKE, null, timeout == null ? request : request.timeout(timeout));
    }

    /** The OIDC UserInfo claims for the client's own credential. */
    public UserInfo userinfo() {
        return http.call(Routes.OAUTH_USERINFO, null, ApiRequest.empty(), UserInfo.class);
    }

    /**
     * The OIDC UserInfo claims for an access token. For the client's own credential use {@link #userinfo()}.
     *
     * @throws LumoAuthValidationException the token is null or empty; nothing was sent
     */
    public UserInfo userinfo(String accessToken) {
        if (isBlank(accessToken)) {
            throw new LumoAuthValidationException("accessToken is required: use userinfo() for the client's own credential");
        }
        ApiRequest request = ApiRequest.empty().header("Authorization", "Bearer " + accessToken);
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
