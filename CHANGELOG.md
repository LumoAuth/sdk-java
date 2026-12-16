# Changelog

## Unreleased

## 2.0.0 — 2026-12-16

- **Security:** the return address of a sign-in (`returnTo`) is refused when it contains a backslash, a tab
  or a line break. A browser reads such a path as the address of another site, so a link to your
  login route could send the person there after the sign-in.
- **Security (Spring Boot starter):** a sign-out revokes the refresh token of the sign-in, and with it the
  access tokens issued with it, and removes them from the app. Before, they stayed valid until they expired.
  Spring Security keeps one set of tokens for each person by default, so the starter revokes them only when
  they come from the sign-in that ends. An app with its own `SecurityFilterChain` adds the new
  `LumoAuthTokenRevocationLogoutHandler` bean to `logout()`.
- **New:** `auth().revoke(request, clientAuthentication[, timeout])` revokes a token with any client
  authentication, for example `private_key_jwt`.
- **New:** Workload Authorization Grant. `agent.requestWorkloadGrant(audience[, scopes])` asks LumoAuth
  for a grant that names the agent at another authorization server, and
  `agent.redeemWorkloadGrant(RedeemWorkloadGrantRequest.of(grant, resource).tokenEndpoint(url))`
  presents it there for an access token. The same calls are on `lumo.auth()`:
  `requestWorkloadGrant(subjectToken, audience[, scopes])` takes the agent's access token, and
  `redeemWorkloadGrant(grant, resource)` sends the grant to the token endpoint of your own
  organization. The grant is the only credential of a redeem call: the SDK sends no client ID, no
  secret, no API key and no `Authorization` header with it. It sends the grant to a named token
  endpoint only when the URL starts with `https://` (`http://` for localhost) and has no fragment,
  no `user:password@` part and no white space, and it does not follow a redirect there. New records `WorkloadGrant`, `WorkloadGrantRequest` and `RedeemWorkloadGrantRequest`, and
  the constants `AuthResource.WORKLOAD_GRANT_TOKEN_TYPE`, `WORKLOAD_GRANT_ASSERTION_TYPE`,
  `WORKLOAD_GRANT_PROFILE` and `JWT_BEARER_GRANT`. See
  [Get a token from another authorization server](README.md#get-a-token-from-another-authorization-server-workload-authorization-grant).
- **New:** RFC 9396 authorization details in the user sign-in calls.
  `AuthorizationUrlRequest.Builder.authorizationDetails(list)` puts them in the authorization URL and
  the pushed request (as JSON) and in a signed request object (as an array claim; an
  `authorization_details` extra parameter is turned into an array too);
  `DeviceAuthorizationRequest.authorizationDetails(list)` and
  `AuthorizationCodeFlow.Builder.authorizationDetails(list)` take the same list. Each entry must be
  an object with a non-empty string `type`. `TokenResponse.authorizationDetails()`,
  `IntrospectionResult.authorizationDetails()` and `AccessTokenClaims.authorizationDetails()` return
  what LumoAuth granted, with every member kept. `CodeExchangeRequest.authorizationDetails(list)` and
  `RefreshTokenRequest.authorizationDetails(list)` ask the code exchange or a refresh for a subset of
  the grant (an empty list for none; left out, the whole grant), also through
  `AuthorizationCodeFlow.complete(pending, params, list)` and `refresh(session, list)`. The old
  constructors of `AuthorizationUrlRequest`, `DeviceAuthorizationRequest`, `CodeExchangeRequest`,
  `RefreshTokenRequest` and `TokenResponse` remain.
- **New:** `auth().refreshToken(RefreshTokenRequest, ClientAuthentication)`: a refresh that
  authenticates like the other token requests (`private_key_jwt`, attestation; a new assertion on a
  DPoP nonce retry).
- **Fixed:** `AuthorizationCodeFlow.refresh` sent only the client ID and the client secret, so a flow
  set up with `clientAuthentication(...)` (for example `private_key_jwt`) could not refresh; it now
  authenticates as that client.
- **New (starter):** `lumoauth.login.authorization-details` (a JSON array) asks for authorization
  details at each sign-in; a property that is not a list of typed objects stops the start. When the
  token response names granted details, the signed-in user is a `LumoAuthOidcUser` with
  `authorizationDetails()`. The starter's `OidcUserService` bean is no longer added when the app has
  an `OAuth2UserService<OidcUserRequest, OidcUser>` of its own (with two, Spring Security used
  neither).
- **Changed (starter):** a sign-in request that cannot be started (for example a pushed request that
  LumoAuth refuses) now ends on `/login?error`, as an error at the callback does, instead of Spring
  Security's 500; the reason is logged as a warning.
- **New (starter):** a FAPI 2 sign-in with properties: `lumoauth.login.private-key` (+ `key-id`,
  `key-algorithm`) makes the registration `private_key_jwt` for PAR, the code exchange and the
  refresh (Spring Security's `RestClient...TokenResponseClient` beans with an assertion converter);
  `sign-requests` pushes a signed request object; `response-mode: jwt` adds
  `LumoAuthJarmCallbackFilter`, which verifies the signed callback before Spring Security uses the
  code; `dpop` (+ `dpop-private-key`) binds the tokens to a key: proofs on PAR, the code exchange,
  the refresh and UserInfo (an `OidcUserService` bean), the starter's checks with the session's
  token, and the bean `lumoAuthDpopRequestInterceptor` for the app's own `RestClient` calls. PKCE
  is added for confidential applications too.
- **Fixed:** `AuthorizationCodeFlow.refresh` lost the ID token when the refresh answer had none, so
  sign-out had no `id_token_hint`; it now keeps the earlier one, as it keeps the refresh token.
- **New:** the device flow (RFC 8628): `auth().deviceAuthorization(DeviceAuthorizationRequest)` and
  `auth().pollDeviceToken(deviceCode, TokenPollOptions)`. Polling waits the server's interval (5 s
  by default), adds 5 s on `slow_down`, and throws `LumoAuthApprovalDeniedException` for
  `access_denied` and `LumoAuthApprovalTimeoutException` for `expired_token` or the deadline.
- **New:** CIBA for an application, poll mode: `auth().backchannelAuthorize(BackchannelAuthorizationRequest)`
  and `auth().pollBackchannelToken(authReqId, TokenPollOptions)`, with the polling rules of the
  device flow.
- **New:** pushed authorization requests (RFC 9126): `auth().pushAuthorizationRequest(params or
  requestObject, ClientAuthentication)` and `auth().authorizationUrl(clientId, requestUri)`.
  `AuthorizationCodeFlow.Builder.usePar(true)` pushes each sign-in request.
- **New (starter):** `lumoauth.login.use-par=true` pushes each sign-in request of Spring Security's
  OAuth login (Spring Security 7.1 has no client-side PAR). The resolver is the bean
  `LumoAuthPushedAuthorizationRequestResolver`.
- **New:** signed request objects (JAR, RFC 9101): `auth().createRequestObject(params, SigningKey)`;
  JARM: `auth().verifyAuthorizationResponse(responseJwt, clientId, expectedState)`.
  `AuthorizationCodeFlow` takes `requestObjectKey`, `responseMode("jwt")` (the callback's
  `response` is then verified and required) and `clientAuthentication`.
- **New:** token introspection (RFC 7662): `auth().introspect(token[, hint], ClientAuthentication)`.
  An inactive token is a result (`active() == false`), not an exception.
- **New:** dynamic client registration (RFC 7591 / 7592): `auth().registerClient(metadata[,
  initialAccessToken])` and `auth().getClientConfiguration(clientId, registrationAccessToken)`.
- **New:** signing keys on the JDK's own providers (`io.lumoauth.jose`): `SigningKey` (EC P-256 /
  P-384 / P-521, Ed25519, RSA; PKCS#8, PKCS#1 and SEC 1 PEMs), `ClientAssertionSigner`
  (`private_key_jwt`, RFC 7523) and `DpopProofSigner` (RFC 9449). `ClientAuthentication` gains
  `none(clientId)`, `privateKeyJwt(clientId, signer)` and `attestation(clientId, attestation,
  instanceKey)` (`attest_jwt_client_auth`; a PoP with `exp` per request);
  `auth().clientAttestationHeaders(...)` builds the two headers yourself. A request that is sent
  again after `use_dpop_nonce` carries a new assertion or PoP.
- **New:** DPoP: `LumoAuth.builder().dpop(signer)` and `LumoAgent.builder().dpop(signer)` bind the
  tokens to a key; requests carry `Authorization: DPoP` with a proof, and a `use_dpop_nonce`
  answer is retried once with the server's nonce. `JitContext` and `DelegationChain` keep the
  agent's binding.
- **New:** `private_key_jwt` agents: `LumoAgent.builder().privateKey(signer)` (or `privateKeyPem`
  and `keyId`, `AGENT_PRIVATE_KEY` and `AGENT_KEY_ID`); `tokenType()`, `clientAuthentication()`,
  `createClientAssertion()`, `issuer()`.
- **New:** `ask(action, context, traceparent)` sends the W3C `traceparent` header, as the JS and
  Python SDKs do; a malformed value is refused before the request.
- **New:** the Token Vault for agents: `listConnections()` and `getConnectionToken(connectionId[,
  userId])`.
- **New:** workload attestation: `agents().attest(agentId, attestationToken, scopes...)`, without a
  client credential, with a DPoP proof when the client has a signer.
- **New:** local verification (`io.lumoauth.verify`): `AccessTokenVerifier` for `at+jwt` access
  tokens (issuer, `aud` = your API, `exp` / `nbf`, `token_use`, the DPoP binding of `cnf.jkt`, a
  replay cache for proofs) and `JitTokenVerifier` for JIT tokens (the rules of the MCP packages and
  the other SDKs, including the binding to the caller); `IssuerKeys` reads the organization's
  keys through discovery and caches them.
- **New:** `io.lumoauth.mcp.LumoAuthMcpTransport` for the official MCP Java SDK 2.x (an optional
  dependency): a request customizer and an authorization error handler that add the agent's MCP
  token (renewed before it expires, DPoP-bound when the agent has a signer) and handle the 401
  challenges (`use_dpop_nonce`, one read of `resource_metadata`). `McpAuthorization` works with
  any HTTP client. `mcp().tokenDetailed(serverId, subjectToken, scopes)` is new.
- **Changed:** the OAuth error codes `invalid_client`, `unauthorized_client` and `access_denied`
  choose the exception whatever the status (contract `body_code_map`): `invalid_client` is
  `LumoAuthAuthenticationException` (also on 400), `unauthorized_client` and `access_denied` are
  `LumoAuthPermissionDeniedException` (also on 400). Code that caught `LumoAuthApiException` keeps
  working.
- **Changed:** `Routes` has every route of the contract, among them `agents.attest`, the vault,
  device, PAR, CIBA, introspection and registration routes.
- **Fixed:** the consent flow of `DelegationChain`. It built the authorization URL with the agent's
  client ID, which LumoAuth refuses ("Unknown Application"), and redeemed the code, refreshed and
  revoked with the agent's credentials. New `DelegationChain(agent, ConsentApplication)`: the URL
  uses the application's client ID and redirect URI, `openid`, the scopes, `offline_access` (unless
  `withoutOfflineAccess()`), PKCE (S256) and a random `state`; `handleConsentCallback(sessionId,
  code, state)` checks the state, and the application redeems the code (with its secret when it is
  confidential), refreshes the person's token and revokes it. `revoke` ends the grant at LumoAuth
  as the application; without an application it only forgets local state
  (`revokesAtServer(sessionId)` says which). `DelegationChain(agent)` is new for `setUserToken`.
  `DelegationChain(agent, redirectUri)` is deprecated, and its `consentUrl` throws
  `LumoAuthConfigException`. A call `new DelegationChain(agent, null)` no longer compiles (two
  constructors match): pass a typed value.
- **New:** `DelegationChain.exchangeForResource(sessionId, resource, scopes…)` and
  `delegateToSubAgentForResource(sessionId, subAgentToken, resource, scopes…)` bind the delegated
  token to an API (RFC 8707 `resource`, the token's `aud`), as the other SDKs do. The session's
  token for the agent stays as it is.
- **Fixed:** `DelegationResource.MAX_DELEGATION_DEPTH` is 5, the number of actors that LumoAuth
  allows (it said 3). `DelegationChain` now recognises LumoAuth's answer for a chain that is too
  deep (400 `invalid_request`, "Delegation chain too deep: act nesting depth 6 exceeds the maximum
  of 5") and throws `LumoAuthValidationException` with the limit, as it did for the older
  `delegation_depth_exceeded` code.
- **New:** client authentication for a token exchange of a confidential application:
  `TokenExchangeRequest.client(ClientAuthentication)` with `ClientAuthentication.secretBasic(...)`,
  `secretPost(...)` or `privateKeyJwt(clientId, assertionSupplier)` (the application signs the
  assertion; the SDK asks for a new one for each request). Until now the exchange sent no client
  authentication, so only an agent with its actor token could use it.
- **Fixed (starter):** when LumoAuth refused a check of `@RequirePermission` or of the `@lumo` bean
  (for example a bearer token bound to another API with `resource`), the request answered 500
  with an uncaught `LumoAuthAuthenticationException`. A 401 for the caller's own token now gives
  401 with a `WWW-Authenticate: Bearer` challenge (`InsufficientAuthenticationException`; a browser
  signs in again). A 401 for the application's API key, and any 403, deny the check (403) and log
  the reason. Outages still surface as errors.
- **Fixed:** a 429 answer with the body code `budget_exceeded` (a spent agent budget) now throws
  `LumoAuthBudgetExceededException`. It extends `LumoAuthRateLimitException`, so `retryAfter()`
  works and code that catches the rate-limit error keeps working; `code()` is `budget_exceeded`,
  `statusCode()` 429 and `budget()` null. `checkBudget()` throws the same class as before
  (`BUDGET_EXCEEDED`, status 0, with the budget). Until now the server's refusal was a plain
  `LumoAuthRateLimitException`.
- **New:** `AgentAskResult.decidedBy()` (`capability`, `pdp` or `deny_override`, with constants).
- **New:** `AgentBudget` has every limit and counter that LumoAuth sends: `maxApiCallsPerHour()`,
  `maxApiCallsPerDay()`, `maxTokensPerHour()`, `maxCostPerDayUsd()`, `maxCostPerMonthUsd()`,
  `hardLimitUsd()` (null when not set), `apiCallsThisHour()`, `apiCallsToday()`,
  `tokensUsedThisHour()`, `costTodayUsd()`, `costThisMonthUsd()`, and the settings `maxSteps()` and
  `timeoutSeconds()`. It is read leniently, `raw()` now holds the whole object also inside
  UserInfo, a limit beyond the `int` range no longer breaks UserInfo, and `exhausted()` without the
  server's verdict compares every limit with its window. The earlier constructors still work.
- **Fixed (starter):** sign-out in the starter's default filter chain now also ends the LumoAuth
  session (OpenID Connect RP-initiated logout). `/logout` sends the browser to the end-session
  endpoint of the client registration with `id_token_hint` and `post_logout_redirect_uri`, and
  LumoAuth sends it back to `lumoauth.login.post-logout-redirect-uri` (default `{baseUrl}/`, to be
  registered as a post-logout redirect URI of the application). Until now `/logout` ended only the
  session in the app, and the next sign-in went through without a password. Set
  `lumoauth.login.rp-initiated-logout=false` for the earlier behaviour. A logout success handler
  that the app sets, for example in a `Customizer<HttpSecurity>` bean, still wins.
- **Fixed (starter):** role authorities of a bearer token. LumoAuth names roles in the `roles`
  claim by identifiers such as `ROLE_TENANT_ROLE_ACCOUNT-MANAGER`, and the starter put its prefix
  in front of them (`ROLE_ROLE_TENANT_ROLE_ACCOUNT-MANAGER`), so `hasRole(...)` never matched. A
  role now becomes the prefix and its slug in lower case: `ROLE_account-manager`, which
  `hasRole("account-manager")` matches. `ROLE_USER` and `ROLE_TENANT_ADMIN` keep their names, and
  the prefix is never added twice. The new `LumoAuthRoles` does the same mapping for your own code.
  LumoAuth sends roles only to an application that turns on **User roles** in its JWT claims.
- **New:** `AbacAttributeDefinition` has the fields that LumoAuth sends: `defaultValue()`,
  `required()`, `system()`, `builtIn()`, `createdAt()` and `updatedAt()` (with
  `createdAtInstant()` / `updatedAtInstant()`). `active()` is deprecated: LumoAuth does not send
  `isActive`, so it is always false. The earlier eight-argument constructor still works.
- **Docs:** the IDs of matched policies and attribute definitions are numbers on the wire; the SDK
  reads them as text (`81` reads as `"81"`). `abac().myAttributes()` and
  `abac().resourceAttributes(...)` return the answer as LumoAuth sends it, with the values under
  `attributes`. The README example shows it.

- **New:** custom domains. An organization that serves LumoAuth on its own domain sets
  `.customDomain("auth.acme.com")` on `LumoAuth.builder()`, `LumoAgent.builder()` or
  `AAuthClient.builder()`, the environment variable `LUMOAUTH_CUSTOM_DOMAIN`, or
  `lumoauth.custom-domain` in the Spring Boot starter. Every request then goes to the domain, no
  path carries the `/orgs/{orgId}` segment, the organization ID is not needed, and the OAuth and
  OpenID Connect issuer is the bare domain. A custom domain wins over the base URL. Until now a client that pointed at a
  custom domain got 404 on every organization route. New accessors: `LumoAuth.customDomain()`,
  `LumoAuth.issuer()`, `LumoAgent.customDomain()`, `AAuthClient.customDomain()` and
  `TokenSource.customDomain()` (a default method that returns null). In the starter,
  `LumoAuthProperties.issuer()` follows the rule and `apiBaseUrl()` is new. AAuth is the
  exception: its issuer keeps the platform form on every host. With a custom domain,
  `AAuthClient.issuer()` reads it from the AAuth issuer metadata document on the domain and keeps
  it, unless you set `AAuthClient.Builder.issuer(...)` or `lumoauth.aauth.issuer`. A resource
  server uses the new `JwksCache.forCustomDomain(...)`, which reads the issuer the same way
  (`JwksCache.issuer()`) and the keys from the domain. Nothing changes for a client without a
  custom domain.
- **Fixed:** `toString()` of the types that hold a credential no longer prints it. The transport
  configuration, `ApiClientConfig`, `TokenResponse`, `McpToken`, the token and code request
  records, `ApprovalResult`, `AgentRegistration`, `Keypair`, `AAuthTokenResponse`, `SignOptions`,
  `IncomingRequest`, `Pkce.Pair` and `AuthorizationCodeFlow.PendingLogin` show each secret as
  `present` or `absent`, and header maps show only their names. Accessors and equality are
  unchanged.
- **New:** `lumo.poppy()` verifies the requests that personal agents send to your API (Personal
  Agent Protocol). `verifyRequest(PoppyRequest[, PoppyVerifyOptions])` forwards the method, the
  public address and the protocol's five headers to LumoAuth and returns a `PoppyVerification`.
  The result is verified (`clientId`, `userId`, `session`, `account`, …), or it is a refusal with
  the exact `response` to return to the personal agent. `getSessionStatus(personalAgent, sid)` returns a
  `PoppySessionStatus`, and `endSession(personalAgent, sid)` returns whether the call ended the
  Session. `PoppyResource.buildVerifyBody(...)` builds the request body without I/O. The SDK
  returns a verified result only for an answer of the documented shape. Any other 200 answer
  throws `LumoAuthValidationException`, and every other status throws the usual API exception.
- **New:** `LumoAuth.Builder.clientId(...)` and `clientSecret(...)`, with the defaults
  `LUMOAUTH_CLIENT_ID` and `LUMOAUTH_CLIENT_SECRET`. Only the `lumo.poppy()` calls use them. They
  send the two values in an `Authorization: Basic` header, and never the API key or a bearer token. The
  application needs `poppy:verify` among its allowed scopes. A builder with a client ID and a client
  secret now builds without an API key or a token. A deployment that already sets both variables
  for another purpose therefore gets a client where `build()` used to throw.
- **New (Spring Boot starter):** `@RequirePoppySession("orders:read")` on a controller method or
  class (attributes `resource`, `allowReplay`). The handler runs only for a verified request and
  can take a `PoppyVerification` parameter. A refusal is written to the response unchanged, and a
  failed call ends as a 500 through Spring's error handling. New properties: `lumoauth.client-id`,
  `lumoauth.client-secret` and `lumoauth.poppy.public-origin`. The application does not start when
  a handler has the annotation and one of the three is missing. Also new:
  `RequirePoppySessionInterceptor`, `PoppyVerificationArgumentResolver`,
  `ServletRequests.toPoppyRequest(...)` and `PoppyRelay.relay(...)`. The feature needs Spring MVC,
  which the starter declares as an optional dependency.
- **Changed:** the route registry has the three `poppy.*` routes (`Routes.POPPY_VERIFY_REQUEST`,
  `POPPY_GET_SESSION_STATUS`, `POPPY_END_SESSION`).

## 1.6.0 — 2026-11-18

- **Changed:** capability matching (`io.lumoauth.Capabilities`, `LumoAgent.hasCapability` and
  `requireCapability`) follows the server's `<resource>:<action>` form, such as `invoices:read`
  and `invoices:*`. LumoAuth refuses the dot form (`invoices.read`) when you register a
  capability, request a scope for its API or call `ask` as an agent; the matcher reads a `.` as
  `:` only when it compares, for example with a dotted permission slug. A `-` is now part of a
  name: `invoices-read` no longer matches `invoices:read`, and `invoices:*` no longer covers
  `invoices-archive:read`.
- **Changed:** `ConsentUrlRequest.DEFAULT_SCOPES` (the delegation consent scope when none is
  given) is now `documents:read` (was `read:documents`), resource first like every other scope.

## 1.5.0 — 2026-11-13

- **Fixed:** the route `web.magicLink` (`Routes.WEB_MAGIC_LINK`) now points to
  `POST /orgs/{orgId}/api/v1/oauth/magic-link`, the endpoint for applications that render their
  own sign-in form. It used to point to `POST /orgs/{orgId}/magic-link`. That path is the form
  endpoint of the hosted login page, and it accepts a request only from the hosted page itself, so
  the server refused every request that came from your own code. No SDK method calls this route.
  The change matters only to code that reads the route table (`Routes.get`, `Routes.path`) or
  sends the route with `transport().call(...)`. The new endpoint takes a JSON body with `email`
  and `client_id`, plus the optional `return_to` and `captcha_token`. Send it with no credential
  (`ApiRequest.noAuth()`). The server answers `{"status": "sent"}` whether or not the address
  belongs to an account. When sign-in links are off for the organization, it answers 404 with
  `magic_link_disabled`. `web.checkEmail` did not change.

## 1.4.0 — 2026-11-06

- **New:** `LumoAgent.reportUsage(tokens, costUsd)` and `agents().reportUsage(...)`
  (`POST /agents/me/usage`) report the model tokens and cost that the agent used, returning a
  `UsageReportResult` (`recorded`, `budget`). LumoAuth does not see model calls, so token and cost
  limits count only reported usage. The returned budget also refreshes `checkBudget()`.
- **Fixed:** `LumoAgent.checkBudget()` and `AgentBudget.exhausted()` use the server's own verdict
  when UserInfo reports `exhausted` (any limit, any window: calls, tokens or cost per hour, day or
  month); the new `AgentBudget.reportedExhausted()` carries it. Without it (older servers), the
  daily token cap is compared with today's usage, as before. The three-argument constructor stays.
- **Fixed:** `LumoAgent.hasCapability` and `requireCapability` match capability names the way the
  server does. The server stores capabilities in lower case with `.` between the parts, so a check
  for `tool:search_web` used to fail against the stored `tool.search_web`, and a held wildcard such
  as `invoices.*` never matched `invoices.read`. The new `io.lumoauth.Capabilities` class
  (`normalize`, `covers`, `anyCovers`) holds the rules, tested against
  `sdk-contract/vectors/agent-capabilities.json`.

## 1.3.0 — 2026-11-05

- **Fixed (Spring Boot starter):** builds on JDK 23 and newer now run the Spring Boot
  annotation processors (`<proc>full</proc>` on `maven-compiler-plugin`), ensuring the starter
  jar packages `META-INF/spring-configuration-metadata.json` and
  `META-INF/spring-autoconfigure-metadata.properties` for IDE completion of `lumoauth.*`
  properties and faster auto-configuration.
- **Changed (Spring Boot starter):** updated the managed Spring Boot dependency baseline to
  `4.1.2` (along with Jackson `2.19.4`, JUnit `5.14.4` and AssertJ `3.27.7`).
- **Changed:** aligned `io.lumoauth:lumo-auth-parent`, `io.lumoauth:lumo-auth-java` and
  `io.lumoauth:lumo-auth-spring-boot-starter` with the LumoAuth `1.3.0` SDK release train.

## 1.2.0 — 2026-10-30

- **Added:** per-tool MCP checks. `mcp().authorizeTool(serverId, subjectType, subjectId, tool)`
  lets an MCP server ask whether a user or agent may run a tool. The server uses its own
  client-credentials token with the scope `mcp:authorize`, never the caller's token.
  `agents().authorizeMcpTool(serverId, tool)` and `LumoAgent.authorizeMcpTool` let an agent ask
  about itself. `serverId` is the registered MCP server ID (`mcp_...`). A deny returns
  `allowed() == false` (`McpToolDecision`, `AgentMcpToolDecision`) and does not throw.

## 1.1.0 — 2026-10-26

- **Fixed:** approvals no longer fail when the push prompt reaches no device. When the
  user has no enrolled push device (or does not exist), LumoAuth answers 202
  `email_fallback_sent` with no approval token. `approvals().create` now returns a result
  with that status and a null token (`ApprovalResult.emailFallbackSent()`); it used to throw
  `LumoAuthValidationException`. `approvals().require` throws the new
  `LumoAuthApprovalNotDeliveredException` (code `APPROVAL_NOT_DELIVERED`) with the reason
  `email_fallback_sent` and does not poll. A 428 `no_enrolled_device` reply throws the same
  exception with the reason `no_enrolled_device`. `ApprovalResult` gains `message()`.
- **Fixed:** MCP tokens are now bound to the MCP server. `mcp().token(serverId)` and
  `LumoAgent.mcpToken(serverId)` send the server ID as the RFC 8707 `resource` parameter,
  which LumoAuth uses for the token's `aud`. They used to send only `audience`, which
  LumoAuth ignores. The server ID must now be the MCP server's https URL, for example
  `https://mcp.example.com/mcp`. Other IDs, such as `urn:mcp:…`, throw
  `LumoAuthValidationException` before any request.
- **Fixed:** `jit().pending()` reads the `data` list of the server's reply. It used to look
  for `requests` and threw on the current reply shape.
- **Fixed (Spring Boot starter):** ABAC checks (`@lumo.abac` and the three-argument
  `hasPermission`) now send the user's access token, never the API key, which the ABAC routes
  refuse with 401. After an OIDC login, the starter reads the token from the login's
  `OAuth2AuthorizedClient` and refreshes it when it has expired. The login scopes need
  `abac:read`. When no user token is available, the check returns `false` and logs why.
  A new `UserAccessTokenResolver` bean type lets the app supply the token.

- **Fixed:** checks about another subject now work. `CheckOptions.forUser(id)` used to
  send `user_id`, which LumoAuth ignores, so the check silently answered for the caller
  (the API key's owner). The SDK now sends `"subject": {"type": "user", "id": …}`. The
  caller needs the `authz:check` scope or permission, and the id must be a LumoAuth user id.
  This also fixes `@RequirePermission`, the `@lumo` bean and the `PermissionEvaluator`
  after an OIDC browser login, which check with the API key on behalf of the user.
- `CheckOptions.forAgent(agentId)` and `CheckOptions.agent(...)` check an agent.
  The Spring helpers map an `agent_<id>` principal to an agent subject.
- **Fixed:** ABAC checks now reach the policies with their attributes. `AbacCheck.context`
  is sent as `environment`, the field that LumoAuth reads; it used to be sent as `context`
  and ignored.
- **Fixed:** `abac().checkBulk` sends `checks` (it sent `requests`, which LumoAuth rejected
  with 400). The new `checkBulk(checks, environment)` passes the one environment that applies
  to every check; the one-argument form requires every check to carry the same context.
- `LumoAuthPermissionDeniedException.requiredScopes()` lists the scopes a 403
  scope refusal names in `details.required_scopes`. It is empty for a plain denial.
- Javadoc and README describe the server's scope rules. A user access token needs
  `authz:read` for `permissions().list()`, `abac:read` / `abac:write` for ABAC, and
  `jit:approve` for `jit().pending()`. `agents().me()` returns no capabilities to a
  user token without `authz:read`.
- Javadoc notes other server changes: `agents().ask()` keeps caller-supplied
  request fields under `pep`, approvals refuse portal test tokens, the approval
  email no longer carries a sign-in link, and token exchange refuses inactive
  subjects and JIT task tokens.

## 1.0.0 — 2026-10-08

First release of the hand-written Java SDK and the Spring Boot starter.

- `io.lumoauth:lumo-auth-java`: `LumoAuth` client with the `auth`, `permissions`,
  `zanzibar`, `abac`, `agents`, `approvals`, `jit`, `delegation` and `mcp`
  namespaces; `LumoAgent`, `JitContext`, `DelegationChain`; AAuth RFC 9421
  signing, token flows and resource-side verification; framework-neutral
  authorization-code + PKCE sign-in; the twelve-class error taxonomy.
- `io.lumoauth:lumo-auth-spring-boot-starter`: `lumoauth.*` properties,
  `LumoAuth` / `LumoAgent` / `AAuthClient` beans, bearer-token introspection,
  OIDC login, `@RequirePermission` and the `@lumo` SpEL bean, actuator health.
