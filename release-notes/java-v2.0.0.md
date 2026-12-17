# LumoAuth Java SDK v2.0.0 (`java-v2.0.0`)

**Release Date:** December 16, 2026  
**Tag:** `java-v2.0.0`

## Packages Updated

| Package | Version |
| :--- | :--- |
| `io.lumoauth:lumo-auth-parent` | `2.0.0` |
| `io.lumoauth:lumo-auth-java` | `2.0.0` |
| `io.lumoauth:lumo-auth-spring-boot-starter` | `2.0.0` |

This is a major release. A few changes break code or change the starter's default behavior. Read the [Upgrade Notes](#upgrade-notes) before you upgrade.

---

## Highlights & Fixes

### 1. Security Fixes

- **Sign-out revokes the tokens (starter).** A sign-out now revokes the refresh token of the sign-in at LumoAuth, and with it the access tokens issued with it. The starter also removes them from the app. Before, they stayed valid until they expired.
  - Spring Security keeps one set of tokens for each person by default. So the starter revokes them only when they come from the sign-in that ends.
  - An app with its own `SecurityFilterChain` adds the new `LumoAuthTokenRevocationLogoutHandler` bean to `logout()`.
- **Sign-out ends the LumoAuth session (starter).** `/logout` in the starter's default filter chain now uses OpenID Connect RP-initiated logout. It sends the browser to the end-session endpoint with `id_token_hint` and `post_logout_redirect_uri`. LumoAuth then sends it back to `lumoauth.login.post-logout-redirect-uri` (default `{baseUrl}/`). Before, `/logout` ended only the app's session, and the next sign-in went through without a password.
- **Return addresses are checked.** A sign-in's `returnTo` is refused when it contains a backslash, a tab or a line break. A browser reads such a path as the address of another site.
- **Secrets never print.** `toString()` of every type that holds a credential now shows each secret as `present` or `absent`, and header maps show only their names. This covers `TokenResponse`, `McpToken`, `ApiClientConfig`, the transport configuration, the token and code requests, `ApprovalResult`, `AgentRegistration`, `Keypair`, `AAuthTokenResponse`, `SignOptions`, `IncomingRequest`, `Pkce.Pair` and `AuthorizationCodeFlow.PendingLogin`. Accessors and equality did not change.

### 2. OAuth Flows (`lumo.auth()`)

| Flow | New calls |
| :--- | :--- |
| Device flow (RFC 8628) | `deviceAuthorization(DeviceAuthorizationRequest)`, `pollDeviceToken(deviceCode, TokenPollOptions)` |
| CIBA, poll mode | `backchannelAuthorize(BackchannelAuthorizationRequest)`, `pollBackchannelToken(authReqId, TokenPollOptions)` |
| Pushed authorization requests (RFC 9126) | `pushAuthorizationRequest(params or requestObject, ClientAuthentication)`, `authorizationUrl(clientId, requestUri)` |
| Signed request objects (JAR, RFC 9101) | `createRequestObject(params, SigningKey)` |
| JARM | `verifyAuthorizationResponse(responseJwt, clientId, expectedState)` |
| Token introspection (RFC 7662) | `introspect(token[, hint], ClientAuthentication)` |
| Dynamic client registration (RFC 7591 / 7592) | `registerClient(metadata[, initialAccessToken])`, `getClientConfiguration(clientId, registrationAccessToken)` |
| Revocation | `revoke(request, clientAuthentication[, timeout])` |
| Refresh | `refreshToken(RefreshTokenRequest, ClientAuthentication)` |

- **Polling** waits the server's interval (5 s by default) and adds 5 s on `slow_down`. It throws `LumoAuthApprovalDeniedException` for `access_denied` and `LumoAuthApprovalTimeoutException` for `expired_token` or the deadline.
- **An inactive token is a result.** `introspect` returns `active() == false`. It does not throw.
- **`AuthorizationCodeFlow`** takes `usePar(true)`, `requestObjectKey`, `responseMode("jwt")` and `clientAuthentication`. With `responseMode("jwt")`, the callback's `response` is required and verified.

### 3. Signing Keys, Client Authentication and DPoP (`io.lumoauth.jose`)

The keys use the JDK's own providers. No new runtime dependency.

- **`SigningKey`** reads EC P-256 / P-384 / P-521, Ed25519 and RSA keys from PKCS#8, PKCS#1 and SEC 1 PEMs.
- **`ClientAssertionSigner`** signs `private_key_jwt` assertions (RFC 7523). **`DpopProofSigner`** signs DPoP proofs (RFC 9449).
- **`ClientAuthentication`** gains `none(clientId)`, `privateKeyJwt(clientId, signer)` and `attestation(clientId, attestation, instanceKey)` (`attest_jwt_client_auth`). `auth().clientAttestationHeaders(...)` builds the two attestation headers for your own requests.
- **DPoP.** `LumoAuth.builder().dpop(signer)` and `LumoAgent.builder().dpop(signer)` bind the tokens to a key. Requests carry `Authorization: DPoP` with a proof. A `use_dpop_nonce` answer is retried once with the server's nonce, with a new assertion or proof. `JitContext` and `DelegationChain` keep the agent's binding.
- **Token exchange with client authentication.** `TokenExchangeRequest.client(ClientAuthentication)` takes `secretBasic(...)`, `secretPost(...)` or `privateKeyJwt(clientId, assertionSupplier)`. Before, the exchange sent no client authentication, so only an agent with its actor token could use it.

```java
ClientAssertionSigner signer =
    ClientAssertionSigner.fromPem(Files.readString(Path.of("client-key.pem")), "key-1");
ClientAuthentication client = ClientAuthentication.privateKeyJwt("my-app", signer);

IntrospectionResult result = lumo.auth().introspect(accessToken, client);
if (!result.active()) {
    // expired, revoked or unknown
}
```

### 4. FAPI 2 Sign-In in the Spring Boot Starter

All of it is set with properties under `lumoauth.login.*`:

| Property | Effect |
| :--- | :--- |
| `use-par=true` | Pushes each sign-in request. Spring Security 7.1 has no client-side PAR. The resolver is the bean `LumoAuthPushedAuthorizationRequestResolver`. |
| `private-key` (+ `key-id`, `key-algorithm`) | Makes the registration `private_key_jwt` for PAR, the code exchange and the refresh. |
| `sign-requests` | Pushes a signed request object. |
| `response-mode: jwt` | Adds `LumoAuthJarmCallbackFilter`, which verifies the signed callback before Spring Security uses the code. |
| `dpop` (+ `dpop-private-key`) | Binds the tokens to a key: proofs on PAR, the code exchange, the refresh and UserInfo. The bean `lumoAuthDpopRequestInterceptor` adds proofs to the app's own `RestClient` calls. |
| `authorization-details` | A JSON array of RFC 9396 authorization details to ask for at each sign-in. |

PKCE is now added for confidential applications too.

### 5. RFC 9396 Authorization Details

- **Ask for them.** `AuthorizationUrlRequest.Builder.authorizationDetails(list)` puts them in the authorization URL, the pushed request and the signed request object. `DeviceAuthorizationRequest` and `AuthorizationCodeFlow.Builder` take the same list. Each entry must be an object with a non-empty string `type`.
- **Read what was granted.** `TokenResponse.authorizationDetails()`, `IntrospectionResult.authorizationDetails()` and `AccessTokenClaims.authorizationDetails()` return the granted details with every member kept.
- **Narrow a token.** `CodeExchangeRequest.authorizationDetails(list)` and `RefreshTokenRequest.authorizationDetails(list)` ask for a subset of the grant. Pass an empty list for none, or leave it out for the whole grant.
- **In the starter**, the signed-in user is a `LumoAuthOidcUser` with `authorizationDetails()` when the token response names granted details.

### 6. Workload Authorization Grant

An agent can get a token from another authorization server.

- `agent.requestWorkloadGrant(audience[, scopes])` asks LumoAuth for a grant that names the agent at the other server.
- `agent.redeemWorkloadGrant(RedeemWorkloadGrantRequest.of(grant, resource).tokenEndpoint(url))` presents the grant there for an access token.
- The same calls are on `lumo.auth()`, with the agent's access token as the subject token.
- **The grant is the only credential of a redeem call.** The SDK sends no client ID, secret, API key or `Authorization` header with it.
- **The token endpoint is checked.** It must start with `https://` (`http://` only for localhost) and have no fragment, no `user:password@` part and no white space. The SDK does not follow a redirect there.

```java
WorkloadGrant grant = agent.requestWorkloadGrant("https://as.partner.example", List.of("orders:read"));
TokenResponse token = agent.redeemWorkloadGrant(
    RedeemWorkloadGrantRequest.of(grant, "https://api.partner.example")
        .tokenEndpoint("https://as.partner.example/token"));
```

### 7. Custom Domains

An organization that serves LumoAuth on its own domain sets one of these:

- `.customDomain("auth.acme.com")` on `LumoAuth.builder()`, `LumoAgent.builder()` or `AAuthClient.builder()`
- the environment variable `LUMOAUTH_CUSTOM_DOMAIN`
- `lumoauth.custom-domain` in the Spring Boot starter

Every request then goes to the domain, and no path carries `/orgs/{orgId}`. The organization ID is not needed, and the issuer is the bare domain. A custom domain wins over the base URL. Before, a client that pointed at a custom domain got 404 on every organization route.

- New accessors: `LumoAuth.customDomain()`, `LumoAuth.issuer()`, `LumoAgent.customDomain()`, `AAuthClient.customDomain()` and `TokenSource.customDomain()`.
- AAuth is the exception. Its issuer keeps the platform form on every host. `AAuthClient.issuer()` reads it from the AAuth issuer metadata on the domain, unless you set it.
- A resource server uses the new `JwksCache.forCustomDomain(...)`.
- Nothing changes for a client without a custom domain.

### 8. Personal Agent Protocol (`lumo.poppy()`)

Your API can verify the requests that personal agents send to it.

- `verifyRequest(PoppyRequest[, PoppyVerifyOptions])` sends the method, the public address and the protocol's five headers to LumoAuth. It returns a `PoppyVerification`: either verified (`clientId`, `userId`, `session`, `account`, …) or a refusal with the exact `response` to return.
- `getSessionStatus(personalAgent, sid)` and `endSession(personalAgent, sid)` manage a session.
- These calls authenticate with `LumoAuth.Builder.clientId(...)` and `clientSecret(...)` (defaults: `LUMOAUTH_CLIENT_ID`, `LUMOAUTH_CLIENT_SECRET`) in an `Authorization: Basic` header. The application needs `poppy:verify` among its allowed scopes.
- **In the starter**, `@RequirePoppySession("orders:read")` on a controller method or class runs the handler only for a verified request. The handler can take a `PoppyVerification` parameter. New properties: `lumoauth.client-id`, `lumoauth.client-secret` and `lumoauth.poppy.public-origin`. The app does not start when a handler has the annotation and one of the three is missing.

```java
@GetMapping("/orders")
@RequirePoppySession("orders:read")
List<Order> orders(PoppyVerification verified) {
    return orderService.forUser(verified.userId());
}
```

### 9. Agents and MCP

- **MCP Java SDK transport.** `io.lumoauth.mcp.LumoAuthMcpTransport` works with the official MCP Java SDK 2.x. It adds the agent's MCP token, renews it before it expires and binds it with DPoP when the agent has a signer. It handles the 401 challenges (`use_dpop_nonce`, one read of `resource_metadata`). `McpAuthorization` works with any HTTP client. `mcp().tokenDetailed(serverId, subjectToken, scopes)` is new.
- **`private_key_jwt` agents.** `LumoAgent.builder().privateKey(signer)`, or `privateKeyPem` and `keyId` (`AGENT_PRIVATE_KEY`, `AGENT_KEY_ID`).
- **Token Vault.** `listConnections()` and `getConnectionToken(connectionId[, userId])`.
- **Workload attestation.** `agents().attest(agentId, attestationToken, scopes...)`, with no client credential.
- **Tracing.** `ask(action, context, traceparent)` sends the W3C `traceparent` header. A malformed value is refused before the request.
- **`AgentAskResult.decidedBy()`** returns `capability`, `pdp` or `deny_override`.
- **`AgentBudget`** has every limit and counter that LumoAuth sends, such as `maxApiCallsPerHour()`, `costTodayUsd()`, `hardLimitUsd()`, `maxSteps()` and `timeoutSeconds()`. A limit beyond the `int` range no longer breaks UserInfo.
- **A spent budget has its own exception.** A 429 with `budget_exceeded` now throws `LumoAuthBudgetExceededException`. It extends `LumoAuthRateLimitException`, so existing catch blocks still work.

### 10. Local Token Verification (`io.lumoauth.verify`)

- **`AccessTokenVerifier`** checks `at+jwt` access tokens: issuer, `aud` = your API, `exp` / `nbf`, `token_use`, and the DPoP binding of `cnf.jkt`, with a replay cache for proofs.
- **`JitTokenVerifier`** checks JIT tokens with the same rules as the MCP packages and the other SDKs, including the binding to the caller.
- **`IssuerKeys`** reads the organization's keys through discovery and caches them.

### 11. Delegation

- **Fixed: the consent flow of `DelegationChain`.** It built the authorization URL with the agent's client ID, which LumoAuth refuses ("Unknown Application"). Use the new `DelegationChain(agent, ConsentApplication)`. The URL then uses the application's client ID and redirect URI, PKCE (S256) and a random `state`. `handleConsentCallback(sessionId, code, state)` checks the state, and the application redeems, refreshes and revokes the person's token.
- **Bind a delegated token to an API.** `exchangeForResource(sessionId, resource, scopes…)` and `delegateToSubAgentForResource(...)` set the RFC 8707 `resource`, so the token's `aud` is that API.
- **Fixed: the depth limit.** `DelegationResource.MAX_DELEGATION_DEPTH` is 5, the number of actors that LumoAuth allows. It said 3. A chain that is too deep throws `LumoAuthValidationException` with the limit.

### 12. Other Fixes and Changes

- **Fixed: refresh with `clientAuthentication(...)`.** `AuthorizationCodeFlow.refresh` sent only the client ID and secret, so a `private_key_jwt` flow could not refresh. It now authenticates as that client.
- **Fixed: the ID token after a refresh.** `AuthorizationCodeFlow.refresh` lost the ID token when the answer had none, so sign-out had no `id_token_hint`. It now keeps the earlier one.
- **Fixed (starter): role authorities.** LumoAuth names roles by identifiers such as `ROLE_TENANT_ROLE_ACCOUNT-MANAGER`, and the starter added its prefix again, so `hasRole(...)` never matched. A role now becomes `ROLE_account-manager`, which `hasRole("account-manager")` matches. `ROLE_USER` and `ROLE_TENANT_ADMIN` keep their names. The new `LumoAuthRoles` does the same mapping for your own code.
- **Fixed (starter): refused checks gave 500.** When LumoAuth refused a check of `@RequirePermission` or the `@lumo` bean, the request answered 500. A 401 for the caller's own token now gives 401 with a `WWW-Authenticate: Bearer` challenge. A 401 for the app's API key, and any 403, deny the check with 403.
- **Changed (starter): a sign-in that cannot start** (for example a refused pushed request) now ends on `/login?error` instead of a 500. The reason is logged as a warning.
- **Changed: OAuth error codes pick the exception.** `invalid_client` is `LumoAuthAuthenticationException`, and `unauthorized_client` and `access_denied` are `LumoAuthPermissionDeniedException`, whatever the status.
- **Changed: `Routes`** has every route of the contract, including the agent attestation, vault, device, PAR, CIBA, introspection, registration and `poppy.*` routes.
- **New: `AbacAttributeDefinition`** has `defaultValue()`, `required()`, `system()`, `builtIn()`, `createdAt()` and `updatedAt()`. `active()` is deprecated: LumoAuth does not send `isActive`, so it was always false.

---

## Upgrade Notes

### Code changes

- **`new DelegationChain(agent, null)` no longer compiles.** Two constructors match. Pass a typed value.
- **`DelegationChain(agent, redirectUri)` is deprecated, and its `consentUrl` throws `LumoAuthConfigException`.** Use `DelegationChain(agent, ConsentApplication)` for the consent flow, or `DelegationChain(agent)` with `setUserToken`.
- **Some OAuth errors throw a different class.** A 400 with `invalid_client` is now `LumoAuthAuthenticationException`. A 400 with `unauthorized_client` or `access_denied` is now `LumoAuthPermissionDeniedException`. Code that catches `LumoAuthApiException` keeps working.
- **A spent agent budget throws `LumoAuthBudgetExceededException`.** Code that catches `LumoAuthRateLimitException` keeps working.
- **A builder with a client ID and secret builds without an API key.** If `LUMOAUTH_CLIENT_ID` and `LUMOAUTH_CLIENT_SECRET` are already set for another purpose, `build()` now succeeds where it used to throw.
- **`AbacAttributeDefinition.active()` is deprecated.** It was always false. Stop reading it.

### Spring Boot starter behavior

- **Register a post-logout redirect URI.** `/logout` now ends the LumoAuth session and returns to `lumoauth.login.post-logout-redirect-uri` (default `{baseUrl}/`). Register that address on the application in LumoAuth. Set `lumoauth.login.rp-initiated-logout=false` to keep the old behavior. A logout success handler that your app sets still wins.
- **Add the revocation handler to your own filter chain.** If your app defines its own `SecurityFilterChain`, add the `LumoAuthTokenRevocationLogoutHandler` bean to `logout()`. The default chain does this for you.
- **Check your role rules.** Role authorities are now `ROLE_<slug>` in lower case, such as `ROLE_account-manager`. A rule written against the double-prefixed name no longer matches. LumoAuth sends roles only to an application that turns on **User roles** in its JWT claims.
- **Your own `OidcUserService` now wins.** The starter no longer adds its bean when the app has an `OAuth2UserService<OidcUserRequest, OidcUser>`.
- **Errors at the start of a sign-in** now redirect to `/login?error` instead of a 500.

### Dependencies

- **`lumo-auth-java`** adds `io.modelcontextprotocol.sdk:mcp-core` 2.2.0 as an **optional** dependency. Only `LumoAuthMcpTransport` uses it. Add it yourself if you use that class. The rest of the jar still needs only the JDK and Jackson.
- **The starter** adds `spring-webmvc` as an **optional** dependency, for `@RequirePoppySession`.
- The SDK still targets Java 17. The starter still targets Spring Boot 4 (built against 4.1.2).

---

## Documentation & Tests

- Added the dated `2.0.0` section to `CHANGELOG.md`.
- `README.md` gains sections for the OAuth flows, signing keys and DPoP, FAPI 2 sign-in, authorization details, the Workload Authorization Grant, custom domains, the Personal Agent Protocol, the MCP transport and local verification. The starter README documents the new `lumoauth.*` properties and sign-out.
- New tests in `lumo-auth-java`: `OAuthFlowsTest`, `JarmAndParFlowTest`, `JoseTest`, `VerifiersTest`, `AuthorizationDetailsTest`, `WorkloadGrantTest`, `CustomDomainTest`, `AAuthCustomDomainTest`, `PoppyVerificationTest`, `AgentKeysAndVaultTest`, `McpTransportTest`, `OAuthErrorMappingTest` and `SecretsNeverPrintTest`. `RecordingHttpClient` and `FakeIssuer` support them.
- New tests in the starter: `LumoAuthFapiLoginTest`, `LumoAuthParLoginTest`, `LumoAuthAuthorizationDetailsLoginTest`, `LumoAuthSignOutRevocationTest`, `SignOutRuleTest`, `CustomDomainStarterTest`, `LumoAuthPoppyAutoConfigurationTest`, `RequirePoppySessionInterceptorTest`, `PoppySessionServerTest`, `McpOfficialClientTest` (against the official MCP Java client) and `PropertiesNeverPrintSecretsTest`.
- `ContractTest` runs more shared cases from `sdk-contract`, and `Routes.java` is still generated from `sdk-contract/routes.json`.
- Added the release notes for 1.6.0 (`release-notes/java-v1.6.0.md`).

---

## Commit Log (`java-v1.6.0..java-v2.0.0`)

- `0092d27` — `release: lumo-auth-java@2.0.0`
- `4fa4bed` — `feat: Implement token revocation on sign-out and enhance security for return addresses`
- `ae1ecd3` — `Add tests for Workload Grant functionality and implement a RecordingHttpClient`
- `6ffec39` — `feat: Add support for RFC 9396 authorization details in LumoAuth`
- `54bda02` — `feat: Enhance LumoAuthorization with DPoP support and session management`
- `7b577c9` — `Enhance LumoAuth Spring Boot Starter with RP-Initiated Logout and Role Mapping`
- `2d7472e` — `Add end-to-end tests for Poppy session handling and ensure sensitive properties are not logged`
- `597dd1f` — `chore: update README files to reflect Spring Boot 4 support and version 1.6.0 for lumo-auth-java and lumo-auth-spring-boot-starter`
- `2cfc909` — `Merge branch 'main' of github-lumo:LumoAuth/sdk-java`
- `4d6b4fa` — `release: add release notes for LumoAuth Java SDK v1.6.0`
- `e3e3df0` — `Merge pull request #6 from LumoAuth/release/java-1.6.0`
