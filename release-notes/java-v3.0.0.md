# LumoAuth Java SDK v3.0.0 (`java-v3.0.0`)

**Release Date:** December 26, 2026  
**Tag:** `java-v3.0.0`

## Packages Updated

| Package | Version |
| :--- | :--- |
| `io.lumoauth:lumo-auth-parent` | `3.0.0` |
| `io.lumoauth:lumo-auth-java` | `3.0.0` |
| `io.lumoauth:lumo-auth-spring-boot-starter` | `3.0.0` |

This is a major release with many security fixes, and we recommend that every application upgrades. Several fixes change default behavior. Read the [Upgrade Notes](#upgrade-notes) first, above all if your API accepts access tokens through the Spring Boot starter or your code calls `approvals().require`.

---

## Highlights & Fixes

### 1. Access Tokens in the Spring Boot Starter

- **The starter verifies each access token in your application.** It checks the signature, the issuer, the expiry, the token type `at+jwt` and the audience. Before, it asked UserInfo about the token, and UserInfo does not check which API a token was issued for.
- **The audience is required.** Set `lumoauth.audience` to the Resource URI of your API. A token for another audience gets 401. An application that only signs people in needs no audience.
- **DPoP-bound tokens work.** The starter accepts the `DPoP` scheme and checks the proof for the request. Set `lumoauth.security.require-dpop=true` to refuse a token that is not bound to a key.
- **`LumoAuthAccessTokens` works in your own filter chain.** Call `tokens.configure(http)`. An API without a chain of its own gets a default `SecurityFilterChain` that requires a token on every route.
- **A check without a decision is no longer a 500 or a 403.** The caller gets 503 when LumoAuth could not answer. The caller gets 502 when LumoAuth refused the application's API key or request, or when its answer could not be read.

```yaml
lumoauth:
  org-id: acme-corp
  api-key: ${LUMOAUTH_API_KEY}        # needs the authz:check scope for @RequirePermission and @lumo
  audience: https://api.acme.com      # the Resource URI of this API
```

| New property | Effect |
| :--- | :--- |
| `lumoauth.audience` | The audience that every access token must name. The environment variable is `LUMOAUTH_AUDIENCE`. |
| `lumoauth.security.required-scopes` | Scopes that every access token must carry. |
| `lumoauth.security.require-dpop` | Refuses a token that is not bound to a key. |
| `lumoauth.security.public-origin` | The address that clients call, for an application behind a proxy. |
| `lumoauth.security.resource-metadata-url` | The address of your protected resource metadata (RFC 9728). Each 401 for an access token then names it in `WWW-Authenticate`. |
| `lumoauth.agent.private-key`, `key-id`, `profile`, `api-key`, `report-usage` | Settings for the `LumoAgent` bean. |

### 2. Other Security Fixes

- **Credentials go only where they belong.** A client sends its API key, its access token and its own headers only to the origin of its base URL or custom domain. A request with a credential or a body follows a redirect only on the same origin.
- **`callWithEscalation` has limits.** It sends the agent's token to LumoAuth and to the origins that you list. It requests only the permissions that you allow.
- **A delegated token goes only to LumoAuth.** This applies to `DelegationChain.request` and `requestRaw`.
- **A blank value never selects another credential.** A blank API key, access token, user ID or agent ID is now an error.
- **Decisions need a JSON boolean.** A check is true only when LumoAuth answers with the JSON value `true`.
- **AAuth signatures** are accepted once and for at most 300 seconds. They must cover the whole request.
- **DPoP proofs** may be 60 seconds old by default, where the limit was 300 seconds. The in-memory replay cache now has a bound.
- **Keys and tokens.** An RSA key must have 2048 to 8192 bits. A token whose `cnf` claim has no `jkt` is refused.
- **Key sets** are kept for 10 minutes and not for an hour. When a refresh fails, the verifiers use the keys until one hour after the last successful fetch.
- **Answers have a size limit.** It is 32 MiB for an API answer and 1 MiB for a key set or a metadata document. The timeout now covers the whole answer.
- **`skipCertValidation(true)`** applies only to the connections of that client. It no longer turns off the host name check for the whole process.
- **Guards behind interface proxies (starter).** `@RequirePermission` and `@RequirePoppySession` also apply when a bean is reached through an interface proxy.
- **Signed sign-in responses (starter).** With `lumoauth.login.response-mode: jwt`, an unsigned response is refused under every spelling of the callback address.

### 3. Approvals for One Exact Call

- **Bind an approval to a call.** `ApprovalRequest.builder(...).call(name, arguments)` sends a digest of the call. The approval then counts for that call only. `CallDigest.of(name, arguments)` computes the same digest on its own.
- **`require` redeems one use before it returns.** When the method returns, LumoAuth has counted the use, and `redemption()` describes it. A refused use throws, so the action does not run.
- **`requestAndWait(request)`** returns the outcome as a value: `approved`, `denied`, `expired` or `pending`. It never redeems. Check `approved()` before you act.
- **`approvals().redeem(token)`** records one use of an approved request. Call it right before the action. The SDK never repeats this request.
- **State the facts.** `authorizationDetails(Map)` describes the action, and `expiresIn(seconds)` sets the time to answer.
- **The agent's owner can approve.** `ApprovalRequest.builder(taskId, reason)` names no user, and LumoAuth asks the owner of the agent.
- **Show the link early.** `require` and `requestAndWait` take a function that gets the created request before the wait starts, for example to show `approvalUrl()`.

```java
Map<String, Object> arguments = Map.of("vendor", "INV-7741", "amount", "4500.00", "currency", "USD");

ApprovalResult approval = lumo.approvals().require(
    ApprovalRequest.builder("wire-001", "Wire $4,500 to vendor INV-7741", "ada@acme.com")
        .impact(ApprovalImpact.HIGH)
        .call("send_wire", arguments)
        .build());

sendWire(arguments);   // reached only after an approval of this call
```

JIT grants have the same step. `jit().redeem(JitRedemptionRequest.withToken(jitToken).call(name, arguments))` returns only when LumoAuth counted the use. The agent itself can use `JitRedemptionRequest.forGrant(grantId)`.

### 4. Agent Identity Without a Secret in a File

`LumoAgent.enroll` creates a key pair on the machine and shows a link, a code and the key's fingerprint. A signed-in person approves the agent in the portal. Later runs load the stored enrollment and make no enrollment request.

```java
LumoAgent agent = LumoAgent.enroll("invoices:read");
```

- The enrollment is stored under `~/.lumoauth/agents/`, and only the current user can read the files. `LUMOAUTH_HOME` changes the folder, and `LUMOAUTH_AGENT_PROFILE` selects a profile.
- `EnrollOptions` sets the capabilities, the name, the profile and the timeout. `LumoAgent.builder().build()` also loads a stored enrollment.
- **Agents with an API key.** `LumoAgent.builder().apiKey(key)` or `LUMOAUTH_AGENT_API_KEY` configures an agent of the API key identity type. A call that needs an OAuth access token, such as `mcpToken` or a token exchange, throws `LumoAuthConfigException` for this agent.

### 5. New Token Flows

| Flow | New calls |
| :--- | :--- |
| A user's authorization for an agent (CIBA) | `agent.requireUserAuthorization(request)`, or `startUserAuthorization` and `pollUserAuthorization` |
| Transaction tokens | `auth().requestTransactionToken(...)`, `agent.requestTransactionToken(...)`, `TransactionTokenVerifier.verify(token)` |
| Identity assertions (ID-JAG) | `auth().requestIdentityAssertion(...)`, `auth().redeemIdentityAssertion(...)` |
| JIT sub-tasks | `CreateTaskRequest.parentTaskId(id)`, `JitContext.createSubTask(parentTaskId, request)` |

### 6. Audit, Tracing and Usage

- **Trace context.** Every request to LumoAuth carries a W3C `traceparent` header, so the audit entries carry the trace ID of your work. The SDK continues the current OpenTelemetry span when your application has the OpenTelemetry API. `traceparentProvider(...)` on the builder sets another source.
- **Tool-call receipts.** `agent.reportToolCalls(...)` tells LumoAuth which tool calls ran and which were refused. A receipt holds a digest of the arguments. It never holds the arguments or the results.
- **Usage tracking is off by default.** With `LumoAgent.builder().reportUsage(true)` or `LUMOAUTH_REPORT_USAGE=1`, `agent.trackUsage(...)` adds up model usage and the agent reports the total.

### 7. Errors

- **`LumoAuthLimitExceededException`** is a 429 with the code `limit_exceeded`. **`LumoAuthTooManyPendingApprovalsException`** is a 429 with the code `too_many_pending_approvals`. Both extend `LumoAuthRateLimitException`, so existing catch blocks still work.
- **`LumoAuthApiException.retryAfter()`** holds the `Retry-After` value of a 429 or 5xx answer.
- **Network errors** name the route and not the values in it.

### 8. Other Fixes and Changes

- **Fixed (starter): `oauth2ResourceServer(o -> o.opaqueToken(...))` with the starter's introspector.** Spring Security failed every request with a valid token, because `exp` and `iat` were numbers. They are now `Instant` values.
- **Changed: MCP tool names.** The limit of 80 for a tool name is counted in bytes of UTF-8, as LumoAuth counts it. It now applies to the server ID too. A name with a control character is refused before the request.
- **Changed: sign-out.** `AuthorizationCodeFlow.revoke` authenticates as the flow does, also with a private key. A failed revocation is logged as a warning.
- **Changed: generated client.** The HTTP client in `apiClientConfig()` follows no redirect.
- **Fixed: delegation.** A token exchange that ends after the session got another user's token is not kept.

---

## Upgrade Notes

### Spring Boot starter

- **Set `lumoauth.audience`.** An API that accepts LumoAuth access tokens does not start without it. Each client must send the same value as `resource` when it asks for a token. If the application accepts no LumoAuth access tokens, set `lumoauth.security.bearer-tokens=false`.
- **Set `lumoauth.api-key` for permission checks.** For a caller with an access token for your API, `@lumo` and `@RequirePermission` now use the application's API key and name the caller as the subject. The key needs the `authz:check` scope. An ABAC check for such a caller is denied, unless the token also names LumoAuth's API in `aud`.
- **Read claims, not the UserInfo answer.** The attributes of the principal are the verified claims of the token. `getAttribute("email")` works only when the token carries that claim. Roles and capabilities become authorities only when the token carries the `roles` and `capabilities` claims.
- **Replace `new LumoAuthTokenIntrospector(lumo, settings)`.** Inject the `OpaqueTokenIntrospector` bean, or call `LumoAuthAccessTokens.configure(http)`. An opaque token is refused.
- **Name a permission in every `@RequirePermission`.** An empty annotation now denies the call. `@lumo.satisfies` with an empty list returns false.
- **Expect 503 and 502 for a check that got no decision.** Before, an outage was a 500 and a refused API key was a 403.
- **`permissions-as-authorities` applies to fewer tokens.** The starter adds `PERMISSION_` authorities only for a token that also names LumoAuth's API in `aud`. Use `@lumo.can` or `@RequirePermission` for other tokens.
- **A 401 carries no description.** The body is `{"error":"invalid_token"}`. The reason is in the log of `io.lumoauth.spring` at `DEBUG`.

### Approvals

- **`require` now spends one use of the approval.** Build the request with `.redeem(false)` when the approval has more than one use, or when another process runs the action. Then call `approvals().redeem` right before each run. Code that already redeems after `require` must do one of the two, not both.
- **A cancelled request throws `LumoAuthApprovalDeniedException`.** This also applies to an unknown or missing status. Before, these cases threw `LumoAuthApprovalTimeoutException`.
- **An interrupted `require` throws `LumoAuthApprovalTimeoutException`.** Before, it threw `LumoAuthNetworkException`. `waitFor` is unchanged.
- **Every 202 answer means that the prompt reached no device.** `require` then throws `LumoAuthApprovalNotDeliveredException`.

### Requests, JIT permissions and delegation

- **Start a path with `/`.** Write `lumo.requestRaw("GET", "/admin/users", null)`. The path `admin/users` now throws `LumoAuthValidationException`.
- **Calls to another server need that server's token.** Pass it yourself, for example with `JitContext.call(token, method, url, body)`.
- **Add limits to `callWithEscalation`.** Without `allowedDetails` or `allowDetails`, a 403 with a challenge throws `LumoAuthPermissionDeniedException`. Without `allowedOrigins`, a URL of another origin throws `LumoAuthValidationException`. The URL must use `https`, or `http` for a loopback host.

```java
jit.callWithEscalation("POST", "https://files.acme.com/reports", report,
    JitContext.RequestOptions.justification("Store the Q4 report")
        .allowedOrigins("https://files.acme.com")
        .allowedDetails(List.of(Map.of("type", "file_access", "actions", List.of("read", "write")))));
```

- **`DelegationChain.request` refuses a URL of another origin.** Use `exchangeForResource` to get a token for another API, and send that token yourself.
- **`JitToken.covers` refuses a malformed entry.** Write `"actions", List.of("transfer")` and not a plain string.

### Credentials and environment variables

- **Return `null` from a `TokenProvider` when there is no user token.** A blank token now fails the request.
- **Trim a credential that you read from a file.** A credential with a line break or a character outside ASCII is refused.
- **Use `CheckOptions.NONE` or `withContext(...)` for a check about the caller.** A null or blank user or agent ID throws.
- **The agent variables have new names:** `LUMOAUTH_AGENT_CLIENT_ID`, `LUMOAUTH_AGENT_CLIENT_SECRET`, `LUMOAUTH_AGENT_PRIVATE_KEY` and `LUMOAUTH_AGENT_KEY_ID`. The earlier `AGENT_*` names still work when the new name is unset or empty. The `LumoAgent.ENV_*` constants hold the new names.
- **Call `agent.authenticate()` at start-up to fail early.** `LumoAgent.builder().build()` no longer throws when it finds no credential. The first call that needs a token throws instead.

### Token verification

- **Older DPoP proofs are refused.** Set `dpopProofMaxAge(Duration.ofSeconds(300))` on the verifier to keep the earlier window. The verifier in the starter uses 60 seconds, unless you define an `AccessTokenVerifier` bean of your own.
- **Share the replay cache between replicas.** Pass a shared `DpopReplayCache` to `verifyProofOfPossession` for AAuth, and verify each request once.
- **Replace an RSA key outside 2048 to 8192 bits.**

### Source compatibility

- **Records have new components.** This applies to `ApprovalRequest`, `ApprovalResult`, `CreateTaskRequest`, `JitTask`, `JitContext.RequestOptions` and `HttpTransport.Config`. Code that matches one of these records by pattern must name the new components.
- **An invalid `traceparent` no longer throws in `ask`.** The SDK does not send it and uses the next source. Check a value with `TraceContext.isValid(value)`.

### Dependencies

- **`lumo-auth-java`** adds `io.opentelemetry:opentelemetry-api` 1.62.0 as an **optional** dependency. The SDK works without it.
- The SDK still targets Java 17. The starter still targets Spring Boot 4 (built against 4.1.2).

---

## Documentation & Tests

- `CHANGELOG.md` has the dated `3.0.0` section, with one migration line for each breaking change.
- `README.md` and the starter README describe enrollment, access tokens in the starter, redemption, receipts, usage tracking, trace context and the new token flows.
- New tests in `lumo-auth-java` cover approvals and redemption, call digests, enrollment, request addresses, token destinations, escalation limits, trace context, DPoP proofs, key sets and AAuth proofs. Many of them run shared cases from `sdk-contract`.
- New tests in the starter: `LumoAuthResourceServerVectorTest`, `UpstreamFailureVectorTest`, `InterfaceProxyGuardTest` and `JarmCallbackPathTest`.
- The CI workflow pins its actions to a commit. The release workflow waits up to five hours for Maven Central.
- Added the release notes for 2.0.0 (`release-notes/java-v2.0.0.md`).

---

## Commit Log (`java-v2.0.0..java-v3.0.0`)

- `47df7b4` — `release: lumo-auth-java@3.0.0`
- `59b8570` — `fix: Update CI and release workflows for improved contract handling and error messaging`
- `78e4722` — `Add unit tests for AAuth proof freshness and options, enhance key set caching, and improve JARM callback handling`
- `4aa8d15` — `Merge branch 'release/java-2.0.0' into main`
- `2bcc295` — `feat: Enhance LumoAuth Spring Boot Starter with comprehensive tests and new features`
- `cfa4052` — `feat: Add release notes for LumoAuth Java SDK v2.0.0 with major updates and security fixes`
