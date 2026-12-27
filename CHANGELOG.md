# Changelog

## Unreleased

### Changes since version 3.0.0

The sections after this one are part of version 3.0.0.

- **Approvals: the default wait lasts longer than the request stays open.** This holds for `require`, `requestAndWait`, `waitFor`
  and `WaitOptions.APPROVAL_DEFAULTS`. The wait is
  now the `expires_in` of the request plus 5 seconds, and 125 seconds without one. It was 90
  seconds, so an approval in the last 30 seconds of a default request was never read. A time
  that you set yourself does not change.
- **JIT, documentation:** the calls that list pending requests and evaluate a task are calls of a
  reviewer. LumoAuth answers `401` to the credential of an agent. The evaluation does not close
  the task, and LumoAuth does not read `result` and `notes`.

### Breaking changes

The next release is a major version. Each change below has one migration line.

- **Approvals:** `approvals().require` throws `LumoAuthApprovalDeniedException` for every final status that
  is not `approved`: `cancelled`, a status that this SDK version does not know, a missing status and a
  status that is not a string. The message names the status. Before, these cases threw
  `LumoAuthApprovalTimeoutException`. An expired request and a wait that ends while the request is pending
  still throw `LumoAuthApprovalTimeoutException`.
  Before: `catch (LumoAuthApprovalTimeoutException e)` also caught a cancelled request. / Now: catch
  `LumoAuthApprovalDeniedException` for it, or catch `LumoAuthException` for every outcome that is not an approval.
- **Approvals:** an interrupted wait in `require` throws `LumoAuthApprovalTimeoutException` with the
  `InterruptedException` as its cause, and keeps the thread's interrupt flag. `waitFor` is unchanged.
  Before: `require` threw `LumoAuthNetworkException` when the thread was interrupted. / Now: it throws
  `LumoAuthApprovalTimeoutException`.
- **Approvals:** an answer 202 from the create call means that the prompt reached no device, whatever its
  body says. `create` returns a result with the status `email_fallback_sent` and no token, and `require`
  throws `LumoAuthApprovalNotDeliveredException`.
  Before: only a body with the status `email_fallback_sent` was read that way. / Now: no change is
  needed in code that handles `LumoAuthApprovalNotDeliveredException`.
- **Decisions:** a boolean member of an answer is true only for the JSON boolean `true`. The string
  `"true"` and the number `1` now read as false in every decision record (`allowed`, `active` and the
  entries of `PermissionBulkCheck.results()`). The boolean helpers `agents().isAllowed`,
  `LumoAgent.isAllowed`, `permissions().check`, `checkAny`, `checkAll`, `zanzibar().check` (and
  `isViewer` to `isAdmin`) and `abac().isAllowed` return false for an answer that is not a JSON object
  with `"allowed": true`.
  Before: `{"allowed": "true"}` and `{"allowed": 1}` read as true. / Now: they read as false. LumoAuth
  sends JSON booleans, so no change is needed in code that calls LumoAuth.
- **Spring Boot starter, security:** the starter verifies each access token in the application and
  requires an audience. Before, it asked UserInfo about the token, and UserInfo does not check that
  a token was issued for your API: a token for another API of the organization was accepted. Now the
  starter checks the signature, the issuer, the expiry, the token type `at+jwt` and that `aud` contains
  `lumoauth.audience`. A token for another audience gets 401. There is no default audience and no
  setting that turns the check off. An API without an audience does not start, and the failure report
  names the property. An application that only signs people in needs no audience.
  Before: no audience setting. / Now: set `lumoauth.audience` (or `LUMOAUTH_AUDIENCE`) to the Resource
  URI of your API, and have each client send that value as `resource` when it asks for a token.
- **Spring Boot starter:** the UserInfo introspector is removed. `LumoAuthTokenIntrospector` verifies
  the token locally, and its constructor takes a `LumoAuthAccessTokens` and the required scopes. An
  opaque token is refused.
  Before: `new LumoAuthTokenIntrospector(lumo, settings)`. / Now: inject the `OpaqueTokenIntrospector`
  bean, or call `LumoAuthAccessTokens.configure(http)` in your own filter chain.
- **Spring Boot starter:** the principal of a request with an access token comes from the token's verified
  claims. Its attributes are the claims of the token, not the UserInfo answer, and it has an authority
  `SCOPE_<scope>` for each scope. Roles and capabilities become authorities when the token carries the
  `roles` and `capabilities` claims. The principal's class is `DefaultOAuth2AuthenticatedPrincipal`.
  Before: `principal.getAttribute("email")` read the UserInfo answer. / Now: read a claim that the
  access token carries, or load the profile in your own code.
- **Spring Boot starter:** for a caller with an access token for your API, the `@lumo` checks and
  `@RequirePermission` run with the application's API key and name the caller as the subject.
  LumoAuth's own API does not accept a token that was issued for another API. An ABAC check for
  such a caller is denied. A token that also names LumoAuth's API in `aud` is still used for the checks.
  Before: the checks ran under the caller's token and needed no API key. / Now: set `lumoauth.api-key`
  to a key with the `authz:check` scope.
- **Spring Boot starter:** a check that got no decision from LumoAuth answers 503 or 502. The caller of
  `@RequirePermission`, an `@lumo` check or `hasPermission` gets 503 `temporarily_unavailable` when LumoAuth
  could not answer, and 502 `server_error` when LumoAuth refused the application's API key or request, or when
  its answer could not be read. The starter throws `LumoAuthNoDecisionException`, and the
  `LumoAuthNoDecisionHandler` bean writes the answer. A `@RequirePermission` that names no permission denies.
  Before: an outage was a 500, a refused API key was a 403, and an empty `@RequirePermission` passed. / Now:
  expect 503 and 502, and name at least one permission.
- **Spring Boot starter:** `lumoauth.security.permissions-as-authorities` adds authorities only for a
  token that also names LumoAuth's API in `aud`. For another token, and when the listing fails, the
  principal gets no `PERMISSION_` authorities and the reason is logged.
  Before: a failed listing failed the request. / Now: check permissions with `@lumo.can` or `@RequirePermission`.
- **Spring Boot starter:** a request with a token that is not accepted gets 401 with
  `WWW-Authenticate: Bearer error="invalid_token"` and the JSON body `{"error":"invalid_token"}`. A
  DPoP-bound token gets the `DPoP` scheme. The answer no longer carries an error description.
  Before: the answer came from Spring Security's resource-server filter. / Now: read the reason in the
  application's log (`io.lumoauth.spring` at `DEBUG`).
- **DPoP:** `InMemoryDpopReplayCache` holds at most 100,000 values that have not expired. A full cache
  refuses a new proof and never forgets a value early.
  Before: the cache had no bound. / Now: pass a larger bound to the constructor, or share a
  `DpopReplayCache` of your own, when one process sees more proofs than that within five minutes.
- **Agent client:** `LumoAgent.builder().build()` no longer throws when it finds no client secret and no
  private key. It loads the enrollment that `LumoAgent.enroll` stored on the machine. With no stored
  enrollment, the first call that needs a token throws `LumoAuthConfigException`, and the message names
  the values that were looked for. A client secret without a client ID still throws in `build()`.
  Before: a missing credential failed in `build()`. / Now: call `agent.authenticate()` at start-up to
  fail early.
- **Environment names:** the agent client reads `LUMOAUTH_AGENT_CLIENT_ID`, `LUMOAUTH_AGENT_CLIENT_SECRET`,
  `LUMOAUTH_AGENT_PRIVATE_KEY` and `LUMOAUTH_AGENT_KEY_ID`. The earlier names `AGENT_CLIENT_ID`,
  `AGENT_CLIENT_SECRET`, `AGENT_PRIVATE_KEY` and `AGENT_KEY_ID` are read when the new name is unset or
  empty, so a deployment keeps working. The constants `LumoAgent.ENV_CLIENT_ID`, `ENV_CLIENT_SECRET`,
  `ENV_PRIVATE_KEY` and `ENV_KEY_ID` now hold the new names.
  Before: `AGENT_CLIENT_ID=...`. / Now: `LUMOAUTH_AGENT_CLIENT_ID=...`; code that reads the variable
  through one of the four constants reads the new name.
- **Trace context:** `agents().ask(action, context, traceparent)` no longer throws
  `LumoAuthValidationException` for a `traceparent` that is not valid. The SDK does not send the value
  and takes the next source.
  Before: an invalid value was an exception. / Now: check the value with `TraceContext.isValid(value)`
  when your code depends on it.
- **Records:** `HttpTransport.Config` has a twelfth component (`traceparentProvider`), `CreateTaskRequest`
  a fourth (`parentTaskId`) and `JitTask` a fifth (`parentTaskId`). The earlier constructors remain. Code
  that matches these records by pattern needs the new component.
  Before: `new JitTask(id, session, expiresAt, raw)` was the canonical constructor. / Now: it still
  compiles; the canonical one is `new JitTask(id, session, expiresAt, parentTaskId, raw)`.
- **Records:** `ApprovalRequest` has the new components `authorizationDetails` and `expiresIn`, and
  `ApprovalResult` has six new components. The earlier constructors remain.
  Before: `ApprovalRequest` had five components and `ApprovalResult` nine. / Now: code that matches
  these records by pattern names the new components; code that calls the constructors or the accessors
  is unchanged.
- **Security: where a request goes.** A request address must be a path that starts with one `/` or a
  full `http(s)` URL. Any other value throws `LumoAuthValidationException` before a request, also a path
  that starts with `//` and an address with a backslash or a control character. The client sends
  its API key, its access token and the headers that you set on it only to the origin of its base URL or
  custom domain. A request that holds a credential or a body follows a redirect only on the same origin,
  also with an HTTP client of yours that follows redirects. This applies to `request`, `requestNode`,
  `requestMap` and `requestRaw` of `LumoAuth` and `LumoAgent`, and to the JIT and delegation helpers.
  Before: `lumo.requestRaw("GET", "admin/users", null)` was joined with the base URL, and a full URL of
  another host got the client's credential. / Now: write `"/admin/users"`; for another server, pass the
  token of that server yourself, for example with `JitContext.call(token, method, url, body)`.
- **Agent client:** a client secret and a private key together still throw `LumoAuthConfigException`,
  with a new message that also names the API key.
  Before: the message said "pass clientSecret or privateKey, not both". / Now: do not match the text of
  this message.
- **Spring Boot starter:** a `@RequirePermission` declaration that names no permission denies the call
  and logs a warning. `@lumo.satisfies` with an empty list returns false.
  Before: `@RequirePermission({})` let every call pass. / Now: name at least one permission, or remove
  the annotation from a method that needs no check.
- **Approvals: `require` redeems one use before it returns.** After the status `approved`, `require`
  calls `approvals().redeem` once, and it returns the result with `redemption()`. It sends the digest of
  the call for a request with `call(...)`, else the amount and the currency of the request's facts, else
  no member. A refused or failed redemption throws as `redeem` does, and the action does not run.
  `requestAndWait` never redeems.
  Before: `require` returned after the status `approved`, made no further request, and the approval
  stayed unused. / Now: the approval's use is spent when `require` returns, and a refused use throws
  `LumoAuthApiException`. Build the request with `.redeem(false)` for an approval with more than one
  use and for an action that runs in another process, and call `approvals().redeem` right before each run.
- **DPoP: the default window of a proof is 60 seconds.** `AccessTokenVerifier` and `DpopProofVerifier`
  accept a proof whose `iat` is at most 60 seconds old and at most 60 seconds ahead.
  `dpopProofMaxAge(Duration)` allows up to 300 seconds, and a longer time throws `LumoAuthConfigException`
  when the verifier is built. A `jti` must have 16 to 512 characters. `DpopProofVerifier.IAT_PAST_SECONDS`
  is 60 and `JTI_TTL_SECONDS` is 120; `IAT_PAST_SECONDS_LIMIT` (300) is new. A proof whose `jwk` holds
  any private member is refused, and a refusal no longer repeats the proof's algorithm.
  Before: the verifier accepted a proof that was up to 300 seconds old, and it remembered a `jti` for
  300 seconds. / Now: a proof older than 60 seconds is refused; set
  `dpopProofMaxAge(Duration.ofSeconds(300))` for the earlier window.
- **Security, JIT permissions:** `callWithEscalation` requests a permission that an API asks for only
  within limits that you set. The URL must use `https` (or a loopback host), and the call follows no redirect.
  The default justification names the API's origin.
  Before: every permission that the API named was requested. / Now: pass
  `RequestOptions.DEFAULTS.allowedDetails(...)` or `.allowDetails(...)`. Without one of them, a 403 with a
  challenge throws `LumoAuthPermissionDeniedException`.
- **Security, JIT permissions:** `callWithEscalation` sends the agent's token to LumoAuth, and to the origins that
  you list. Another origin throws `LumoAuthValidationException`, and nothing is sent. The record `RequestOptions`
  has a new last component, `allowedOrigins`.
  Before: the token went to every `https` URL. / Now: add
  `RequestOptions.allowedOrigins("https://files.acme.com")` to the call.
- **Security, delegation:** `DelegationChain.request` and `requestRaw` send the delegated token only to
  LumoAuth's address.
  Before: a full URL of another origin got the token. / Now: it throws `LumoAuthValidationException`; use
  `exchangeForResource` to get a token for another API, and send that token yourself.
- **Security, checks:** `CheckOptions` refuses a user or agent ID that is null or blank.
  Before: the check ran about the caller's own credential. / Now: it throws `LumoAuthValidationException`;
  use `CheckOptions.NONE` or `withContext(...)` for a check about the caller.
- **Security, credentials:** an API key or an access token that is set but blank throws
  `LumoAuthConfigException`, and `auth().userinfo(token)` throws `LumoAuthValidationException` for a null or
  blank token. A request fails when a `TokenProvider` returns a blank token. `null` still means that the
  client uses its API key. A credential with a control character or a character outside ASCII is refused
  too, and no message shows it.
  Before: a blank value fell back to another credential. / Now: return `null` from a `TokenProvider` when
  there is no user token, call `userinfo()` without an argument for the client's own token, and trim a
  value that you read from a file.
- **Security, AAuth:** `verifyProofOfPossession` accepts a signature once and for at most 300 seconds, and
  requires that it covers the whole request with `Content-Digest`.
  Before: a signature had no maximum age. / Now: verify each request once. With several replicas, pass a
  shared `DpopReplayCache` to the new overload.
- **Security, tokens:** `AccessTokenVerifier` refuses a token whose `cnf` claim has no `jkt`.
  Before: it was accepted as a bearer token. / Now: use DPoP for tokens that are bound to a key.
- **Security, keys:** an RSA key must have 2048 to 8192 bits, for access tokens, DPoP proofs and AAuth.
  Before: other sizes were accepted. / Now: replace a key outside these sizes.
- **Security, paths:** an ID that is exactly `.` or `..` throws `LumoAuthValidationException` before a request.
  Before: the request went to another path. / Now: no change is needed for IDs from LumoAuth.
- **Security, JIT tokens:** `JitToken.covers` throws `LumoAuthValidationException` for a required entry with
  a malformed member, for example `actions` that is not a list of strings.
  Before: the member was ignored. / Now: write `"actions", List.of("transfer")`.
- **Answers:** an answer over 32 MiB, and a key set or metadata document over 1 MiB, is refused. The
  timeout covers the whole answer and not only its headers.
  Before: there was no limit. / Now: set a longer `timeout(...)` for large downloads.

### Added

- **New: bind an approval to one call.** `ApprovalRequest.builder(...).call(name, arguments)` sends the
  digest of the call as `authorization_details.call_sha256`, so the approval is redeemable for that call
  only. The name has 1 to 128 characters. The caller's `authorizationDetails` object is never changed,
  and another `call_sha256` in it throws `LumoAuthValidationException` before any request.
  `ApprovalRequest.Builder.redeem(boolean)`, `ApprovalRequest.callSha256()`,
  `ApprovalResult.redemption()`, `redeemed()` and `withRedemption(...)` are new.
- **New:** `CallDigest.of(name, arguments)` returns the digest of one exact call: the lower-case hex
  SHA-256 of the RFC 8785 form of `{"arguments": A, "name": N}`, as LumoAuth computes it.
  `CallDigest.canonical(name, arguments)` returns the text that is hashed, and `CallDigest.isDigest(value)`
  tests a value. A value without one JSON form (NaN, an infinite number, a key that is not a string, a
  cycle) throws `LumoAuthValidationException`, and the message never shows the arguments. Numbers are
  written as ECMAScript writes them, on every Java version.
- **New:** `jit().redeem(JitRedemptionRequest)` records one use of a just-in-time grant and returns a
  `JitRedemption` only when LumoAuth counted the use. `JitRedemptionRequest.withToken(jitToken)` presents
  the JIT token as the only credential of the request, with no credential of the client and no DPoP
  proof. `JitRedemptionRequest.forGrant(grantId)` uses the agent client's own credential, also an API
  key. `call(name, arguments)`, `callSha256(digest)` and `amount(value, currency)` state the action. The
  request is sent once and never repeated.
- **New:** `LumoAuthLimitExceededException` (429 with the body code `limit_exceeded`; `limit()`,
  `retryAfter()`) and `LumoAuthTooManyPendingApprovalsException` (429 with the body code
  `too_many_pending_approvals`; `scope()`, `maxPending()`, `pending()`). Both extend
  `LumoAuthRateLimitException`, carry the server's `error_description` as the message, and are mapped by
  the body code on every endpoint. `retryAfter()` is the body's `retry_after`, else the `Retry-After`
  header. `ErrorCodes.LIMIT_EXCEEDED` and `ErrorCodes.TOO_MANY_PENDING_APPROVALS` are new.
- **New:** `require` and `requestAndWait` take a third argument, a `Consumer<ApprovalResult>` that gets
  the created request before the wait starts, for example to show `approvalUrl()`.
- **New:** `AgentAskResult.actionId()` returns the `action_id` of an Ask decision, for
  `ToolCallReceipt.actionId(...)`.
- **New (Spring Boot starter):** `lumoauth.security.resource-metadata-url` is the address of your API's
  protected resource metadata (RFC 9728). Every 401 of the access token filter then carries
  `resource_metadata="<address>"` in `WWW-Authenticate`. The address must be an absolute `https` URL
  (`http` for a loopback host); another value stops the start.

- **New:** `approvals().requestAndWait(ApprovalRequest[, WaitOptions])` creates an approval, waits, and
  returns the outcome as a value: `approved`, `denied`, `expired`, or `pending` when the wait ended first.
  Check `approved()` before you act. It throws as `require` does when there is no outcome to return, and
  it throws `LumoAuthValidationException` for a status that this SDK version does not know.
  `ApprovalResult.expired()` is new.
- **New: enroll an agent with a code.** `LumoAgent.enroll(EnrollOptions.capabilities("invoices:read"))`
  gives an agent its identity with no secret in an environment file. The machine creates a P-256 key
  pair, shows a link, a code and the key's fingerprint, and a signed-in person approves on the portal
  page. The SDK stores the enrollment under `~/.lumoauth/agents/` (directories with mode 0700, files with
  mode 0600) and returns the agent. Later runs load the stored enrollment and make no request, and
  `LumoAgent.builder().build()` loads it too. The agent signs each token request with the stored key and
  sends a DPoP proof with a key that it creates in memory. New: `EnrollOptions`, the builder options
  `profile` and `home`, `agent.enrollment()`, `agents().startEnrollment` and `agents().pollEnrollment`,
  and the environment names `LUMOAUTH_AGENT_PROFILE` and `LUMOAUTH_HOME`. The SDK refuses a key file that
  the group or others can read.
- **New: a `traceparent` header on every request.** Each request to LumoAuth carries a W3C trace context,
  so that the audit entries of the request carry the trace ID of your work. The value comes from the
  call's `traceparent` argument, else from `traceparentProvider(...)` on the builder, else from the
  current span of the OpenTelemetry API when your application has it, else from a trace that the SDK
  starts. One SDK call uses one trace ID for all of its requests. New: `TraceContext.newTraceparent()`,
  `TraceContext.traceIdOf(value)` and `TraceContext.isValid(value)`. `io.opentelemetry:opentelemetry-api`
  is an optional dependency: the SDK works without it.
- **New: tool-call receipts.** `agent.reportToolCalls(...)` and `agents().reportToolCalls(...)` send
  `ToolCallReceipt` objects, 50 for each request. A receipt holds no arguments and no results;
  `ToolCallReceipt.argumentsSha256(arguments)` gives the digest that every LumoAuth SDK computes.
- **New: usage tracking, off by default.** With `LumoAgent.builder().reportUsage(true)` or
  `LUMOAUTH_REPORT_USAGE=1`, `agent.trackUsage(...)` adds model usage up and the agent reports the total.
  `agent.flushUsage()` reports at once, and `UsageTracker.tokensFrom(answer)` reads the token count of a
  model answer. Without the switch, an agent reports nothing about model usage.
- **New: a user's authorization for an agent (CIBA).** `agent.requireUserAuthorization(request)` asks a
  named user while the user is somewhere else, waits, and returns the JIT token for what was approved.
  `startUserAuthorization` and `pollUserAuthorization` are the two steps.
- **New: transaction tokens.** `auth().requestTransactionToken(...)` and `agent.requestTransactionToken(...)`
  exchange the token of an incoming request, and `TransactionTokenVerifier.verify(token)` checks the
  result in an internal service. Constants: `AuthResource.TRANSACTION_TOKEN_TYPE` and
  `TRANSACTION_TOKEN_TYP`.
- **New: identity assertions (ID-JAG).** `auth().requestIdentityAssertion(...)` exchanges a user's ID
  token for an assertion that names another application's authorization server, and
  `auth().redeemIdentityAssertion(...)` presents an assertion and returns an access token. Constants:
  `AuthResource.IDENTITY_ASSERTION_TOKEN_TYPE` and `IDENTITY_ASSERTION_TYP`. Both calls, and
  `requestTransactionToken`, use the client ID and secret of the `LumoAuth` client when the request names
  no client authentication.
- **New: sub-tasks.** `CreateTaskRequest.parentTaskId(id)` and `JitContext.createSubTask(parentTaskId, request)`
  open a JIT task as a part of another task, and `JitTask.parentTaskId()` returns the link.
- **New (Spring Boot starter):** `lumoauth.agent.private-key`, `lumoauth.agent.key-id`,
  `lumoauth.agent.profile` and `lumoauth.agent.report-usage`. With `lumoauth.agent.profile` alone, the
  `LumoAgent` bean loads the stored enrollment.
- **Fixed: `oauth2ResourceServer(o -> o.opaqueToken(...))` with the starter's introspector.** The attributes
  `exp` and `iat` of its principal are `Instant` values, as Spring Security expects. With numbers, Spring Security
  failed every request with a valid token.
- **New:** `LumoAuthApiException.retryAfter()` holds the `Retry-After` of a 429 or 5xx answer.
- **Environment names:** the clients read the earlier names `LUMO_ORG_ID`, `LUMO_CLIENT_ID` and
  `LUMO_CLIENT_SECRET` when `LUMOAUTH_ORG_ID`, `LUMOAUTH_CLIENT_ID` and `LUMOAUTH_CLIENT_SECRET` are
  unset or empty. When a standard name and an earlier name hold different values, the standard name
  is used, and the logger `io.lumoauth.env` writes one warning with the two names and never a value.
- **New: approval by the agent's owner.** `ApprovalRequest.builder(taskId, reason)` names no user, and
  LumoAuth asks the owner of the agent. `onBehalfOf(user)` on the builder names another user. An empty
  user name is still a `LumoAuthValidationException`.
- **New: the facts of an action, and `approvals().redeem`.** `authorizationDetails(Map)` and
  `expiresIn(seconds)` on the approval builder state the action as facts and set the time to answer.
  `approvals().redeem(token[, ApprovalRedemptionRequest])` records one use of an approved request right
  before the action. It returns an `ApprovalRedemption` only when LumoAuth recorded the use, it throws
  for every other answer, and the SDK never repeats the request. `ApprovalResult` has the new members
  `delivery`, `approvalUrl`, `maxUses`, `usesRemaining`, `redeemableUntil` and `authorizationDetails`.
- **New: agents with an API key.** `LumoAgent.builder().apiKey(key)`, `LUMOAUTH_AGENT_API_KEY` and
  `lumoauth.agent.api-key` configure an agent with the API key identity type. The key is the credential
  of every request to LumoAuth: the agent requests no token and sends no DPoP proof. The key goes only to
  LumoAuth and is never a subject token or an actor token. No call returns the key: `accessToken()`,
  `authenticate()` and `clientAuthentication()` throw `LumoAuthConfigException` for such an agent,
  `tokenType()` is null, and `usesApiKey()` is true. A call that needs the agent's OAuth access token
  throws `LumoAuthConfigException` before any request (`mcpToken`, token exchange, `requestWorkloadGrant`,
  `requestTransactionToken`, a `DelegationChain` exchange, and `delegateOnBehalfOf` and
  `callWithEscalation` of a `JitContext`). A key is `agk_` followed by printable characters without a
  space, and the message for another value never shows it. Ask, capabilities, budget, approvals,
  receipts, usage reports, the JIT task and request routes, `jit().redeem` with a grant ID and the user
  authorization calls work with the key.
- **Tool-call receipts** have the members `actionId`, `taskId` and `traceparent`. The SDK checks the form
  of these three, of `auditId` and of `errorCode` before it sends a request.
- **New (Spring Boot starter):** `LumoAuthAccessTokens` accepts LumoAuth access tokens on your routes.
  The starter's filter chains use it, and `tokens.configure(http)` adds it to your own chain. It
  verifies DPoP-bound tokens (the `DPoP` scheme, a proof for the request that is at most 60 seconds
  old, each proof once), answers 401, 403 `insufficient_scope` and 503 `temporarily_unavailable`, and
  keeps the authentication for the request only. New properties: `lumoauth.audience`,
  `lumoauth.security.required-scopes`, `lumoauth.security.require-dpop` and
  `lumoauth.security.public-origin`. New auto-configuration `LumoAuthResourceServerAutoConfiguration`
  with a default `SecurityFilterChain` for an API, and a failure analyzer that turns a missing
  audience into Spring Boot's short failure report.
- **New:** `AccessTokenVerifier.builder(...).dpopProofMaxAge(Duration)` sets the age that a DPoP proof
  may have: 60 seconds by default and 300 at most. `InMemoryDpopReplayCache(Clock, int maxEntries)` sets
  the bound of the cache.

### Changed

- **MCP tool authorization:** `mcp().authorizeTool` and `agents().authorizeMcpTool` count the limit of 80
  for a tool name in bytes of UTF-8, as LumoAuth does, and apply the same limit to the server ID.
  Before: the SDK counted 80 characters for the tool name, so a name of 41 to 80 characters with
  two-byte letters left the SDK and LumoAuth refused it with 400. / Now: such a name throws
  `LumoAuthValidationException` before a request. The SDK never shortens a name. The name of an approval's
  `call` (128) and the tool of a receipt (200) are counted in characters.
- **MCP tool authorization:** a tool name or a server ID with a control character (U+0000 to U+001F and
  U+007F to U+009F, for example a line feed, a tab or DEL) throws `LumoAuthValidationException` before a
  request, and the message does not repeat the value. A space is allowed.
  Before: the SDK sent such a name to LumoAuth. / Now: the SDK refuses it, as LumoAuth does.
- **Security, key sets:** the verifiers keep an issuer's keys for 10 minutes and not for an hour. When a
  refresh fails, they use the keys until one hour after the last successful fetch. A failed fetch is not
  repeated for 30 seconds, and concurrent requests share one fetch.
- **Security, local development:** `skipCertValidation(true)` applies only to that client's connections. It
  no longer turns off the host name check for the whole process.
- **Security, errors:** the message of a network error names the route and not the values in it.
- **Generated client:** the HTTP client in `apiClientConfig()` follows no redirect. The README shows the
  same setting for OkHttp.
- **Sign-out:** `AuthorizationCodeFlow.revoke` authenticates as the flow does, also with a private key. A
  failed revocation is logged as a warning by `io.lumoauth.web`.
- **Delegation:** a token exchange that ends after the session got another user's token is not kept.
- **Security (Spring Boot starter):** `@RequirePermission` and `@RequirePoppySession` also apply when the bean
  is reached through an interface proxy. A guarded method whose annotation cannot be read is denied.
- **Security (Spring Boot starter):** with `lumoauth.login.response-mode: jwt`, an unsigned response is
  refused under every spelling of the callback address.
- **Security (Spring Boot starter):** a caller without a name is not authenticated for a check. Before, the
  check could run about the application.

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
