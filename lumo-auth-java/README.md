# lumo-auth-java

The core module of the LumoAuth Java SDK: `io.lumoauth:lumo-auth-java`. It needs Java 17 or newer and depends only on the JDK and Jackson.

Use it to check permissions, relationships and attribute-based policies, to sign users in, and to give AI agents their own identity. Your API can also use it to verify the requests that personal agents send. The [repository README](../README.md) covers every feature in detail.

## Install

The artifact is on Maven Central. Add the dependency:

```xml
<dependency>
  <groupId>io.lumoauth</groupId>
  <artifactId>lumo-auth-java</artifactId>
  <version>[0,)</version>
</dependency>
```

The range resolves the latest release. In Gradle, use `implementation("io.lumoauth:lumo-auth-java:latest.release")`. For reproducible builds, replace the range with the version that your build resolved; `mvn dependency:list` prints it. [Maven Central](https://central.sonatype.com/artifact/io.lumoauth/lumo-auth-java/versions) lists every version.

## Quick start

```java
LumoAuth lumo = LumoAuth.builder()
    .apiKey(System.getenv("LUMOAUTH_API_KEY"))
    .orgId("acme-corp")
    .build();

boolean ok = lumo.permissions().check("document.edit");
```

With an API key, `check` answers for the owner of the key. To ask about a user, pass `CheckOptions.forUser(userId)`; the key then needs the `authz:check` scope.

`LumoAuth.fromEnvironment()` reads `LUMOAUTH_URL`, `LUMOAUTH_ORG_ID` and `LUMOAUTH_API_KEY` instead. See [Configuration](../README.md#configuration) for every option.

An organization with its own domain sets `.customDomain("auth.acme.com")`, or `LUMOAUTH_CUSTOM_DOMAIN`, in place of the URL and the organization ID. No path then has an `/orgs/...` segment, and the OAuth and OpenID Connect issuer is the bare domain. The AAuth issuer keeps the platform form: `AAuthClient.issuer()` and `JwksCache.forCustomDomain(...)` read it from the AAuth issuer metadata document. See [Use a custom domain](../README.md#use-a-custom-domain).

## Entry points

| Class | What it is for |
|---|---|
| `io.lumoauth.LumoAuth` | The client. Its namespaces are `permissions()`, `zanzibar()`, `abac()`, `auth()`, `agents()`, `approvals()`, `jit()`, `delegation()`, `mcp()` and `poppy()`. |
| `io.lumoauth.LumoAgent` | An AI agent that signs in with client credentials and refreshes its own token |
| `io.lumoauth.JitContext` | A Just-in-Time task that revokes its tokens when you close it |
| `io.lumoauth.DelegationChain` | An agent that acts on behalf of a user through token exchange |
| `io.lumoauth.aauth.AAuthClient` | An agent that signs its requests with its own key (AAuth) |
| `io.lumoauth.aauth.AAuthVerifier`, `JwksCache` | Verification of AAuth tokens on a resource server |
| `io.lumoauth.web.AuthorizationCodeFlow` | Sign-in with the authorization code flow and PKCE, for any web framework |
| `io.lumoauth.errors.*` | The exception classes (see [Errors](../README.md#errors)) |

## Verify requests from personal agents

A personal agent sends a `Poppy-Session` header to your API (Personal Agent Protocol). `lumo.poppy().verifyRequest` asks LumoAuth who such a request is from.

The calls authenticate with the client ID and client secret of a confidential application of your organization. The application's allowed scopes must include `poppy:verify`.

```java
LumoAuth lumo = LumoAuth.builder()
    .orgId("acme-corp")
    .clientId(System.getenv("LUMOAUTH_CLIENT_ID"))
    .clientSecret(System.getenv("LUMOAUTH_CLIENT_SECRET"))
    .build();

// publicOrigin comes from your configuration, never from the Host header.
PoppyVerification who = lumo.poppy().verifyRequest(
    PoppyRequest.of(method, publicOrigin + rawPath, headers),
    PoppyVerifyOptions.of("orders:read"));

if (!who.active()) {
    PoppyRelayResponse refusal = who.response();
    // Answer the personal agent with refusal.status(), every header of refusal.headers(),
    // and refusal.bodyJson() as application/json when refusal.hasBody(). Change nothing.
    return;
}
loadOrders(who.account().sub());          // who.clientId(), who.userId(), who.session().id()
```

- A refusal is a result, not an exception. Relay its `response()` unchanged.
- An exception is about your own service, for example a missing `poppy:verify` scope. Never relay it: answer the personal agent with a 5xx status.
- `getSessionStatus(personalAgent, sid)` returns the state of a Session, and `endSession(personalAgent, sid)` ends one.

The guide [Verify requests from personal agents](../README.md#verify-requests-from-personal-agents) has complete examples. The endpoints are described in [Session verification](https://docs.lumoauth.dev/agents/personal-agent-protocol-verify).

## Generated routes

`src/main/java/io/lumoauth/Routes.java` is generated from `sdk-contract/routes.json`. Do not edit it by hand. Regenerate it with this command:

```bash
python3 ../../sdk-contract/scripts/gen-java-routes.py
```
