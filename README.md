<div align="center">

# LumoAuth Java SDK

**Authorization, agent identity and sign-in for Java services, Spring Boot apps and AI agents.**

[![lumo-auth-java on Maven Central](https://img.shields.io/maven-central/v/io.lumoauth/lumo-auth-java.svg?label=lumo-auth-java)](https://central.sonatype.com/artifact/io.lumoauth/lumo-auth-java)
[![lumo-auth-spring-boot-starter on Maven Central](https://img.shields.io/maven-central/v/io.lumoauth/lumo-auth-spring-boot-starter.svg?label=spring-boot-starter)](https://central.sonatype.com/artifact/io.lumoauth/lumo-auth-spring-boot-starter)
[![CI](https://github.com/lumoauth/sdk-java/actions/workflows/ci.yml/badge.svg)](https://github.com/lumoauth/sdk-java/actions/workflows/ci.yml)
[![Java 17+](https://img.shields.io/badge/java-17%2B-blue.svg)](#versioning-and-compatibility)
[![Spring Boot 4](https://img.shields.io/badge/spring%20boot-4.x-6DB33F.svg)](#spring-boot-starter)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)

</div>

---

[LumoAuth](https://lumoauth.dev) answers one question for your code: is this person or this AI agent allowed to do this? This SDK lets a Java program ask that question and act on the answer.

You can use it to:

- check roles and permissions (RBAC), relationships (Zanzibar-style ReBAC) and attribute-based policies (ABAC);
- sign users in with OAuth 2.1 and OpenID Connect;
- give an AI agent its own identity, with capabilities, a budget, human approvals and Just-in-Time permissions;
- let an agent act on behalf of a user through token exchange (RFC 8693);
- verify the requests that personal agents send to your API (Personal Agent Protocol);
- sign agent requests and verify agent tokens with AAuth (RFC 9421 HTTP message signatures).

The SDK is plain Java 17. It uses builders, records, `Optional`, `Duration`, unchecked exceptions and `java.net.http`. Its only runtime dependency is Jackson. A Spring Boot starter turns the SDK into beans and connects it to Spring Security.

```java
LumoAuth lumo = LumoAuth.fromEnvironment();           // reads LUMOAUTH_URL, LUMOAUTH_ORG_ID, LUMOAUTH_API_KEY

if (lumo.permissions().check("invoice.approve")) {
    approve(invoice);
}
```

## Contents

- [Requirements](#requirements)
- [Install](#install)
- [Quick start](#quick-start)
- [Core concepts](#core-concepts)
  - [Use a custom domain](#use-a-custom-domain)
- [Configuration](#configuration)
- [Guides](#guides)
  - [Check permissions](#check-permissions)
  - [List a user's permissions](#list-a-users-permissions)
  - [Check relationships (Zanzibar)](#check-relationships-zanzibar)
  - [Check attribute-based policies (ABAC)](#check-attribute-based-policies-abac)
  - [Sign users in without Spring](#sign-in-without-spring)
  - [Work with tokens directly](#work-with-tokens-directly)
  - [Sign in on a device without a browser](#sign-in-on-a-device-without-a-browser)
  - [Ask a person on another device (CIBA)](#ask-a-person-on-another-device-ciba)
  - [Push and sign authorization requests (PAR, JAR, JARM)](#push-and-sign-authorization-requests-par-jar-jarm)
  - [Ask for a specific permission (authorization details)](#ask-for-a-specific-permission-authorization-details)
  - [Authenticate an application with a key](#authenticate-an-application-with-a-key)
  - [Bind tokens to a key (DPoP)](#bind-tokens-to-a-key-dpop)
  - [Introspect a token](#introspect-a-token)
  - [Register clients dynamically](#register-clients-dynamically)
  - [Verify access tokens on your API](#verify-access-tokens-on-your-api)
  - [Spring Boot starter](#spring-boot-starter)
  - [Build an AI agent](#build-an-ai-agent)
  - [Ask a human for approval](#ask-a-human-for-approval)
  - [Use Just-in-Time permissions](#use-just-in-time-permissions)
  - [Act on behalf of a user](#act-on-behalf-of-a-user)
  - [Use the Token Vault](#use-the-token-vault)
  - [Attest a workload](#attest-a-workload)
  - [Get a token for an MCP server](#get-a-token-for-an-mcp-server)
  - [Get a token from another authorization server (Workload Authorization Grant)](#get-a-token-from-another-authorization-server-workload-authorization-grant)
  - [Carry a request through internal services (transaction tokens)](#carry-a-request-through-internal-services-transaction-tokens)
  - [Get a token for another application (identity assertion)](#get-a-token-for-another-application-identity-assertion)
  - [Verify requests from personal agents](#verify-requests-from-personal-agents)
  - [Give an agent a cryptographic identity (AAuth)](#aauth-cryptographic-agent-identity)
  - [Verify AAuth tokens on a resource server](#verify-aauth-tokens-on-a-resource-server)
  - [Call any endpoint](#call-any-endpoint)
- [Errors](#errors)
- [API reference](#api-reference)
- [Troubleshooting](#troubleshooting)
- [Versioning and compatibility](#versioning-and-compatibility)
- [Development](#development)
- [License](#license)

## Requirements

| | Version |
|---|---|
| Java | 17 or newer. CI tests on 17 and 21. |
| Spring Boot (starter only) | 4.x. The starter is built against Spring Boot 4.1. |
| Build tool | Maven or Gradle (Groovy or Kotlin DSL) |
| LumoAuth | A LumoAuth organization on `https://app.lumoauth.dev` (US) or `https://eu.app.lumoauth.dev` (EU) |

## Install

The project has two modules. Both are on Maven Central in the group `io.lumoauth`. The snippets below resolve the latest version. [Maven Central](https://central.sonatype.com/artifact/io.lumoauth/lumo-auth-java/versions) lists every version, and the [`release-notes`](release-notes) folder describes each one.

| Module | Coordinates | Use it when |
|---|---|---|
| [`lumo-auth-java`](lumo-auth-java) | `io.lumoauth:lumo-auth-java` | You write any Java 17+ code: a service, a CLI, an agent, a Quarkus or Micronaut app, or a plain `main()`. It depends only on the JDK and Jackson. The MCP Java SDK is an optional dependency, for `LumoAuthMcpTransport` only. |
| [`lumo-auth-spring-boot-starter`](lumo-auth-spring-boot-starter) | `io.lumoauth:lumo-auth-spring-boot-starter` | You build a Spring Boot 4 app. It brings in `lumo-auth-java`. |

Add the dependency.

<table>
<tr><th>Maven</th><th>Gradle (Kotlin DSL)</th></tr>
<tr>
<td>

```xml
<dependency>
  <groupId>io.lumoauth</groupId>
  <artifactId>lumo-auth-java</artifactId>
  <version>[0,)</version>
</dependency>
```

</td>
<td>

```kotlin
implementation("io.lumoauth:lumo-auth-java:latest.release")
```

</td>
</tr>
<tr>
<td>

```xml
<!-- Spring Boot apps: the starter brings lumo-auth-java with it -->
<dependency>
  <groupId>io.lumoauth</groupId>
  <artifactId>lumo-auth-spring-boot-starter</artifactId>
  <version>[0,)</version>
</dependency>
```

</td>
<td>

```kotlin
implementation("io.lumoauth:lumo-auth-spring-boot-starter:latest.release")
```

</td>
</tr>
</table>

The snippets resolve the latest release each time you build. For reproducible builds, replace `[0,)` or `latest.release` with the version that your build resolved. `mvn dependency:list` and `gradle dependencies` print it.


## Quick start

### A service that checks a permission

Create an API key in the LumoAuth portal and set three environment variables:

```bash
export LUMOAUTH_URL=https://app.lumoauth.dev
export LUMOAUTH_ORG_ID=acme-corp          # your organization's slug
export LUMOAUTH_API_KEY=lmk_...
```

Then check a permission:

```java
import io.lumoauth.LumoAuth;

public class Main {
    public static void main(String[] args) {
        LumoAuth lumo = LumoAuth.fromEnvironment();

        boolean allowed = lumo.permissions().check("document.edit");
        System.out.println(allowed ? "allowed" : "denied");
    }
}
```

With an API key, `check` answers for the user who created the key. To ask about another user, see [Check permissions](#check-permissions).

### An agent that asks before it acts

Set `LUMOAUTH_ORG_ID`. The first run prints a link, a code and a key fingerprint, and waits until you approve the agent in the portal. Later runs load the stored enrollment and ask nothing. No secret goes into an environment file.

```java
LumoAgent agent = LumoAgent.enroll("email:send");   // the capabilities that the agent asks for

agent.requireCapability("email:send");           // throws if the agent does not hold the capability
agent.checkBudget();                             // throws when the agent has used today's budget

if (!agent.isAllowed("email:send", Map.of("to", "cfo@acme.com"))) {
    return;                                      // LumoAuth denied the action and recorded the decision
}

ApprovalResult ok = agent.approvals().require(   // waits until a person approves or denies
    ApprovalRequest.builder("wire-7741", "Wire $4,500 to vendor INV-7741", "ada@acme.com")
        .impact(ApprovalImpact.HIGH)
        .build());

sendWire(ok.token());
```

### A Spring Boot API

```yaml
# application.yml
lumoauth:
  org-id: acme-corp
  api-key: ${LUMOAUTH_API_KEY}
  audience: https://api.acme.com               # the Resource URI of this API; a token for another audience is refused
```

```java
@Service
class InvoiceService {
    @RequirePermission("invoice.approve")        // answers 403 unless the caller holds the permission
    public void approve(String id) { /* ... */ }
}
```

With `spring-boot-starter-oauth2-resource-server` on the classpath, every route of this application needs a LumoAuth access token for `https://api.acme.com`. The [Spring Boot starter](#spring-boot-starter) section shows sign-in, access tokens and the other annotations.

## Core concepts

### Organization and base URL

Each LumoAuth customer has an **organization**. Its slug (for example `acme-corp`) is the `orgId` setting. Most API paths start with `/orgs/{orgId}/api/v1/`, so set the slug once on the client.

The **base URL** is `https://app.lumoauth.dev` by default. Organizations in the EU region use `https://eu.app.lumoauth.dev`.

An organization that serves LumoAuth on its own domain sets neither. See [Use a custom domain](#use-a-custom-domain).

### Use a custom domain

An organization can serve LumoAuth on its own domain, for example `https://auth.acme.com`. Set `customDomain` in place of the base URL and the organization slug:

```java
LumoAuth lumo = LumoAuth.builder()
    .customDomain("auth.acme.com")                    // or "https://auth.acme.com", or LUMOAUTH_CUSTOM_DOMAIN
    .apiKey(System.getenv("LUMOAUTH_API_KEY"))
    .build();

boolean ok = lumo.permissions().check("invoice.approve");   // POST https://auth.acme.com/api/v1/authz/check
String url = lumo.auth().authorizationUrl(                   // https://auth.acme.com/api/v1/oauth/authorize?...
    AuthorizationUrlRequest.builder("lumo_abc123", "https://app.acme.com/callback").build());

lumo.issuer();                                               // https://auth.acme.com
lumo.orgPath("/admin/users");                                // /api/v1/admin/users
```

With a custom domain:

- **Every request goes to the domain.** A custom domain wins over the base URL. The base URL is not used for any request, also when it is set.
- **No path has an `/orgs/...` segment.** `/orgs/acme-corp/api/v1/oauth/token` is `/api/v1/oauth/token`. A route without that segment, such as `/api/v1/authz/check`, keeps its path.
- **The organization ID is not needed.** When you set it too, the SDK never puts it in a path.
- **The OAuth and OpenID Connect issuer is the bare domain,** `https://auth.acme.com`. Access tokens and ID tokens that LumoAuth issues through the domain name it. `lumo.issuer()` returns it. AAuth is the exception: see below.

The value is a host name or an `https://` origin. The SDK accepts `http://` only for `localhost`, `127.0.0.1` and `[::1]`. A value with a path, a query, a fragment or credentials throws `LumoAuthConfigException` when you build the client. With an empty value, no custom domain is set.

The option exists wherever a base URL does:

| Where | Option |
|---|---|
| `LumoAuth.builder()`, `LumoAgent.builder()`, `AAuthClient.builder()` | `.customDomain("auth.acme.com")` |
| Environment | `LUMOAUTH_CUSTOM_DOMAIN` |
| Spring Boot starter | `lumoauth.custom-domain` |

`JitContext`, `DelegationChain` and `AuthorizationCodeFlow` take the domain from the agent or the client that you give them. In the Spring Boot starter, the property reaches every bean: the clients, the verifier for access tokens, the registration for OIDC sign-in and the health indicator.

**AAuth keeps its issuer.** LumoAuth names the AAuth issuer with the platform address on every host: `https://app.lumoauth.dev/orgs/acme-corp/api/v1`. AAuth auth tokens carry that value in `iss`, and an agent addresses it as the audience, also when the organization has a custom domain. With a custom domain:

- An `AAuthClient` sends its requests to the domain and signs the address on the domain, like every other client.
- `client.issuer()` returns the platform form. The client reads it from the organization's AAuth issuer metadata document on the domain, on first use, and keeps it. To skip that request, give the builder the issuer: `.issuer("https://app.lumoauth.dev/orgs/acme-corp/api/v1")`, or `lumoauth.aauth.issuer` in Spring.
- A resource server verifies with `JwksCache.forCustomDomain("auth.acme.com")`. The cache reads the issuer from the same document and the keys from the domain. A token that names the custom domain as its issuer is refused.

```java
AAuthClient client = AAuthClient.builder()
    .agentIdentifier("https://my-agent.example.com")
    .privateKeyPem(System.getenv("LUMOAUTH_AGENT_PRIVATE_KEY"))
    .customDomain("auth.acme.com")
    .build();
client.issuer();                                             // https://app.lumoauth.dev/orgs/acme-corp/api/v1

JwksCache keys = JwksCache.forCustomDomain("auth.acme.com");   // on the resource server
AAuthClaims claims = AAuthVerifier.verifyAuthToken(bearer, keys.verifyOptions("https://api.example.com"));
```

Two more points need care:

- **Paths that you write yourself.** `lumo.request(...)` and its variants take a path. Build it with `lumo.orgPath(...)`, which leaves the segment out on a custom domain. A path that starts with the `/orgs/{orgId}` segment of the client's own organization loses that segment, but only when the client has the organization ID.
- **The generated REST client.** `apiClientConfig()` gives the generated client the custom domain as its base path, but the generated client still builds `/orgs/{orgId}/...` paths. Use the request methods of this SDK on a custom domain.

### Credentials

The SDK sends one credential per request. The credential that you use determines what you may call.

| Credential | How you get it | How the SDK sends it | What it may call |
|---|---|---|---|
| Organization API key (`lmk_…`) | Portal, **API keys** | `X-API-Key` header | The permission check routes, Zanzibar check and expand, the admin API and client registration. Not the ABAC, agent or JIT routes. |
| User access token | Sign-in ([`AuthorizationCodeFlow`](#sign-in-without-spring) or the Spring starter) | `Authorization: Bearer` | Calls about that user. Some calls also need a scope; see [Scopes](#scopes). |
| Agent credential | `LumoAgent` (client credentials), or an agent API key (`agk_…`) passed as a bearer token | `Authorization: Bearer` | The agent, approval, JIT and check routes. The agent's capabilities determine what else it may call. |
| Application credentials | Portal, **Applications**: the client ID and client secret of a confidential application | `Authorization: Basic`, on the `lumo.poppy()` calls only | The Personal Agent Protocol routes. The application's allowed scopes must include `poppy:verify`. |

A builder that receives both an API key and a bearer token sends only the bearer token. The two are never sent together. Calls to the token endpoint send neither: they authenticate with the client ID and secret in the form body. The `lumo.poppy()` calls send neither as well: they authenticate with the client ID and secret in an `Authorization: Basic` header.

### Scopes

A user access token carries scopes. Some calls need a specific scope, and LumoAuth answers 403 without it.

| Call | Scope that a user access token needs |
|---|---|
| `permissions().list()`, `permissions().listSlugs()` | `authz:read` |
| ABAC checks and attribute reads | `abac:read` |
| ABAC attribute writes | `abac:write` |
| `jit().pending()` (people who review JIT requests) | `jit:approve` |
| `agents().register(...)` | `admin:agents:write` |
| Permission checks, Zanzibar check and expand, `agents().ask(...)`, `agents().me()`, `auth().userinfo()` | none |

The blanket `admin` scope satisfies every row. A check about another user (`CheckOptions.forUser(...)`) needs the `authz:check` scope or permission. Agent credentials do not use scopes: the agent's capabilities apply instead.

When a scope is missing, the SDK throws `LumoAuthPermissionDeniedException`. Its `requiredScopes()` method returns the scopes that the server named. Request those scopes when the user signs in.

### How the SDK behaves

- **Records in, records out.** Request parameters are immutable records. Small ones have static factories and "wither" methods (`AbacCheck.of("document", "read").resourceId("doc-1")`). Large ones have builders.
- **No field is lost.** Response records with an open shape implement `RawPayload`. Their `raw()` method returns every field that the server sent, including fields that are newer than the SDK.
- **Unchecked exceptions.** Methods that answer yes or no (`check`, `isAllowed`, `hasCapability`) return a boolean. Methods named `require…` throw when the answer is no.
- **An error is never permission.** A yes/no method returns true only when LumoAuth answers with the JSON boolean `"allowed": true`. An answer of another shape is false. A failed call throws, so the code behind the check does not run.
- **Thread-safe clients.** `LumoAuth`, `LumoAgent` and `AAuthClient` are immutable and thread-safe. Build one per credential and share it.
- **Generated routes.** `Routes.java` is generated from the shared [`sdk-contract`](../sdk-contract). The build checks it against the contract, so the SDK cannot drift from the server's API unnoticed.

## Configuration

### `LumoAuth` options

```java
LumoAuth lumo = LumoAuth.builder()
    .baseUrl("https://app.lumoauth.dev")
    .orgId("acme-corp")
    .apiKey(System.getenv("LUMOAUTH_API_KEY"))
    .timeout(Duration.ofSeconds(10))
    .build();
```

| Builder method | What it sets | Default |
|---|---|---|
| `baseUrl(url)` | The LumoAuth URL | `LUMOAUTH_URL`, else `https://app.lumoauth.dev` |
| `orgId(slug)` | The organization slug | `LUMOAUTH_ORG_ID`; required for org-scoped calls, unless you set a custom domain |
| `customDomain(domain)` | The organization's [custom domain](#use-a-custom-domain), such as `auth.acme.com`. It wins over `baseUrl`. | `LUMOAUTH_CUSTOM_DOMAIN` |
| `apiKey(key)` | An organization API key, sent as `X-API-Key` | `LUMOAUTH_API_KEY` |
| `accessToken(token)` | A fixed bearer token, for example a user's token inside one request | none |
| `tokenProvider(() -> …)` | A function that returns a bearer token for each request. A returned token wins over the API key. Return `null` when there is no user token, and the client uses its API key. An empty or blank token throws `LumoAuthConfigException` before the request. | none |
| `clientId(id)`, `clientSecret(secret)` | The client ID and client secret of a confidential application. Only the [`lumo.poppy()`](#verify-requests-from-personal-agents) calls use them. | `LUMOAUTH_CLIENT_ID`, `LUMOAUTH_CLIENT_SECRET` |
| `timeout(duration)` | The timeout for each request | 30 seconds |
| `httpClient(client)` | Your own `java.net.http.HttpClient`, for proxies, custom TLS or instrumentation | a new client |
| `header(name, value)` | A header that is added to every request | none |
| `userAgent(value)` | The `User-Agent` header | `lumoauth-java/` followed by the SDK's version |
| `skipCertValidation(true)` | Trust any TLS certificate, for this client's connections only. Use it for local development only. | `false` |
| `withoutCredential()` | Build a client without a credential, for calls that need none | a credential is required |

A client needs an API key, a bearer token or a client ID with its client secret. A client that has only the client ID and secret can make the `lumo.poppy()` calls and the calls that need no credential.

`LumoAuth.fromEnvironment()` is the same as `LumoAuth.builder().build()`: every option comes from its environment variable.

### `LumoAgent` options

| Builder method | What it sets | Default |
|---|---|---|
| `clientId(id)`, `clientSecret(secret)` | The agent's OAuth client credentials | `LUMOAUTH_AGENT_CLIENT_ID`, `LUMOAUTH_AGENT_CLIENT_SECRET` |
| `privateKey(signer)`, `privateKeyPem(pem)`, `keyId(kid)` | The key of an agent with the Private key JWT identity type | `LUMOAUTH_AGENT_PRIVATE_KEY`, `LUMOAUTH_AGENT_KEY_ID` |
| `apiKey(key)` | The key of an agent with the API key identity type. The key is the credential of every request to LumoAuth, and no call returns it. | `LUMOAUTH_AGENT_API_KEY` |
| `profile(name)` | The stored enrollment that the agent loads when it gets no secret and no key | `LUMOAUTH_AGENT_PROFILE`, else `default` |
| `home(path)` | The directory of LumoAuth's files on this machine | `LUMOAUTH_HOME`, else `~/.lumoauth` |
| `orgId(slug)` | The organization slug | `LUMOAUTH_ORG_ID` |
| `baseUrl(url)` | The LumoAuth URL | `LUMOAUTH_URL`, else `https://app.lumoauth.dev` |
| `customDomain(domain)` | The organization's [custom domain](#use-a-custom-domain). It wins over `baseUrl`, and `orgId` is then not needed. | `LUMOAUTH_CUSTOM_DOMAIN` |
| `scopes(...)` | The scopes that the agent asks for when it authenticates | the agent's registered defaults |
| `redirectUri(uri)` | The redirect URI that delegation consent uses | none |
| `timeout`, `httpClient`, `skipCertValidation`, `userAgent` | As for `LumoAuth` | as for `LumoAuth` |

### Environment variables

| Variable | Spring property | Meaning | Default |
|---|---|---|---|
| `LUMOAUTH_URL` | `lumoauth.url` | LumoAuth URL | `https://app.lumoauth.dev` |
| `LUMOAUTH_ORG_ID` | `lumoauth.org-id` | Organization slug | required for org-scoped calls, unless a custom domain is set |
| `LUMOAUTH_CUSTOM_DOMAIN` | `lumoauth.custom-domain` | The organization's [custom domain](#use-a-custom-domain) | none |
| `LUMOAUTH_API_KEY` | `lumoauth.api-key` | Organization API key, sent as `X-API-Key` | none |
| `LUMOAUTH_AGENT_CLIENT_ID` | `lumoauth.agent.client-id` | The client ID that the agent sends to the token endpoint. For a registered agent this is the agent id. | none; an enrolled agent needs none |
| `LUMOAUTH_AGENT_CLIENT_SECRET` | `lumoauth.agent.client-secret` | The agent's client secret | none |
| `LUMOAUTH_AGENT_PRIVATE_KEY` | `lumoauth.agent.private-key` | PEM private key of an agent with the Private key JWT identity type | none |
| `LUMOAUTH_AGENT_KEY_ID` | `lumoauth.agent.key-id` | The `kid` of that key | none |
| `LUMOAUTH_AGENT_API_KEY` | `lumoauth.agent.api-key` | The key (`agk_...`) of an agent with the API key identity type. It replaces the client ID and the secret. | none |
| `LUMOAUTH_AGENT_PROFILE` | `lumoauth.agent.profile` | Name of the [stored enrollment](#enroll-an-agent-with-a-code) that the agent loads | `default` |
| `LUMOAUTH_HOME` | none | Directory of LumoAuth's files on this machine, such as stored enrollments | `~/.lumoauth` |
| `LUMOAUTH_REPORT_USAGE` | `lumoauth.agent.report-usage` | `1` or `true`: the agent reports the model usage that you hand to `trackUsage` | off |
| `LUMOAUTH_AUDIENCE` | `lumoauth.audience` | The Resource URI of an API that [accepts access tokens](#protect-an-api-with-access-tokens) | none |
| `LUMOAUTH_CLIENT_ID` | `lumoauth.client-id` | Client ID of a confidential application, for the `lumo.poppy()` calls | required for `lumo.poppy()` |
| `LUMOAUTH_CLIENT_SECRET` | `lumoauth.client-secret` | Client secret of that application | required for `lumo.poppy()` |

Every LumoAuth SDK reads these names, so one `.env` file serves services in several languages. An option that you pass in code wins over the environment.

## Guides

### Check permissions

A permission check asks whether a principal holds a permission, such as `document.edit`. Roles grant permissions, and groups can grant roles.

```java
// The principal behind the credential: the API key's creator, or the user or agent of a bearer token
boolean canEdit = lumo.permissions().check("document.edit");

// Another user, by LumoAuth user id (a UUID). The caller needs the authz:check scope or permission.
boolean bobCanEdit = lumo.permissions().check("document.edit", CheckOptions.forUser(bobId));

// An agent, by agent id
boolean agentCanEdit = lumo.permissions().check("document.edit", CheckOptions.forAgent("agt_c8ed16883d441af8"));

// Several permissions in one round trip
boolean canPublish = lumo.permissions().checkAll(List.of("document.edit", "document.publish"));
boolean canSeeAny  = lumo.permissions().checkAny(List.of("report.view", "report.admin"));
PermissionBulkCheck each = lumo.permissions().checkBulk(List.of("document.edit", "document.delete"));
each.results();                                  // Map<String, Boolean>, one entry per permission

// The full answer for one permission
PermissionCheck detail = lumo.permissions().checkDetailed("document.edit", CheckOptions.forUser(bobId));
detail.allowed(); detail.userId(); detail.context();
```

`CheckOptions.withContext(Map)` passes extra context with the check, and `CheckOptions.forUser(id).context(Map)` combines both.

`forUser` and `forAgent` name the subject that the check is about. The SDK sends it as `"subject": {"type": "user", "id": …}`. The user id is the LumoAuth user id: the `sub` claim of that user's tokens, not your application's own id or an email address. To ask about someone else, the caller needs the `authz:check` scope (an API key can hold it). Without that right, LumoAuth answers 403 `INSUFFICIENT_PERMISSIONS`. An id that is not in your organization gets 404 `SUBJECT_NOT_FOUND`.

### List a user's permissions

`list()` returns every permission that the principal holds. Each entry has a slug, a description and a source.

```java
PermissionList all = lumo.permissions().list();
for (Permission p : all.permissions()) {
    System.out.println(p.slug() + " from " + p.source());
}
List<String> slugs = lumo.permissions().listSlugs();
```

A user access token needs the `authz:read` scope for this call. An organization API key cannot hold that scope, so `list()` with an API key throws `LumoAuthPermissionDeniedException` and `requiredScopes()` returns `["authz:read"]`. Call it with the user's own token.

### Check relationships (Zanzibar)

A relationship check asks whether a subject has a relation to an object. Objects and subjects are written as `type:id`. A subject can also be a set, such as `group:finance#member`.

```java
boolean related = lumo.zanzibar().check("folder:q4", "member", "group:finance#member");
boolean canView = lumo.zanzibar().isViewer("document:readme", "user:bob");   // also isEditor, isOwner, isMember, isAdmin

ZanzibarCheck detail = lumo.zanzibar().checkDetailed("document:readme", "viewer", "user:bob");

// Who has a relation? expand returns the tree of subjects.
ZanzibarUsersetNode tree = lumo.zanzibar().expand("document:readme", "viewer");
List<String> everyone = tree.allSubjects();
```

A check about a subject other than the caller needs the `authz:check` scope or permission.

### Check attribute-based policies (ABAC)

An ABAC check evaluates your policies against attributes of the user, the resource and the request.

```java
AbacDecision decision = lumo.abac().check(
    AbacCheck.of("document", "read", "doc-123")
        .context(Map.of("pep", Map.of("ip", clientIp))));

if (!decision.allowed()) {
    log.info("denied: {} ({})", decision.reason(), decision.matchedPolicies());
}

boolean ok = lumo.abac().isAllowed(AbacCheck.of("document", "read", "doc-123"));
List<AbacDecision> many = lumo.abac().checkBulk(List.of(                      // up to 100 checks
    AbacCheck.of("document", "read", "doc-1"),
    AbacCheck.of("document", "read", "doc-2")),
    Map.of("pep", Map.of("ip", clientIp)));                                      // one environment for all checks
```

The SDK sends an `AbacCheck` context to LumoAuth as the check's `environment`. A bulk check has one environment that applies to every check in the call. Pass it as the second argument of `checkBulk`. The one-argument form sends the context that the checks carry, so every check must carry the same context or none. Otherwise it throws `LumoAuthValidationException`. Each bulk decision keeps the server's `index`, and any error for that item, in `raw()`.

LumoAuth sets four environment keys itself: `ip`, `userAgent`, `requestMethod` and `requestPath`. They describe the request that LumoAuth received from your server. If you send a value under one of those names, LumoAuth keeps it under `pep` instead. To pass the end user's IP address, send it as `pep.ip` and write your policies against `pep.ip`.

Read and set attributes:

```java
Map<String, Object> mine = lumo.abac().myAttributes();                       // { user_id, attributes }
Object department = ((Map<?, ?>) mine.get("attributes")).get("department");
lumo.abac().setUserAttribute("user_42", "department", "finance");
lumo.abac().setResourceAttribute("document", "doc-123", "classification", "internal");
Map<String, Object> docAttrs = lumo.abac().resourceAttributes("document", "doc-123"); // { resourceType, resourceId, attributes }
List<AbacAttributeDefinition> defs = lumo.abac().attributeDefinitions(AttributeType.USER);
```

The ABAC calls need a user access token or an agent credential. They do not accept an organization API key. A user access token needs `abac:read` for checks and reads, and `abac:write` to set attributes. Setting attributes also requires the `abac.manage` permission.

<a id="sign-in-without-spring"></a>
### Sign users in without Spring

`AuthorizationCodeFlow` runs the OAuth authorization code flow with PKCE. It works with any web framework. Store the `PendingLogin` in the session between the two steps, and store the `SignedIn` value after the user returns.

```java
AuthorizationCodeFlow flow = AuthorizationCodeFlow.builder(lumo, clientId, "https://app.example.com/callback")
    .clientSecret(clientSecret)             // leave out for a public client
    .scope("openid profile email")         // add authz:read to list the user's permissions
    .build();

// GET /login
AuthorizationCodeFlow.PendingLogin pending = flow.start(returnTo);
session.put("login", pending);
redirect(pending.authorizationUrl());

// GET /callback?code=…&state=…
AuthorizationCodeFlow.SignedIn user = flow.complete(session.get("login"), queryParams);
session.put("user", user);
redirect(AuthorizationCodeFlow.sanitizeReturnTo(pending.returnTo(), "/"));

// Later requests
user.user().email();                       // the UserInfo from sign-in
LumoAuth asUser = flow.clientFor(user);     // a client that calls LumoAuth with the user's own token
flow.refresh(user).ifPresent(fresh -> session.put("user", fresh));

// Sign out
flow.revoke(user);
```

`complete` checks the `state` value and exchanges the code. `sanitizeReturnTo` accepts only a local path, so a crafted link cannot redirect the user to another site. Request `authz:read` as well when the app lists the signed-in user's permissions or reads roles from `agents().me()`.

The builder has options for applications with high security needs. They are off by default.

```java
AuthorizationCodeFlow flow = AuthorizationCodeFlow.builder(lumo, clientId, "https://app.example.com/callback")
    .clientAuthentication(ClientAuthentication.privateKeyJwt(clientId, signer))   // a key instead of a secret
    .usePar(true)                       // push each request first (RFC 9126)
    .requestObjectKey(requestKey)       // sign the request (JAR, RFC 9101)
    .responseMode("jwt")                // ask for a signed response (JARM)
    .build();
```

With `usePar`, the browser carries only the client ID and a reference to the stored request. An application with **Require PAR** or a FAPI profile needs it. With `responseMode("jwt")`, `complete` verifies the `response` parameter of the callback and refuses a callback without it. See [Push and sign authorization requests](#push-and-sign-authorization-requests-par-jar-jarm). With a DPoP signer on `lumo`, PAR and the code exchange carry a proof. `refresh` authenticates as `clientAuthentication` and keeps the earlier refresh token and ID token when the answer leaves them out, so sign-out still has `id_token_hint`.

### Work with tokens directly

The `auth()` namespace calls the token endpoint and the UserInfo endpoint.

```java
UserInfo me = lumo.auth().userinfo(userAccessToken);
me.sub(); me.email(); me.roles();              // typed fields for the stable claims; roles() holds role identifiers such as ROLE_TENANT_ROLE_EDITOR
me.claim("department");                        // Optional<Object> for any other claim
me.raw();                                      // every field that the server sent

TokenResponse svc   = lumo.auth().clientCredentials(clientId, clientSecret, "documents:read");
TokenResponse fresh = lumo.auth().refreshToken(RefreshTokenRequest.of(refreshToken, clientId, clientSecret));
lumo.auth().revoke(RevokeRequest.of(token).client(clientId, clientSecret));

String url = lumo.auth().authorizationUrl(
    AuthorizationUrlRequest.builder(clientId, redirectUri).scope("openid profile").state(state).build());
TokenResponse tokens = lumo.auth().exchangeCode(
    CodeExchangeRequest.of(code, redirectUri, clientId).codeVerifier(verifier));
```

For token exchange (RFC 8693), see [Act on behalf of a user](#act-on-behalf-of-a-user).

### Sign in on a device without a browser

The device flow (RFC 8628) signs a person in on a device that has no browser or keyboard, such as a command-line tool, a TV, or an agent on a server. The device shows a short code. The person opens a page on their phone or laptop, types the code and approves.

```java
ClientAuthentication client = ClientAuthentication.none(clientId);      // a public application
DeviceAuthorization device = lumo.auth().deviceAuthorization(
    DeviceAuthorizationRequest.of(client).scopes("openid", "profile", "offline_access"));

System.out.println("Open " + device.verificationUri() + " and enter " + device.userCode());
// or show a QR code of device.verificationUriComplete()

TokenResponse tokens = lumo.auth().pollDeviceToken(device.deviceCode(), device.pollOptions(client));
```

The application needs the device code grant. A public application sends its client ID only. A confidential one authenticates as at the token endpoint, for example with `ClientAuthentication.secretBasic(clientId, secret)`.

`pollDeviceToken` waits the interval that LumoAuth names (5 seconds by default) before each request. It keeps polling while the answer is `authorization_pending` and waits 5 seconds longer after `slow_down`. It returns the tokens when the person approves. It throws `LumoAuthApprovalDeniedException` when the person refuses, and `LumoAuthApprovalTimeoutException` when the code expires. Interrupting the thread stops it. `TokenPollOptions` sets the interval, the deadline, and a clock and a sleeper for tests.

### Ask a person on another device (CIBA)

With OpenID CIBA, an application asks LumoAuth to authenticate a person who is not at the application, for example a caller on the phone or a customer at a desk. LumoAuth asks the person by push in the LumoAuth app, or by an e-mail with a link to their sign-in requests. The application polls for the result.

```java
ClientAuthentication app = ClientAuthentication.secretBasic(clientId, clientSecret);
BackchannelAuthorization ciba = lumo.auth().backchannelAuthorize(
    BackchannelAuthorizationRequest.loginHint(app, "maya@acme.com")
        .scopes("openid", "profile")
        .bindingMessage("Refund INV-1001: 42.00 EUR"));

TokenResponse tokens = lumo.auth().pollBackchannelToken(ciba.authReqId(), ciba.pollOptions(app));
```

The application must be confidential and have CIBA turned on. Name the person with exactly one hint: `loginHint` (an e-mail address or a user ID), `idTokenHint` or `loginHintToken`. The person sees the binding message, so keep it short and specific. The answer has the same shape whether or not the hint names a person, so it never tells who has an account. Polling follows the rules of the device flow, with the same exceptions.

### Push and sign authorization requests (PAR, JAR, JARM)

These three standards protect the authorization request and its response. FAPI 2.0 needs them.

- **PAR** (RFC 9126): the application sends the parameters to LumoAuth first. The browser then carries only the client ID and a reference.
- **JAR** (RFC 9101): the application signs the parameters as a JWT, the request object.
- **JARM**: LumoAuth signs its answer. The callback carries one `response` parameter, a JWT with the code and the state.

```java
ClientAuthentication app = ClientAuthentication.privateKeyJwt(clientId, signer);
AuthorizationUrlRequest params = AuthorizationUrlRequest.builder(clientId, redirectUri)
    .state(state).codeChallenge(pkce.challenge())
    .extra("response_mode", "jwt")
    .build();

// PAR with plain parameters, or with a signed request object
PushedAuthorizationResponse pushed = lumo.auth().pushAuthorizationRequest(params, app);
PushedAuthorizationResponse signed = lumo.auth().pushAuthorizationRequest(
    lumo.auth().createRequestObject(params, requestKey), app);
response.sendRedirect(lumo.auth().authorizationUrl(clientId, pushed.requestUri()));

// The callback: verify the signed response before you use the code
AuthorizationResponse answer = lumo.auth().verifyAuthorizationResponse(request.getParameter("response"), clientId, state);
if (answer.isError()) { /* answer.error(), answer.errorDescription() */ }
TokenResponse tokens = lumo.auth().exchangeCode(
    CodeExchangeRequest.of(answer.code(), redirectUri, clientId).codeVerifier(pkce.verifier()), app);
```

`createRequestObject` signs the authorization parameters with `iss` (the client ID), `aud` (the organization's issuer), `iat`, `nbf`, `exp` (5 minutes by default, at most 10) and a `jti`. The header has `typ: oauth-authz-req+jwt` and the key's `kid`. LumoAuth accepts RS256 to RS512, PS256 to PS512 and ES256 to ES512 here. Register the key's public JWK on the application.

`verifyAuthorizationResponse` checks the signature against the organization's keys (read through its discovery document and cached), and then `iss`, `aud` (your client ID), `exp` and the state. It refuses `alg: none` and HMAC. A failed check throws `TokenVerificationException` with the code `invalid_authorization_response`.

[`AuthorizationCodeFlow`](#sign-in-without-spring) does all of this with `usePar`, `requestObjectKey` and `responseMode`. The Spring Boot starter has `lumoauth.login.use-par` (see [Sign users in with LumoAuth](#sign-users-in-with-lumoauth)).

### Ask for a specific permission (authorization details)

A scope names a broad permission, such as `payments`. Authorization details (RFC 9396) describe one specific permission, such as "start the payment of invoice 4711". Each entry is an object with a `type` and the common fields of RFC 9396: `actions`, `locations`, `datatypes`, `identifier` and `privileges`. The type must be one of your organization's authorization details types and one that the application may ask for. LumoAuth checks the entries and names what it granted in the token response.

```java
List<Map<String, Object>> details = List.of(Map.of(
    "type", "payment_initiation",
    "actions", List.of("initiate"),
    "identifier", "invoice-4711",
    "locations", List.of("https://api.example.com/payments")));

AuthorizationUrlRequest params = AuthorizationUrlRequest.builder(clientId, redirectUri)
    .state(state).codeChallenge(pkce.challenge())
    .authorizationDetails(details)
    .build();
String url = lumo.auth().authorizationUrl(params);   // or pushAuthorizationRequest(params, app), createRequestObject(params, key)

// after the callback
TokenResponse tokens = lumo.auth().exchangeCode(exchange, app);
List<Map<String, Object>> granted = tokens.authorizationDetails();
```

The SDK sends the list as JSON in the `authorization_details` parameter, and as an array claim in a signed request object. It checks only that each entry has a non-empty `type`; LumoAuth checks the rest. `DeviceAuthorizationRequest.authorizationDetails(...)` and `AuthorizationCodeFlow.Builder.authorizationDetails(...)` take the same list. The granted details are in `TokenResponse.authorizationDetails()`, `IntrospectionResult.authorizationDetails()` and, on your API, `AccessTokenClaims.authorizationDetails()`, each with every field that LumoAuth sent. LumoAuth refuses an entry that it does not allow with the code `invalid_authorization_details`: a `LumoAuthApiException` with status 400, or an error at your callback.

The code exchange and a refresh give a token for everything the person approved. To get a token for part of it, ask for a subset; an empty list asks for none. LumoAuth refuses more than was approved.

```java
TokenResponse first = lumo.auth().exchangeCode(
    CodeExchangeRequest.of(code, redirectUri, clientId).codeVerifier(verifier).authorizationDetails(List.of(details.get(0))), app);
TokenResponse narrowed = lumo.auth().refreshToken(
    RefreshTokenRequest.of(refreshToken, clientId, null).authorizationDetails(List.of(details.get(0))), app);
```

`AuthorizationCodeFlow.complete(pending, params, subset)` and `refresh(session, subset)` do the same in the web flow. In the Spring Boot starter, set `lumoauth.login.authorization-details` (see [Sign users in with LumoAuth](#sign-users-in-with-lumoauth)).

### Authenticate an application with a key

An application or an agent can authenticate with a private key instead of a secret. LumoAuth stores only the public key.

```java
ClientAssertionSigner signer = ClientAssertionSigner.generate("ES256", "app-2026-11");
signer.jwks();             // register this public key set on the application
signer.privateKeyPem();    // keep this in your secret store

ClientAssertionSigner loaded = ClientAssertionSigner.fromPem(System.getenv("LUMOAUTH_CLIENT_PRIVATE_KEY"), "app-2026-11");
TokenResponse token = lumo.auth().clientCredentials(ClientAuthentication.privateKeyJwt(clientId, loaded), List.of());
```

For each request the SDK signs a new client assertion (RFC 7523): header `typ: client-authentication+jwt` and the key's `kid`; `iss` and `sub` are the client ID, `aud` is the organization's issuer identifier, `exp` is 60 seconds later (at most 10 minutes), and `jti` is random. LumoAuth accepts each assertion once. When a request is sent again after a DPoP nonce challenge, it carries a new assertion.

`SigningKey` loads and generates the keys: EC P-256, P-384 and P-521 (ES256, ES384, ES512), Ed25519 (EdDSA) and RSA of at least 2048 bits (RS256 to RS512, PS256 to PS512). A PEM can be PKCS#8 (`PRIVATE KEY`), PKCS#1 (`RSA PRIVATE KEY`) or SEC 1 (`EC PRIVATE KEY`). An application's key may not use EdDSA; an agent's key may.

`ClientAuthentication` names every method:

| Method | Sends |
|---|---|
| `none(clientId)` | `client_id` only (a public application) |
| `secretBasic(clientId, secret)` | `Authorization: Basic` |
| `secretPost(clientId, secret)` | `client_id` and `client_secret` in the form |
| `privateKeyJwt(clientId, signer)` | a client assertion that the SDK signs |
| `privateKeyJwt(clientId, () -> assertion)` | a client assertion that you sign |
| `attestation(clientId, () -> attestationJwt, instanceKey)` | the `OAuth-Client-Attestation` and `OAuth-Client-Attestation-PoP` headers, and `client_id` |

With attestation-based client authentication (`attest_jwt_client_auth`), an attester (for example your app's backend after a device check) issues a client attestation JWT for one instance of the app. It names the instance's public key in `cnf.jwk`. The SDK sends it as given and signs a proof of possession with the instance key for each request: `typ: oauth-client-attestation-pop+jwt`, `iss` (the client ID), `aud` (the issuer), `jti`, `iat`, `exp` (60 seconds later) and `challenge` when you set one with `withChallenge`. `lumo.auth().clientAttestationHeaders(attestation, instanceKey, challenge)` builds the two headers for a request that you send yourself.

### Bind tokens to a key (DPoP)

DPoP (RFC 9449) binds a token to a key. A token that leaks is of no use without the key.

```java
DpopProofSigner dpop = DpopProofSigner.generate();      // ES256; also "EdDSA", "RS256", ...
LumoAuth lumo = LumoAuth.builder().orgId("acme-corp").apiKey(null).accessToken(token).dpop(dpop).build();
```

With a signer, token, PAR and attestation requests carry a proof, so LumoAuth binds what it issues to the key (`token_type: DPoP`, `cnf.jkt` = `dpop.thumbprint()`). Every request with a bearer token presents it as `Authorization: DPoP <token>` with a proof that carries `ath`. When LumoAuth answers `use_dpop_nonce`, the SDK stores the `DPoP-Nonce` and sends the request once more. The signer remembers the latest nonce per origin. For an agent, see [Build an AI agent](#build-an-ai-agent).

### Introspect a token

Introspection (RFC 7662) asks LumoAuth whether a token is still live and about whom. Use it for opaque tokens, and for actions with consequences, because a revoked token can still look valid when you verify it locally.

```java
IntrospectionResult result = lumo.auth().introspect(token, ClientAuthentication.secretBasic(clientId, clientSecret));
if (result.active()) {
    result.sub(); result.scopes(); result.clientId(); result.audiences(); result.act();
}
```

An inactive, expired, revoked or unknown token is `active() == false`. That is a result, not an exception. Only the application that the token was issued to, or a resource in its `aud`, learns that the token is active. Introspection needs a confidential application, or an agent with its own credential (`agent.clientAuthentication()`).

### Register clients dynamically

Dynamic client registration (RFC 7591) creates an application from metadata. MCP clients and agents use it to register themselves.

```java
ClientRegistration client = lumo.auth().registerClient(Map.of(
    "client_name", "Invoice bot",
    "redirect_uris", List.of("https://bot.example.com/callback"),
    "grant_types", List.of("authorization_code", "refresh_token"),
    "token_endpoint_auth_method", "client_secret_basic"), initialAccessToken);

client.clientId(); client.clientSecret(); client.registrationAccessToken();   // the secrets are shown once
ClientRegistration stored = lumo.auth().getClientConfiguration(client.clientId(), client.registrationAccessToken());
```

Without an initial access token, the request carries the client's API key when it has one: a key with the scope `admin:clients:register` may always register. Otherwise the organization must allow open registration. A bearer token of the client is never sent, so an agent's token cannot pass for an initial access token. `getClientConfiguration` reads the stored metadata with the registration access token (RFC 7592). It never returns the client secret.

### Verify access tokens on your API

An API or an MCP server verifies the access tokens that it receives locally. UserInfo does not check that a token was issued for your API, so do not use it for that.

```java
AccessTokenVerifier verifier = AccessTokenVerifier.builder("https://api.example.com")   // this API, the token's aud
    .issuer("https://app.lumoauth.dev/orgs/acme-corp/api/v1")                           // or .customDomain("auth.acme.com")
    .build();

AccessTokenClaims claims = verifier.verifyRequest(request.getMethod(), publicUrl,
    request.getHeader("Authorization"), request.getHeader("DPoP"));
claims.subject(); claims.scopes(); claims.agent(); claims.act(); claims.callerAgent();
```

The verifier checks the `at+jwt` type, an asymmetric `alg` and its `kid`, the signature against the organization's keys (from discovery, cached for 10 minutes; an unknown `kid` causes one refetch at most every 30 seconds), the issuer, `exp` and `nbf` with 60 seconds of skew, that `aud` contains your API, and that `token_use` is not `test`. A token with `cnf.jkt` must come with the `DPoP` scheme and a proof of that key for this method and URL; each proof is accepted once. A token whose `cnf` claim has no `jkt` is refused, because the verifier cannot check that binding. An RSA key must have 2048 to 8192 bits. A proof is accepted when its `iat` is at most 60 seconds old and at most 60 seconds ahead, and when its `jti` has 16 to 512 characters. `dpopProofMaxAge(Duration)` allows an older proof, up to 300 seconds; a longer time throws `LumoAuthConfigException` when the verifier is built. The verifier remembers each `jti` for the whole time in which the proof would be accepted, for each key. `requireDpop(true)` refuses tokens that are not bound. A refusal throws `TokenVerificationException` with the code `invalid_token` or `invalid_dpop_proof` (401), or `jwks_fetch_failed` (503) when the keys cannot be read. When a refresh fails, the verifier uses the keys that it has until one hour after the last successful fetch. A failed fetch is not repeated for 30 seconds. Pass the public URL of the request, the one that the client used, also behind a proxy. Keep one verifier per API: it holds the key cache and the proof cache. Several replicas need a shared `DpopReplayCache`.

### Spring Boot starter

The starter turns the SDK into Spring beans and connects it to Spring Security. It is built against Spring Boot 4.1 and needs Spring Boot 4.

#### Configure

```yaml
lumoauth:
  url: https://app.lumoauth.dev            # or LUMOAUTH_URL
  org-id: acme-corp                        # or LUMOAUTH_ORG_ID
  # custom-domain: auth.acme.com           # or LUMOAUTH_CUSTOM_DOMAIN; replaces url and org-id
  api-key: ${LUMOAUTH_API_KEY}             # or LUMOAUTH_API_KEY
  timeout: 10s                             # default 30s

  client-id: ${LUMOAUTH_CLIENT_ID}         # a confidential application with the poppy:verify scope,
  client-secret: ${LUMOAUTH_CLIENT_SECRET} # for the Personal Agent Protocol calls
  poppy:
    public-origin: https://shop.example.com   # the address that personal agents call; needed by @RequirePoppySession

  login:                                   # browser sign-in; needs spring-boot-starter-oauth2-client
    client-id: lumo_abc123
    client-secret: ${LUMOAUTH_CLIENT_SECRET}
    scopes: [openid, profile, email]       # add abac:read for ABAC checks; add authz:read to list permissions or read roles from agents().me()
    success-url: /dashboard                # default /
    permit-all: [/, /error, /favicon.ico, /public/**]
    post-logout-redirect-uri: "{baseUrl}/" # where LumoAuth sends the browser after sign-out (default)
    use-par: false                         # true: push each authorization request first (RFC 9126)
    # FAPI 2: private-key, key-id, key-algorithm, sign-requests, response-mode, dpop (see "A FAPI 2 sign-in")

  agent:                                   # creates a LumoAgent bean
    client-id: ${LUMOAUTH_AGENT_CLIENT_ID}
    client-secret: ${LUMOAUTH_AGENT_CLIENT_SECRET}
    # private-key and key-id in place of client-secret, for an agent with the Private key JWT identity type
    # profile: default                     # in place of all three: the bean loads the enrollment that LumoAgent.enroll stored
    # report-usage: true                   # the agent reports the usage that you hand to trackUsage

  aauth:                                   # creates an AAuthClient bean
    agent-identifier: https://my-agent.example.com
    private-key-pem: ${LUMOAUTH_AGENT_PRIVATE_KEY}

  audience: https://api.acme.com           # required to accept access tokens: the Resource URI of this API (LUMOAUTH_AUDIENCE)

  security:
    required-scopes: [orders:read]         # every access token must carry these scopes
    require-dpop: false                    # true: refuse a token that is not bound to a key
    public-origin: https://api.acme.com    # the address that clients call, for an application behind a proxy
```

Your IDE completes and documents every key, because the starter includes configuration metadata.

| Property | Default | Meaning |
|---|---|---|
| `lumoauth.custom-domain` | none | The organization's [custom domain](#use-a-custom-domain). Every bean then uses it, and `url` and `org-id` are not needed. |
| `lumoauth.timeout` | `30s` | Timeout for each request |
| `lumoauth.skip-cert-validation` | `false` | Trust any TLS certificate (local development only) |
| `lumoauth.agent.scopes` | empty | Scopes that the agent asks for; empty means its registered defaults |
| `lumoauth.agent.redirect-uri` | none | Redirect URI for delegation consent |
| `lumoauth.aauth.kid` | `key-1` | Key ID of the AAuth signing key |
| `lumoauth.aauth.issuer` | none | The AAuth issuer, when you want to set it yourself. With a custom domain the client otherwise reads it from the AAuth issuer metadata document. |
| `lumoauth.login.registration-id` | `lumoauth` | Spring Security client registration ID |
| `lumoauth.login.default-filter-chain` | `true` | Add the starter's `SecurityFilterChain` |
| `lumoauth.login.rp-initiated-logout` | `true` | In the starter's `SecurityFilterChain`, sign-out also ends the LumoAuth session |
| `lumoauth.login.post-logout-redirect-uri` | `{baseUrl}/` | Where LumoAuth sends the browser after sign-out. Register it as a post-logout redirect URI of the application. `{baseUrl}` is the address of your app |
| `lumoauth.login.authorization-details` | none | RFC 9396 authorization details for each sign-in, as a JSON array such as `[{"type":"payment_initiation","actions":["initiate"]}]` |
| `lumoauth.audience` | none | The Resource URI of this API. Required when the application accepts access tokens; see [Protect an API with access tokens](#protect-an-api-with-access-tokens) |
| `lumoauth.security.bearer-tokens` | unset | `false`: accept no LumoAuth access tokens. `true`: accept them, and require the audience, also in an application that signs people in |
| `lumoauth.security.required-scopes` | empty | Scopes that every access token must carry. A token without one of them gets 403 `insufficient_scope` |
| `lumoauth.security.require-dpop` | `false` | Refuse every access token that is not DPoP-bound |
| `lumoauth.security.public-origin` | none | The address that clients call. The starter builds the URL of a request from it when it checks a DPoP proof |
| `lumoauth.security.resource-metadata-url` | none | The address of this API's protected resource metadata (RFC 9728). Every 401 then names it as `resource_metadata` in `WWW-Authenticate` |
| `lumoauth.security.permissions-as-authorities` | `false` | Also add `PERMISSION_<slug>` authorities, for a token that also names LumoAuth's API in `aud` |
| `lumoauth.security.role-authority-prefix` | `ROLE_` | Prefix for role authorities: a role becomes the prefix and its slug, such as `ROLE_editor` |
| `lumoauth.security.capability-authority-prefix` | `CAPABILITY_` | Prefix for agent capability authorities |
| `lumoauth.security.permission-authority-prefix` | `PERMISSION_` | Prefix for permission authorities |

#### What you get

| Feature | Provided by | Turns on when |
|---|---|---|
| `LumoAuth` bean | `LumoAuthAutoConfiguration` | always |
| `LumoAgent` bean | `LumoAuthAutoConfiguration` | `lumoauth.agent.client-id` is set |
| `AAuthClient` bean | `LumoAuthAutoConfiguration` | `lumoauth.aauth.agent-identifier` is set |
| Access tokens verified for this API, and a default `SecurityFilterChain` for an API | `LumoAuthResourceServerAutoConfiguration` | `spring-boot-starter-oauth2-resource-server` is on the classpath; see [Protect an API with access tokens](#protect-an-api-with-access-tokens) |
| `@RequirePermission`, the `@lumo` SpEL bean, a `PermissionEvaluator` | `LumoAuthSecurityAutoConfiguration` | Spring Security is on the classpath |
| [`@RequirePoppySession`](#verify-requests-from-personal-agents) and the `PoppyVerification` handler parameter | `LumoAuthPoppyAutoConfiguration` | Spring MVC is on the classpath; verification needs `lumoauth.poppy.public-origin` |
| OIDC sign-in and a default `SecurityFilterChain` | `LumoAuthLoginAutoConfiguration` | `spring-boot-starter-oauth2-client` is on the classpath and `lumoauth.login.client-id` is set |
| `/actuator/health/lumoauth` | `LumoAuthHealthAutoConfiguration` | Spring Boot Actuator is on the classpath |

If you define your own bean of one of these types, the starter does not create its own. A `java.net.http.HttpClient` bean, when present, is used for every request. The security starters are optional: the starter never locks down an app unless you add Spring Security yourself.

#### Protect an API with access tokens

Add `spring-boot-starter-oauth2-resource-server` and set the audience:

```yaml
lumoauth:
  org-id: acme-corp
  audience: https://api.acme.com     # or the environment variable LUMOAUTH_AUDIENCE
```

The audience is the Resource URI of your API. A client sends the same value as `resource` when it asks LumoAuth for a token, and the token carries it in `aud`. For a registered MCP server it is the server's Resource URI. Every route then needs an access token for that audience, and the handler gets an authenticated principal:

```java
@GetMapping("/orders")
List<Order> orders(@AuthenticationPrincipal OAuth2AuthenticatedPrincipal caller) {
    return orderService.listFor(caller.getName());   // the LumoAuth subject, from the verified token
}
```

The starter verifies each token in your application, with the public keys of your organization. It accepts a token only when all of these hold:

- the token is a signed JWT of the type `at+jwt`, and its signature fits a key of the organization;
- `iss` is the issuer of the organization, and the token has not expired;
- `aud` contains `lumoauth.audience`;
- the token is not a test token from the portal;
- a DPoP-bound token comes with the `DPoP` scheme and a valid proof for this request, and each proof is used once.

A token for another audience is refused, also when LumoAuth signed it. This includes a token for LumoAuth's own API and a token for another API of your organization. The starter never asks UserInfo whether a token is valid, and it refuses an opaque token.

**When the audience is required.** The starter accepts access tokens when `spring-boot-starter-oauth2-resource-server` is on the classpath and one of these holds:

1. `lumoauth.audience` is set.
2. `lumoauth.security.bearer-tokens` is `true`.
3. Neither is set, the application has no browser sign-in (`lumoauth.login.client-id`), and it has no resource-server set-up of its own (an `OpaqueTokenIntrospector` or `JwtDecoder` bean, or a `spring.security.oauth2.resourceserver.*` address).

In case 2 and case 3 the application does not start without an audience. The failure report names the property to set. There is no default audience, and no setting turns the audience check off. An application that only signs people in needs no audience and accepts no access tokens. `lumoauth.security.bearer-tokens=false` turns the support off in every case. An application with its own `SecurityFilterChain` that uses none of the starter's token beans also starts without an audience.

Spring Boot's usual order applies to the value: a command-line argument or a system property wins over the environment variable `LUMOAUTH_AUDIENCE`, and the environment variable wins over `application.yml`.

**What a refused request gets.**

| Case | Answer |
|---|---|
| No `Authorization` header on a route that needs a token | 401 with `WWW-Authenticate: Bearer` |
| A token that is not accepted | 401 with `WWW-Authenticate: Bearer error="invalid_token"` (`DPoP` for a bound token) |
| A token without a scope of `lumoauth.security.required-scopes` | 403 with `error="insufficient_scope"` and the scope list |
| The key set of the organization cannot be read | 503 with `temporarily_unavailable`; no token is accepted meanwhile |

The answer never says which check failed, and it never repeats the token. The reason is in your application's log at the `DEBUG` level of `io.lumoauth.spring`.

**The principal.** Its name is the `sub` claim. Its attributes are the verified claims of the token, such as `scope`, `client_id`, `is_agent`, `act` and `authorization_details`. The raw token is the credential of the `BearerTokenAuthentication`. The authorities also come from the claims, so standard Spring Security rules work:

| Authority | When |
|---|---|
| `SCOPE_<scope>` | For each scope of the token: `hasAuthority("SCOPE_orders:read")` |
| `ROLE_<slug>` | For each role in the token's `roles` claim. The slug is the one that the portal shows, in lower case: the role `account-manager` gives `ROLE_account-manager`, which `hasRole("account-manager")` matches |
| `ROLE_USER` | For every signed-in user, when the token carries roles |
| `ROLE_TENANT_ADMIN` | For a user who can open the organization portal |
| `CAPABILITY_<slug>` | For each value of the token's `capabilities` claim |
| `PERMISSION_<slug>` | For each permission of the caller, when `lumoauth.security.permissions-as-authorities` is `true` and the token also names LumoAuth's API in `aud` |

LumoAuth puts roles in the tokens of an application that turns on **User roles** in its JWT claims (**Applications → your application → Security → Token settings → JWT claims**). Without that setting, the principal has no role authorities. In the claim, LumoAuth names each role by an identifier, such as `ROLE_TENANT_ROLE_ACCOUNT-MANAGER`. The starter turns each identifier into one authority and never adds the prefix twice. `LumoAuthRoles.toAuthorities(...)` does the same for your own code, for example in a `GrantedAuthoritiesMapper` of a browser sign-in.

**Your own filter chain.** The starter's chain requires a token on every route. For other rules, define your own chain and add the `LumoAuthAccessTokens` bean to it:

```java
@Bean
SecurityFilterChain api(HttpSecurity http, LumoAuthAccessTokens tokens) throws Exception {
    http.authorizeHttpRequests(a -> a
        .requestMatchers("/health").permitAll()
        .requestMatchers("/admin/**").hasRole("account-manager")
        .requestMatchers(HttpMethod.POST, "/orders").hasAuthority("SCOPE_orders:write")
        .anyRequest().authenticated());
    tokens.configure(http);            // the filter, the 401 and 403 answers, and no CSRF check for a request with a token
    return http.build();
}
```

A chain that keeps Spring Security's `oauth2ResourceServer(o -> o.opaqueToken(Customizer.withDefaults()))` also works: the starter's `OpaqueTokenIntrospector` verifies the token by the same rules. Spring Security's filter passes no DPoP proof, so that chain refuses DPoP-bound tokens. Use `tokens.configure(http)` to accept them.

**DPoP.** A token with `cnf.jkt` is bound to a key. A token with any other `cnf` claim gets 401. The starter then requires `Authorization: DPoP <token>` and a `DPoP` header with a proof for the method and the URL of the request. The proof must be at most 60 seconds old and at most 60 seconds ahead, and its `jti` must have 16 to 512 characters. The starter keeps each proof's `jti` in memory for 120 seconds, so a proof works once in one process. Behind a proxy, set `lumoauth.security.public-origin` to the address that clients call. The starter then builds the URL from that address and the request path, and it does not read the `Host` header for it. `lumoauth.security.require-dpop=true` refuses every token that is not bound.

#### Sign users in with LumoAuth

Add `spring-boot-starter-oauth2-client` and set `lumoauth.login.client-id` and `client-secret`. The starter registers LumoAuth as an OIDC provider at `/oauth2/authorization/lumoauth`. It also adds a filter chain with four rules:

- anonymous browsers are sent to sign in;
- access tokens are accepted on the same app when `lumoauth.audience` is set;
- the paths in `lumoauth.login.permit-all` are open to everyone;
- sign-out at `/logout` revokes the tokens of the sign-in and also ends the person's LumoAuth session.

To end the LumoAuth session, the starter sends the browser to LumoAuth's end-session endpoint with the ID token (`id_token_hint`) and `lumoauth.login.post-logout-redirect-uri`, which is your app's root by default. LumoAuth ends the session and sends the browser back to that address. Add the address to the application's **Post-logout redirect URIs** in the portal (**Configuration** tab, **Logout** section). Otherwise the person stays on LumoAuth's "You have been logged out" page. A session that did not start with the browser sign-in, such as a bearer token, ends only in your app. To end only the session in your app, set `lumoauth.login.rp-initiated-logout=false`.

Sign-out follows Spring Security's rules. `GET /logout` shows a page with a **Log Out** button and changes nothing, so a link on another site cannot sign a person out. The button sends a `POST` with Spring Security's CSRF token. A `POST` without the token, such as one from another site, gets 403. If your app sets a `Content-Security-Policy` with `form-action`, add the address of your LumoAuth sign-in to it, such as `form-action 'self' https://app.lumoauth.dev` or your custom domain. Otherwise the browser blocks the redirect to LumoAuth after the sign-out, and the LumoAuth session stays open.

At sign-out the starter also revokes the refresh token, and with it the access tokens issued with it, and removes them from your app. If LumoAuth cannot be reached within 5 seconds, the person is signed out all the same, and a message is in the log. This also happens with `lumoauth.login.rp-initiated-logout=false`.

By default, Spring Security keeps one set of tokens for each person, not one for each browser: the last sign-in wins. So the starter revokes the stored tokens only when they come from the sign-in that ends. It compares the `auth_time` of the access token with the one of the ID token. If they differ, or if the access token has no `auth_time`, the tokens are not revoked. To keep the tokens of each browser apart, and to revoke them at every sign-out, store them in the HTTP session:

```java
@Bean
OAuth2AuthorizedClientRepository authorizedClientRepository() {
    return new HttpSessionOAuth2AuthorizedClientRepository();
}
```

The starter's sign-out handler is a default. A logout success handler that you set yourself, for example in a `Customizer<HttpSecurity>` bean, is used instead. A `logoutSuccessUrl(...)` alone does not replace it: to come back to another page, set `lumoauth.login.post-logout-redirect-uri` to it.

To use your own rules, set `lumoauth.login.default-filter-chain=false` or define your own `SecurityFilterChain`. In your own chain, add `OidcClientInitiatedLogoutSuccessHandler` to `logout()` to end the LumoAuth session too. To revoke the tokens, inject the `LumoAuthTokenRevocationLogoutHandler` bean and add it with `logout(logout -> logout.addLogoutHandler(revocation))`.

To ask for [authorization details](#ask-for-a-specific-permission-authorization-details) at each sign-in, set `lumoauth.login.authorization-details` to a JSON array. They go in the authorization URL, the pushed request or the signed request object. When the token response names granted details, the signed-in user is a `LumoAuthOidcUser`, and `authorizationDetails()` returns them. The starter's `OidcUserService` builds that user. The starter does not add it when your app has an `OAuth2UserService<OidcUserRequest, OidcUser>` bean of its own.

When the sign-in request cannot be started, for example because LumoAuth refuses the pushed request, the browser ends on the login page with an error, as for an error at the callback. The starter logs the reason as a warning.

For an application with **Require PAR** or a FAPI profile, set `lumoauth.login.use-par=true`. Spring Security 7.1 has no PAR switch for its OAuth client, so the starter adds `LumoAuthPushedAuthorizationRequestResolver`. Spring Security still builds the request (state, nonce, PKCE) and keeps it for the callback. The resolver pushes its parameters to LumoAuth with the registration's client authentication (`client_secret_basic`, `client_secret_post` or none) and sends the browser with only `client_id` and `request_uri`. The default chain uses it; in your own chain, set the bean as the resolver:

```java
http.oauth2Login(oauth2 -> oauth2.authorizationEndpoint(endpoint -> endpoint.authorizationRequestResolver(parResolver)));
```

```java
@GetMapping("/dashboard")
String dashboard(@AuthenticationPrincipal OidcUser user) {
    return "Hello " + user.getFullName();
}
```

#### A FAPI 2 sign-in

For an application with the FAPI 2 Advanced profile, the starter runs the whole sign-in with these properties:

```yaml
lumoauth:
  login:
    client-id: lumo_abc123
    private-key: ${LUMOAUTH_CLIENT_PRIVATE_KEY}      # PEM; register its public key on the application
    key-id: app-2026-11
    key-algorithm: PS256                 # an RSA key; ES256 for a P-256 key
    use-par: true                        # push each request (RFC 9126)
    sign-requests: true                  # as a signed request object (JAR)
    response-mode: jwt                   # a signed response (JARM)
    dpop: true                           # bind the tokens to a key (RFC 9449)
    # dpop-private-key: ${APP_DPOP_KEY}  # set it when several instances share the sessions
```

- `private-key` makes the registration `private_key_jwt`. The PAR request, the code exchange and the refresh carry a new client assertion for the organization's issuer. For the code exchange and the refresh, the starter publishes Spring Security's own token response clients as beans (`RestClientAuthorizationCodeTokenResponseClient`, `RestClientRefreshTokenTokenResponseClient`), with a parameters converter for the assertion and a headers converter for the DPoP proof. Spring Security's login and its `OAuth2AuthorizedClientManager` use them.
- `sign-requests` pushes the parameters as a request object signed with the same key. Spring Security still builds the request, with state, nonce and PKCE, and keeps it for the callback.
- `response-mode: jwt` adds `LumoAuthJarmCallbackFilter` to the chain. It verifies the signed `response` of the callback (the organization's signature, `iss`, `aud`, `exp`) before Spring Security reads the code. A refused response, and a callback without a signed response, fail the sign-in.
- `dpop` signs a proof for PAR, the code exchange, the refresh and UserInfo. LumoAuth then binds the session's tokens to the key. The starter's checks with the session's token present it as `DPoP`. For your own calls with the token, add the bean `lumoAuthDpopRequestInterceptor` after the interceptor that sets the token:

```java
RestClient api = RestClient.builder()
    .requestInterceptor(new OAuth2ClientHttpRequestInterceptor(authorizedClientManager))
    .requestInterceptor(lumoAuthDpopRequestInterceptor)
    .build();
```

Spring Security 7.1 has DPoP support only for resource servers, so these client pieces are the starter's own, plugged into Spring Security's extension points. A refresh keeps the session's ID token, so sign-out still sends `id_token_hint`.

#### Authorize methods

The starter offers three styles. Each one asks LumoAuth at call time. A check runs with the application's API key and names the caller as the subject.

```java
@RequirePermission("document.edit")                                   // RBAC: one permission
public void edit(String id) { … }

@RequirePermission(value = {"document.edit", "document.publish"}, mode = RequirePermission.Mode.ANY)
public void publish(String id) { … }

@PreAuthorize("@lumo.isEditor('document:' + #id)")                    // Zanzibar relationship
public void rename(String id, String title) { … }

@PreAuthorize("hasPermission(#id, 'document', 'delete')")             // ABAC through PermissionEvaluator
public void delete(String id) { … }
```

`@RequirePermission` checks all of the listed permissions by default (`Mode.ALL`). It also works on a class, and it needs only `spring-aop`, which every Spring Boot app has. The `@lumo` bean offers `can`, `canAll`, `canAny`, `relation`, `isViewer`, `isEditor`, `isOwner`, `abac` and `principal()` for templates and handlers.

Which credential the checks use:
- **OIDC browser login** (`lumoauth.login.*`) and **an access token for your API** (`lumoauth.audience`): the checks run with the application's API key and name the caller as the subject. The principal name is the `sub` claim, which is the LumoAuth user id; an `agent_<id>` sub becomes an agent subject. That API key needs the `authz:check` scope. Without it, LumoAuth refuses the check, the request gets 502, and the reason is logged as a warning.
- **An access token that also names LumoAuth's API in `aud`** and is not DPoP-bound: the checks run under the caller's own token. They need no API key.

LumoAuth's own API does not accept a token that was issued for your API only. For that reason a check for such a caller needs the API key.

Only an answer that says `allowed: true` lets a request pass. Otherwise the request gets:

| What happened at LumoAuth | The request gets |
|---|---|
| 401, for the caller's own bearer token (expired, revoked, or bound to another API with `resource`) | 401 with a `WWW-Authenticate: Bearer` challenge; a browser is sent to sign in again |
| 403 for the caller's own token, or 404 for a subject that LumoAuth does not know | 403 |
| No connection, a timeout, a status 5xx or 429 | 503 `temporarily_unavailable`, with LumoAuth's `Retry-After` when it is a whole number of seconds |
| 401 or 403 for the application's API key, another 4xx, or an answer that could not be read | 502 `server_error` |

The 503 and 502 answers carry `Cache-Control: no-store` and only the error code. The reason is logged as a warning. The starter throws `LumoAuthNoDecisionException` and answers it before the handler method runs. Declare your own `LumoAuthNoDecisionHandler` bean to write another body. A `LumoAuthConfigException` is not caught and gives a 500. No answer is kept: every check is a request, so a revoked permission stops working at the next request.

ABAC checks (`@lumo.abac` and the three-argument `hasPermission`) work in another way. LumoAuth refuses the API key on the ABAC routes, so an ABAC check always sends the user's own access token as `Authorization: Bearer`. For a request with an access token, the starter uses the incoming token when the token also names LumoAuth's API in `aud`; a token for your API only gives `false`. After an OIDC login, it uses the access token that Spring Security stored for the login (the `OAuth2AuthorizedClient`), and it refreshes that token when it has expired. The token needs the `abac:read` scope, so add it to the login scopes:

```yaml
lumoauth:
  login:
    scopes: [openid, profile, email, abac:read]
```

If you register LumoAuth with Spring's own properties instead, set `spring.security.oauth2.client.registration.lumoauth.scope=openid,profile,email,abac:read`. When no user access token is available, the ABAC check returns `false` and logs the reason. To supply the token yourself, define a `UserAccessTokenResolver` bean.

#### Health

With Actuator on the classpath, `/actuator/health/lumoauth` reports whether LumoAuth answers. It also reports maintenance and authentication problems with their error code.

### Build an AI agent

An agent signs in with its own identity: an enrolled key, a client secret or a registered private key. `LumoAgent` fetches the token on first use. It refreshes the token 60 seconds before it expires, and concurrent callers share one refresh.

```java
LumoAgent agent = LumoAgent.builder()
    .clientId(System.getenv("LUMOAUTH_AGENT_CLIENT_ID"))
    .clientSecret(System.getenv("LUMOAUTH_AGENT_CLIENT_SECRET"))
    .orgId("acme-corp")
    .scopes("agent:act", "documents:read")
    .build();

AgentIdentity who = agent.identity();                 // cached; identity(true) fetches it again
List<String> caps = agent.capabilities();
boolean canSearch = agent.hasCapability("web:search");

AgentAskResult verdict = agent.ask("files:delete", Map.of("path", "/finance/q4.xlsx"));
verdict.allowed(); verdict.reason(); verdict.auditId();
verdict.decidedBy();                                  // "capability", "pdp" or "deny_override"

// LumoAuth does not see your model calls: report their tokens and cost so that
// token and cost limits apply. The returned budget also refreshes checkBudget().
// "Track model usage" below shows how the agent adds usage up and reports it for you.
agent.reportUsage(response.usage().totalTokens(), 0.0042);

AgentBudget budget = agent.budget();
budget.maxApiCallsPerHour(); budget.apiCallsThisHour();   // every limit that is set (null when not) and its usage
budget.maxTokensPerDay(); budget.tokensUsedToday();
budget.maxCostPerMonthUsd(); budget.costThisMonthUsd();
budget.exhausted();                                   // the server's verdict: any limit reached

String bearer = agent.accessToken();                   // for calls that you make yourself
```

`ask` and `isAllowed` send the action and its context to LumoAuth. LumoAuth decides with the agent's capabilities and your policies, and it records the decision. As with ABAC, LumoAuth sets `ip`, `userAgent`, `requestMethod` and `requestPath` itself and keeps any values that you send under `pep`.

Two guard methods throw when their condition fails:

```java
agent.requireCapability("email:send");        // LumoAuthPermissionDeniedException
agent.checkBudget();                          // LumoAuthBudgetExceededException
```

When the budget is spent, LumoAuth refuses every metered call of the agent (Ask, token, JIT, attestation) with 429 and the body code `budget_exceeded`. The SDK throws `LumoAuthBudgetExceededException` for it. It is a `LumoAuthRateLimitException`, so `retryAfter()` says when the spent window starts again, and code that catches the rate-limit error keeps working.

`hasCapability` and `requireCapability` match names the way the server does. A capability is one of the agent's scope values, written `<resource>:<action>`; LumoAuth refuses the dot form (`web.search`) when you register a capability or request a scope. The match ignores ASCII case and reads a `.` as `:` only when it compares, so a dotted permission slug such as `web.search` matches the held `web:search`. A `-` is part of a name: `web-search` is a different capability. A held wildcard such as `web:*` covers `web:search`, but not `web` itself. `Capabilities.normalize`, `Capabilities.covers` and `Capabilities.anyCovers` expose the same rules.

A `LumoAgent` also exposes the namespaces with the agent's token: `agents()`, `approvals()`, `jit()`, `delegation()`, `mcp()` and `permissions()`. `agent.client()` returns the underlying `LumoAuth`.

An agent with the **API key** identity type has one value, its key. `LumoAgent.builder().apiKey(key).build()`, or `LUMOAUTH_AGENT_API_KEY`, sends the key as the bearer credential of every request to LumoAuth. The agent requests no token and sends no DPoP proof. These calls work with the key: `ask`, `isAllowed`, `capabilities`, `budget`, `approvals()`, `reportToolCalls`, `reportUsage`, the `jit()` task and request routes, `jit().redeem` with a grant ID, and the user authorization calls.

The key does not expire, so the SDK never hands it out. `accessToken()`, `authenticate()` and `clientAuthentication()` throw `LumoAuthConfigException` for such an agent, `tokenType()` is null, and `usesApiKey()` is true. A call that needs the agent's OAuth access token also throws before any request: `mcpToken`, token exchange, `requestWorkloadGrant`, `requestTransactionToken`, a `DelegationChain` exchange, and `delegateOnBehalfOf` and `callWithEscalation` of a `JitContext`. A key is `agk_` followed by characters without a space; another value is a `LumoAuthConfigException` when the agent is built, and the message never shows the value. Give an agent one method: a secret, a private key and an API key together are a `LumoAuthConfigException`.

An agent with the **Private key JWT** identity type has no secret. Give it its key, and every token request carries a new signed client assertion. Register `signer.jwks()` on the agent. `LUMOAUTH_AGENT_PRIVATE_KEY` and `LUMOAUTH_AGENT_KEY_ID` work as well.

```java
LumoAgent agent = LumoAgent.builder()
    .clientId("agt_0123456789abcdef")
    .privateKey(ClientAssertionSigner.fromPem(System.getenv("LUMOAUTH_AGENT_PRIVATE_KEY"), "agent-2026-11"))
    .dpop(DpopProofSigner.generate())          // optional: bind every token of the agent to a key
    .build();
agent.tokenType();                              // "DPoP" when the token is bound
agent.clientAuthentication();                   // how the agent authenticates, for introspection and the like
```

With `dpop`, the client-credentials grant carries a DPoP proof, and every call presents the token as `DPoP` with a proof. `JitContext` and `DelegationChain` do the same. An agent for which LumoAuth issues only DPoP-bound tokens needs it.

#### Enroll an agent with a code

Enrollment gives an agent its identity without a secret in an environment file. The machine creates a key pair, a signed-in person approves the agent on a portal page, and the private key never leaves the machine.

```java
LumoAgent agent = LumoAgent.enroll(EnrollOptions.capabilities("invoices:read", "invoices:send")
    .orgId("acme-corp"));              // or LUMOAUTH_ORG_ID
```

The first run writes three lines to standard error and waits:

```text
To approve this agent, open https://app.lumoauth.dev/orgs/acme-corp/portal/agents/enroll?code=BCDF-GHJK
Code: BCDF-GHJK
Key fingerprint: 0wrS-NmDS-VqtN-9lFD. Approve only when the page shows the same fingerprint.
```

Open the link, compare the fingerprint, choose the capabilities and approve. The approver needs the permission to create agents. `enroll` then stores the enrollment and returns the agent. Every later run of `enroll` finds the stored enrollment, makes no request and returns the agent at once. `LumoAgent.builder().build()` loads the same enrollment, so only the first-run code needs `enroll`.

A capability is written `<resource>:<action>`. A plain string asks for it as a read that starts ticked. LumoAuth grades each capability itself, and the approval page shows every one, so the approver decides what the agent gets. For a capability with its own risk level and label, add `capability(new EnrollmentCapability("invoices:send", "external", "Send invoices by email", false))`. `delegation(true)` asks to act on behalf of the person who approves.

| Option | Meaning | Default |
|---|---|---|
| `orgId`, `baseUrl`, `customDomain` | Where the agent enrolls | `LUMOAUTH_ORG_ID`, `LUMOAUTH_URL`, `LUMOAUTH_CUSTOM_DOMAIN` |
| `name`, `hostLabel` | What the approval page shows | the program's name and the machine's name |
| `profile` | The name of the stored enrollment, for a machine with more than one agent of an organization | `LUMOAUTH_AGENT_PROFILE`, else `default` |
| `home` | The directory of LumoAuth's files | `LUMOAUTH_HOME`, else `~/.lumoauth` |
| `onCode(code -> ...)` | Your own way to show the link, the code and the fingerprint | three lines on standard error |
| `replace(true)` | Enroll again and replace the stored enrollment | `false` |

An enrollment is two files in `~/.lumoauth/agents/<host of the LumoAuth URL>/<organization>/`: `<profile>.json` with public values, and `<profile>.key.pem` with the private key. On Linux and macOS the SDK creates the directories with mode 0700 and the files with mode 0600. It refuses a key file that the group or others can read, and the error names the file and `chmod 600`. The CLI and the other LumoAuth SDKs read and write the same files.

An enrolled agent signs each token request with the stored key, and LumoAuth issues it DPoP-bound tokens only. The SDK creates the DPoP key in memory for each process, so you configure nothing for it. `agent.enrollment()` returns the stored public values.

`enroll` raises `LumoAuthApprovalDeniedException` when the person refuses, and `LumoAuthApprovalTimeoutException` when nobody approves within the time that the code is valid. Call `enroll` where a person can see the output. An agent that has no credential and no stored enrollment does not start an enrollment by itself: its first call that needs a token throws `LumoAuthConfigException`, and the message names the values that it looked for.

A tool that shows the code in its own interface uses the two requests directly: `lumo.agents().startEnrollment(request)` and `lumo.agents().pollEnrollment(start.enrollmentCode())`. The enrollment code is the secret of the flow. Use it for the poll only, and never show or log it.

#### Report tool calls

A receipt tells LumoAuth which tool the agent called, how the call was decided and how it ended. The audit trail then holds one entry per call. A receipt never holds arguments or results: `arguments(...)` keeps only a SHA-256 digest of them. The SDK sends receipts only when you call `reportToolCalls`.

```java
int recorded = agent.reportToolCalls(
    ToolCallReceipt.of("github__create_issue", ToolCallReceipt.APPROVED)
        .serverId("github").outcome(ToolCallReceipt.SUCCEEDED).durationMs(840)
        .arguments(toolArguments).actionId(verdict.actionId()),           // verdict = agent.ask(...)
    ToolCallReceipt.of("shell__exec", ToolCallReceipt.BLOCKED));          // a call that did not run: outcome not_run
```

The decision is `allowed`, `approved`, `denied`, `refused`, `expired` or `blocked`, and the outcome is `succeeded`, `failed` or `not_run`. `actionId(id)`, `taskId(id)` and `traceparent(value)` connect a receipt with the LumoAuth decision, the task and the trace of its call. `AgentAskResult.actionId()` is the ID of an Ask decision. A tool name may have 200 characters, and the SDK never shortens a name. The SDK checks every receipt before it sends the first request, and it sends a long list in requests of 50. It does not retry and keeps no queue, so a failed report throws and never changes the outcome of the tool call. `ToolCallReceipt.argumentsSha256(arguments)` gives the digest alone. Every LumoAuth SDK computes the same digest for the same arguments.

#### Track model usage

`reportUsage(tokens, costUsd)` sends one report. With usage tracking on, the agent adds the usage up and reports it for you:

```java
LumoAgent agent = LumoAgent.builder().reportUsage(true).build();     // or LUMOAUTH_REPORT_USAGE=1

agent.trackUsage(response);                    // reads the token count of a model answer
agent.trackUsage(1200, 0.0042);                // or a token count, with a cost in US dollars
agent.flushUsage();                            // before the process ends
```

Usage tracking is off by default: an agent reports nothing about model usage unless you switch it on. With it off, `trackUsage` does nothing. With it on, the agent reports the pending total when its first usage is 60 seconds old, when it reaches 100,000 tokens, and when you call `flushUsage()`. A failed report is kept for the next one and never throws from `trackUsage`. The agent keeps token counts and a cost. It keeps no prompt, no answer and no reference to the model answer.

`trackUsage(answer)` reads the usual shapes of a model answer: `usage.total_tokens`, `usage.input_tokens` plus `usage.output_tokens`, `usage.prompt_tokens` plus `usage.completion_tokens`, `usageMetadata.totalTokenCount`, and the two `usage_metadata` forms. The answer may be a `Map`, a Jackson `JsonNode`, or an object of a model SDK with accessor methods such as `usage().totalTokens()`. `UsageTracker.tokensFrom(answer)` returns the count alone.

#### Ask a user who is somewhere else

An agent can ask a named user for authorization while the user is not in front of the agent (CIBA, started by the agent). The user approves on their device, and for some requests a reviewer approves too. The agent then gets a short-lived JIT token for what was approved.

```java
UserAuthorizationToken token = agent.requireUserAuthorization(UserAuthorizationRequest
    .forUser("ada@acme.com", Map.of("type", "email_access", "actions", List.of("send"), "identifier", "board@acme.com"))
    .bindingMessage("Send Q3 report to board list"));

token.accessToken(); token.expiresIn(); token.authorizationDetails();   // what was approved
```

`requireUserAuthorization` returns only when the request was approved and a token was issued. A refusal throws `LumoAuthApprovalDeniedException`, and an expired request throws `LumoAuthApprovalTimeoutException`. A second argument receives the text of each pending answer, which says whether the request waits for the user or for a reviewer. `startUserAuthorization` and `pollUserAuthorization` are the two steps for code that does its own waiting. The token has no refresh token, and a request works once.

#### Trace context

Every request that the SDK sends to LumoAuth carries a W3C `traceparent` header. LumoAuth writes the trace ID into the audit entries of the request, so they line up with your own trace. You write no code for it. The SDK takes the value from the first of these sources that gives a valid one:

1. the `traceparent` argument of the one call, where the call has it (`ask`);
2. the function that you set with `traceparentProvider(...)` on `LumoAuth.builder()` or `LumoAgent.builder()`;
3. the current span of the OpenTelemetry API, when `io.opentelemetry:opentelemetry-api` is on your class path;
4. a new trace that the SDK starts.

```java
agent.ask("files:delete", Map.of("path", "/finance/q4.xlsx"), "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");

LumoAgent traced = LumoAgent.builder().traceparentProvider(() -> myTracer.currentTraceparent()).build();

String trace = TraceContext.newTraceparent();          // one trace for several calls
TraceContext.traceIdOf(trace);                         // Optional: the 32-character trace ID, empty for an invalid value
```

An invalid value is never sent: the SDK skips it and asks the next source. One SDK call uses one trace ID for all of its requests, such as the create request and the polls of `approvals().require`, or the requests of `LumoAgent.enroll`. A `traceparent` header that you set yourself on a client or a request is kept. The SDK does not depend on OpenTelemetry: it reads the API only when your application has it, and it needs no OpenTelemetry SDK package.

### Ask a human for approval

Some actions need a person's approval first. `require` creates the approval and sends a push notification to the approver's phone. It then polls until the person answers, and it redeems one use of the approval. It returns only an approved result whose use LumoAuth counted, and it throws for every other outcome. The code after the call therefore runs only after an approval, and only once for each approval.

```java
Map<String, Object> arguments = Map.of("vendor", "INV-7741", "amount", "4500.00", "currency", "USD");
try {
    ApprovalResult approval = agent.approvals().require(
        ApprovalRequest.builder("wire-2026-10-08-001", "Wire $4,500 to vendor INV-7741", "ada@acme.com")
            .impact(ApprovalImpact.HIGH)
            .call("send_wire", arguments)          // the approval counts for this call only
            .build(),
        WaitOptions.of(Duration.ofSeconds(2), Duration.ofMinutes(3)));

    sendWire(arguments);                          // approval.redemption() is the counted use
} catch (LumoAuthApprovalDeniedException e) {
    notify("Ada declined: " + e.approval().reason());
} catch (LumoAuthApprovalTimeoutException e) {
    notify("No answer within 3 minutes. The wire was not sent.");
} catch (LumoAuthApprovalNotDeliveredException e) {
    notify("Ada has no phone enrolled. Ask her to install the LumoAuth app."); // e.reason()
}
```

| Setting | Values | Default |
|---|---|---|
| `impact` | `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` | `MEDIUM` |
| `WaitOptions` | poll interval and timeout | 1.5 seconds, and 5 seconds more than the request stays open: 125 seconds, or `expiresIn` plus 5 |

| Outcome | What `require` does |
|---|---|
| The person approved and LumoAuth counted the use | Returns the result with the approval token and `redemption()` |
| The person approved and LumoAuth refused the use | Throws `LumoAuthApiException` with a `code()` such as `grant_used` or `call_mismatch` |
| The person denied | Throws `LumoAuthApprovalDeniedException` |
| The request ended with another status, an unknown status or no status | Throws `LumoAuthApprovalDeniedException`, and the message names the status |
| The request expired, the wait ended first, or the waiting thread was interrupted | Throws `LumoAuthApprovalTimeoutException` |
| The prompt reached no device | Throws `LumoAuthApprovalNotDeliveredException` and does not poll |
| A call to LumoAuth failed | Throws `LumoAuthApiException` or `LumoAuthNetworkException` |

The denial and the timeout carry the last state in `approval()`, so you can record it.

`call(name, arguments)` binds the approval to one call. The SDK computes the digest of the name and the arguments and sends it with the request, so the person approves that call and LumoAuth refuses the approval for any other. The name has 1 to 128 characters, and the arguments are a `Map`, a record or a JSON object. `CallDigest.of(name, arguments)` returns the same digest (64 hexadecimal characters) for code that redeems by itself. Write an amount of money and an integer above 2^53 as a string, because a JSON number has more than one spelling.

A third argument gets the created request before the wait starts. Use it to show the person where to answer:

```java
agent.approvals().require(request, WaitOptions.of(Duration.ofSeconds(2), Duration.ofMinutes(3)),
    created -> show("Approve this action: " + created.approvalUrl()));
```

`redeem(false)` on the builder switches the redemption of `require` off. Use it for an approval with more than one use, and for code that runs the action in another process. That code then calls `approvals().redeem` right before each run.

LumoAuth can limit how often an action runs and how many requests wait for a person. A 429 answer with the code `limit_exceeded` throws `LumoAuthLimitExceededException`, which carries `limit()` and `retryAfter()`. A 429 answer with the code `too_many_pending_approvals` throws `LumoAuthTooManyPendingApprovalsException`, which carries `scope()`, `maxPending()` and `pending()`. Both extend `LumoAuthRateLimitException`, and the SDK never repeats the request by itself.

Call `requestAndWait` when you want the outcome as a value. It never redeems. It returns the result for the statuses `approved`, `denied`, `expired` and `pending` (the wait ended first). It throws as `require` does for everything else. Check the result before you act: `approved()` is true only for an approval.

```java
ApprovalResult outcome = agent.approvals().requestAndWait(request);
if (!outcome.approved()) {
    return "The wire was not sent: " + outcome.status();
}
wire(outcome.token());
```

To poll yourself, call `create`. It returns at once with a pending result. Later, `status(token)` reads the state, and `waitFor(token)` polls until the state changes. Another process can do this with the same token. If `waitFor` returns a pending result, the wait timed out. It does not mean that the person said no.

Approvals need an agent credential. A test token from the portal is refused with 403 `test_token_not_accepted`.

Sometimes the push prompt reaches no device. Nobody can approve the action then, so the SDK never treats it as approved:

- **202 `email_fallback_sent`.** The user has no enrolled push device, or the user does not exist. LumoAuth gives the same answer in both cases. It emails the user a plain notice, and that email has no approval link. There is no approval token to poll. `create` returns a result with the status `email_fallback_sent` and a null token. Its `emailFallbackSent()` is true. `require` throws `LumoAuthApprovalNotDeliveredException` with the reason `email_fallback_sent` and does not poll.
- **428 `no_enrolled_device`.** The user has no enrolled device, and the email could not be sent. `create` and `require` throw `LumoAuthApprovalNotDeliveredException` with the reason `no_enrolled_device`.

In both cases, tell the user to check their email or install the LumoAuth app. Then try again. The exception also carries `taskId()` when the response has one.

#### Approval by the agent's owner

Leave the user out, and LumoAuth asks the owner of the agent. The owner answers in the LumoAuth app or on the page at `approvalUrl()`, so this form needs no enrolled phone.

```java
ApprovalResult approval = agent.approvals().require(
    ApprovalRequest.builder("email-summary-doc-001", "Email the summary of doc-001 to the finance team").build());
```

`create` returns `delivery()` (how the request reached the person), `approvalUrl()` and `maxUses()`. `ApprovalRequest.builder(taskId, reason).onBehalfOf("ada@acme.com")` names another user, as the three-argument form does.

#### State the action as facts and redeem the approval

An approval can state the action as facts: a type, an identifier, an amount with its currency, and how many times the action may run. The person approves these facts. Write an amount as a string, because the SDK sends the object unchanged.

```java
ApprovalResult approval = agent.approvals().require(
    ApprovalRequest.builder("refund-order-8841", "The customer reported a damaged item in order 8841")
        .impact(ApprovalImpact.HIGH)
        .expiresIn(300)
        .authorizationDetails(Map.of("type", "refunds", "actions", List.of("create"),
            "identifier", "order_8841", "amount", "50.00", "currency", "USD"))
        .build());
refund("order_8841", "50.00");                // require redeemed the amount: approval.redemption()
```

`require` redeems before it returns. For a request with a `call` it redeems the digest of the call. For a request whose facts hold an amount it redeems that amount and its currency, and LumoAuth compares them with the approved facts. For any other request it redeems one use.

To redeem yourself, build the request with `redeem(false)` or use `requestAndWait`, and call `redeem` right before the action:

```java
ApprovalRedemption use = agent.approvals().redeem(approval.token(), ApprovalRedemptionRequest.forAmount("20.00", "USD"));
refund("order_8841", "20.00");                // runs only when redeem returned
```

The status `approved` keeps its value, so code that reads only the status could run an action twice. `redeem` records one use, and it returns only when LumoAuth recorded it. Every other answer throws, and the action must not run: `LumoAuthApiException` with a `code()` such as `grant_used`, `amount_mismatch`, `call_mismatch` or `not_approved`, `LumoAuthApprovalDeniedException` for an answer that does not confirm the use, and `LumoAuthNetworkException` for a failed request. The SDK sends a redeem request once and never repeats it, because a second request spends a second use. `ApprovalRedemptionRequest.forCall(callSha256)` redeems an approval that is bound to one exact call, and `status(token)` shows `usesRemaining()` and `redeemableUntil()`.

### Use Just-in-Time permissions

A JIT task limits permissions to one unit of work. Closing the task revokes every token that was issued under it. `JitContext` is `AutoCloseable`, so a `try` block covers the whole lifecycle.

```java
try (JitContext jit = new JitContext(agent)) {
    jit.createTask(CreateTaskRequest.named("Analyse the Q4 report").onBehalfOf("ada@acme.com"));

    JitRequest grant = jit.requestPermission(
        Map.of("type", "file_access", "actions", List.of("read"), "identifier", "report_q4.pdf"),
        JitContext.RequestOptions.justification("The user asked for a Q4 summary").ttl(300));

    if (grant.approved()) {
        String token = jit.token(grant.requestId());
        HttpResponse<byte[]> file = jit.call(token, "GET", "https://files.acme.com/report_q4.pdf", null);
    }
}
```

The request is a set of RFC 9396 authorization details. A person must approve a high-risk request before LumoAuth grants it. By default `requestPermission` polls every 5 seconds for up to 5 minutes. `RequestOptions.noWait()` returns at once, and `polling(WaitOptions)` changes the timing.

`callWithEscalation(method, url, body)` makes the call first. If the resource answers 403 with an `Insufficient-Authorization-Details` challenge, it can request those permissions, wait for the decision and retry once. The called API writes that challenge, so you say what it may ask for. Without a limit, a challenge throws `LumoAuthPermissionDeniedException` and nothing is requested.

```java
jit.callWithEscalation("POST", "https://files.acme.com/reports", report,
    JitContext.RequestOptions.justification("Store the Q4 report")
        .allowedOrigins("https://files.acme.com")   // may get the agent's token
        .allowedDetails(List.of(Map.of("type", "file_access", "actions", List.of("read", "write")))));
```

The first request carries the agent's token. It goes to LumoAuth, and to the origins in `allowedOrigins`. A URL with another origin throws `LumoAuthValidationException`, and nothing is sent. An entry is an exact origin without a path, with `https`, or `http` for a loopback host. Write the origins in your code. Never build one from the URL of the call, because that URL can come from a model or from the result of a tool.

The request must be no broader than one entry of `allowedDetails`. It has the same `type`, only actions and locations that the entry names, and the same value for every other member. A request that leaves out a member of the entry, or adds one, is refused. `allowDetails((details, origin) -> …)` is a check of your own: return true to request the permission. With both, both must allow it. The URL must use `https`, or `http` for a loopback host, and the call follows no redirect.

An agent that splits its work opens a sub-task: `jit.createSubTask(parentTaskId, CreateTaskRequest.named("Summarize"))`, or `CreateTaskRequest.named(...).parentTaskId(id)` with `jit().createTask`. LumoAuth records the link between the two tasks, and `JitTask.parentTaskId()` returns it.

The lower-level `jit()` namespace offers the same steps one by one: `createTask`, `request`, `status`, `token` and `completeTask`. `jit().pending()` lists the requests that are pending review, and `jit().evaluateTask(taskId, null)` runs the risk evaluation of a task now, without closing it. Both are for the people who review requests: they need a user access token with the `jit:approve` scope.

#### Redeem a grant before the action

A JIT token stays valid until it expires, so code that only checks the token could run an action more often than the grant allows. `jit().redeem` asks LumoAuth to count one use of the grant. Call it right before the action, and run the action only when it returns.

```java
// The code that holds the JIT token: the token is the credential of this one request.
JitRedemption use = lumo.jit().redeem(JitRedemptionRequest.withToken(jitToken).call("create_refund", arguments));

// The agent itself, with the ID of its grant:
agent.jit().redeem(JitRedemptionRequest.forGrant(grantId).amount("50.00", "USD"));
```

`call(name, arguments)` sends the digest of the call, and `callSha256(digest)` sends a digest that you computed with `CallDigest.of`. `amount(value, currency)` takes the amount as a string and a currency code in upper case. With a JIT token the request carries no credential of the client and no DPoP proof. The SDK sends the request once and never repeats it. A refusal throws `LumoAuthApiException` with a `code()` such as `grant_used`, `call_mismatch`, `amount_mismatch`, `call_required`, `amount_required` or `grant_not_active`. A limit rule throws `LumoAuthLimitExceededException`, and an answer that does not confirm the use throws `LumoAuthApprovalDeniedException`.

#### Verify a JIT token on your API

An API or an MCP server that receives a JIT token (for example in `X-LumoAuth-Jit-Token`, next to the access token) verifies it locally:

```java
JitTokenVerifier verifier = JitTokenVerifier.builder().issuer("https://app.lumoauth.dev/orgs/acme-corp/api/v1").build();
JitToken jit = verifier.verify(jitHeader, accessTokenClaims);         // the verified access token of the same request
jit.covers(List.of(Map.of("type", "invoice", "actions", List.of("refund"), "identifier", "INV-1001")));
```

A JIT token is not an access token: its `typ` is `JWT`, its `aud` is the organization slug, `jit` is `true`, and the approval is in `permissions.authorization_details`. The verifier checks the signature against the organization's keys (RS, PS or ES algorithms), the issuer, the organization, `exp`, `nbf` and `iat`, and that the token belongs to the caller: its `sub` is the caller's `sub`, and its agent is the caller's agent (`act.sub` of a delegated token, else `sub`). So an agent's own approval does not work in a call that it makes for a user, and another agent can never use it. `covers` and `missing` match required entries by `type`, `actions`, `locations` and `identifier`, with `*` as a wildcard. `verify(token, expectedSubject, expectedAgent, requiredDetails)` does all of it in one call. A refusal throws `TokenVerificationException` (`invalid_jit_token` or `jit_token_not_for_caller`). The token cannot show a revocation: for an action with consequences, also introspect it.

### Act on behalf of a user

`DelegationChain` builds a chain of agency over RFC 8693 token exchange. The user consents once. The agent then holds a token that names the agent and the user. It can also give a narrower token to a sub-agent.

An agent never starts a sign-in. The person signs in to an application of your organization and consents there. The application redeems the code and holds the person's tokens, and the agent exchanges the person's access token. So the chain needs the application: its client ID, one of its registered redirect URIs, and its secret when it is confidential. The application must allow the scopes that you ask for, and the agent must hold them as capabilities. The agent needs **May act on behalf of users**.

```java
DelegationChain chain = new DelegationChain(agent,
    ConsentApplication.confidentialApplication(appClientId, "https://app.example.com/callback", appClientSecret));
    // or ConsentApplication.publicApplication(appClientId, redirectUri) for a public application

String consentUrl = chain.consentUrl("session-1", List.of("documents:read"));
// Send the person to consentUrl. Your callback receives ?code=…&state=…
chain.handleConsentCallback("session-1", code, state);

Map<String, Object> docs = chain.request("session-1", "GET", "/orgs/acme-corp/api/v1/documents", null, Map.class);
String childToken = chain.delegateToSubAgent("session-1", summariserToken, "documents:read");
List<String> actors = chain.actorChain(childToken);   // ["agent:summariser", "agent:assistant"]

chain.revoke("session-1");
```

`consentUrl` asks for `openid`, your scopes and `offline_access` (`withoutOfflineAccess()` leaves it out), with PKCE (S256) and a random `state`. `handleConsentCallback` checks the `state`, and the application redeems the code with the PKCE verifier. With the refresh token from `offline_access`, the application renews the person's token when it expires, and `revoke` revokes it at LumoAuth as the application. That ends the whole grant, including every delegated token that the agent got from it. Without an application, or for a token that you registered with `setUserToken`, `revoke` only forgets the local state: the tokens stay valid until they expire. `revokesAtServer(sessionId)` says which. The constructor `DelegationChain(agent, redirectUri)` is deprecated: it built the address with the agent's client ID, which LumoAuth refuses, so its `consentUrl` now throws `LumoAuthConfigException`.

The token that `exchange` and `request` use is bound to the agent. `request` sends it only to LumoAuth's address, and an address on another origin throws `LumoAuthValidationException`. For a token that another API accepts, bind it to that API's https URL (RFC 8707 `resource`, which becomes the token's `aud`). The chain does not keep such a token for the session:

```java
String forOrders = chain.exchangeForResource("session-1", "https://orders.example.com", "orders:read");
String forSearch = chain.delegateToSubAgentForResource("session-1", summariserToken, "https://search.example.com", "search:query");
```

A delegated token carries at most 5 actors (`DelegationResource.MAX_DELEGATION_DEPTH`). LumoAuth refuses an exchange that would add a sixth, and the chain throws `LumoAuthValidationException` ("delegation chain too deep (maximum depth: 5)") with LumoAuth's answer as its cause.

#### Token exchange in detail

`lumo.auth().tokenExchange(TokenExchangeRequest)` is the lower-level call. It declares the type of each token that it sends:

| Constant on `AuthResource` | Use it for |
|---|---|
| `TOKEN_TYPE_ACCESS_TOKEN` | An access token. This is the default. |
| `TOKEN_TYPE_JWT` | An at+jwt access token, or an external workload JWT |
| `TOKEN_TYPE_ID_TOKEN` | An OpenID Connect ID token |
| `TOKEN_TYPE_REFRESH_TOKEN` | A refresh token. It is not accepted as the subject when an agent acts for a user. |

```java
TokenResponse delegated = lumo.auth().tokenExchange(
    TokenExchangeRequest.of(userToken)
        .actorToken(agent.accessToken())
        .subjectTokenType(AuthResource.TOKEN_TYPE_ACCESS_TOKEN)
        .resource("https://api.example.com")
        .scopes(List.of("documents:read")));
```

`resource(…)` sets the RFC 8707 resource indicator. It must be an https URL, and it becomes the token's `aud`. Without it, a token for acting on a user's behalf is bound to the agent's own ID. LumoAuth does not set `aud` from `audience(…)`. `lumo.delegation().exchangeForResource(…)` is a shortcut for the same call.

An agent authenticates the exchange with its actor token. A confidential application that exchanges a user's token for a token of another API (a client exchange) authenticates itself with `client(…)`. The application needs **Enable token exchange** in its token settings.

```java
TokenResponse forInventory = lumo.auth().tokenExchange(
    TokenExchangeRequest.of(userToken)
        .resource("https://inventory.example.com")
        .scopes(List.of("inventory:read"))
        .client(ClientAuthentication.secretBasic(clientId, clientSecret)));   // or secretPost(...)
```

For `private_key_jwt`, pass `ClientAuthentication.privateKeyJwt(clientId, () -> signedAssertion())`. The SDK does not sign the assertion: sign it with your JOSE library, with `iss` and `sub` set to the client ID, `aud` set to the organization's issuer, a short `exp` and a new `jti`. The SDK calls the function once for each request, because LumoAuth accepts each `jti` once.

### Use the Token Vault

The Token Vault keeps the tokens of outside APIs (Google, GitHub, Slack, …) for your agents. An agent asks for a live token when it needs one. Refresh tokens never leave LumoAuth.

```java
List<AgentConnection> connections = agent.listConnections();      // the connections that this agent may use
ConnectionToken machine = agent.getConnectionToken("conn_7c1e9a3f5b2d4e6a8c0f1b3d");
ConnectionToken forMaya = agent.getConnectionToken("conn_7c1e9a3f5b2d4e6a8c0f1b3d", "maya@acme.com");
http.header("Authorization", "Bearer " + forMaya.accessToken());  // use it at once; never log or store it
```

For a user-delegated connection, name the user. LumoAuth issues the token only when the agent may act on behalf of users and the user allowed this agent on their account. The answers map to the usual exceptions: `grant_not_found` and `connection_not_found` are `LumoAuthNotFoundException`, `agent_not_allowed`, `delegation_not_permitted`, `delegation_not_allowed` and `connection_disabled` are `LumoAuthPermissionDeniedException`, and a spent budget is `LumoAuthBudgetExceededException`. Ask again for the next call: LumoAuth renews the token when needed.

### Attest a workload

Workload attestation gives an agent a short-lived token for the OIDC token of its runtime (GitHub Actions, GCP, AWS, Kubernetes, Azure, SPIFFE). No client secret is involved.

```java
LumoAuth lumo = LumoAuth.builder().orgId("acme-corp").apiKey(null).withoutCredential().dpop(DpopProofSigner.generate()).build();
WorkloadToken token = lumo.agents().attest("agt_0123456789abcdef", System.getenv("ACTIONS_ID_TOKEN"), "orders:read");
token.accessToken(); token.tokenType(); token.identity();     // "DPoP" when bound; the verified workload identity
```

The request carries no credential of the client. With a DPoP signer it carries a proof, and the token comes back bound to the key. The optional scopes narrow the token to some of the agent's capabilities. A token that LumoAuth cannot verify is `LumoAuthAuthenticationException` (`attestation_rejected`).

### Get a token for an MCP server

```java
String token = agent.mcpToken("https://mcp.example.com/mcp");
McpToken detail = agent.mcp().tokenDetailed("https://mcp.example.com/mcp", agent.accessToken());
detail.expiresIn(); detail.scopes();
```

`mcpToken` exchanges the agent's token for a token that is bound to one MCP server. Pass the MCP server's registered Resource URI, which is its https URL and its RFC 8707 resource identifier. The SDK sends it as `resource`, and LumoAuth sets the token's `aud` from it. The SDK also sends it as `audience`, which LumoAuth ignores. The SDK checks the URI first. When it is not an absolute http(s) URL, the SDK throws `LumoAuthValidationException` and sends nothing. LumoAuth accepts `http` only for localhost and private hosts.

The token names exactly one MCP server. It works only at that server, and LumoAuth's own API rejects it. With a DPoP signer on the agent, the exchange carries a proof and the token is bound to the key (`detail.tokenType()` is `DPoP`). A server that requires DPoP needs that.

#### Connect with the official MCP Java SDK

`LumoAuthMcpTransport` plugs the agent's credentials into the official MCP Java SDK (`io.modelcontextprotocol.sdk:mcp`, version 2). It is not a second MCP client: the SDK speaks MCP, and LumoAuth adds the credentials.

```java
McpAuthorization auth = McpAuthorization.builder(agent).build();       // or .resource("https://mcp.example.com/mcp")
HttpClientStreamableHttpTransport transport = LumoAuthMcpTransport
    .configure(HttpClientStreamableHttpTransport.builder("https://mcp.example.com").endpoint("/mcp"), auth)
    .build();
try (McpSyncClient client = McpClient.sync(transport).build()) {
    client.initialize();
    client.listTools();
}
```

Add the MCP SDK to your build; this SDK does not bring it. Each request gets the agent's MCP token for the server's resource, renewed a minute before it expires. A DPoP-bound token goes out as `DPoP` with a proof per request. On a 401, the transport replays the request at most twice: after a `use_dpop_nonce` challenge, with the server's nonce; and after a challenge with `resource_metadata`, which the transport reads once (RFC 9728). Without a configured resource, it uses the `resource` of that metadata, but only when that is the address being called: a server cannot get a token for another API this way. A 403 is not replayed. For the 2026-07-28 transport (`HttpClientMcpTransport`), the same `configure` method exists. `McpAuthorization.headersFor(method, uri)` gives the headers for any other HTTP client.

#### Check a tool call on your MCP server

Your MCP server can ask LumoAuth whether a caller may run a tool. The server asks with its own client-credentials token, which needs the scope `mcp:authorize`. Its OAuth client must also be one of the MCP server's tool authorizers. Never forward the token that the caller gave you. The MCP specification forbids this "token passthrough".

```java
// Once at startup: the MCP server's own token.
LumoAuth tokens = LumoAuth.builder().orgId("acme-corp").withoutCredential().build();
TokenResponse own = tokens.auth().clientCredentials(clientId, clientSecret, "mcp:authorize");
LumoAuth lumo = LumoAuth.builder().orgId("acme-corp").accessToken(own.accessToken()).build();

// For each tool call: the subject is the `sub` of the MCP token that you verified.
McpToolDecision d = lumo.mcp().authorizeTool("mcp_0123456789abcdef01234567", "user", sub, "search_docs");
if (!d.allowed()) {
    // refuse the tool call
}
```

The first argument is the registered MCP server ID (`mcp_...`), not its URL. The subject type is `user` or `agent`. For a user, pass the user ID from the token's `sub`. For an agent, pass the agent ID (`agt_...`) or the `sub` as it is (`agent_agt_...`). Refresh the token before it expires, or use `tokenProvider(...)` to fetch a new one.

#### Let an agent check a tool for itself

An agent can ask the same question about itself. It uses its own credential.

```java
AgentMcpToolDecision d = agent.authorizeMcpTool("mcp_0123456789abcdef01234567", "search_docs");
d.allowed(); d.agentId(); d.resource().id();   // "mcp_0123456789abcdef01234567/search_docs"
```

`lumo.agents().authorizeMcpTool(serverId, tool)` is the same call on a `LumoAuth` client.

On both calls a deny is an answer, not an error. The result has `allowed() == false`, and the SDK does not throw. Real errors throw as usual:

- a missing `mcp:authorize` scope, or a client that is not a tool authorizer, throws `LumoAuthPermissionDeniedException`;
- an unknown server throws `LumoAuthNotFoundException`;
- too many requests throw `LumoAuthRateLimitException`.

The SDK checks the input before it sends anything. The server ID and the tool must not be empty, and they must not contain `/`, `:`, `#` or `*`. They must not contain a control character either, such as a line feed, a tab or DEL; a space is allowed. Each of the two has at most 80 bytes of UTF-8, which is the unit that LumoAuth counts here: a name with accented letters reaches the limit before 80 characters. The SDK never shortens a name. When a check fails, the SDK throws `LumoAuthValidationException`.

### Get a token from another authorization server (Workload Authorization Grant)

An agent often needs a token from an authorization server that is not its own, for example the one in front of a partner's MCP server. With a [Workload Authorization Grant](https://docs.lumoauth.dev/agents/workload-authorization-grant) the agent needs no client registration and no secret there. LumoAuth signs a short statement that names the agent, the grant. The other authorization server trusts your organization and gives the agent an access token for the grant.

The agent makes two calls:

```java
LumoAgent agent = LumoAgent.fromEnvironment();

// 1. Ask LumoAuth for a grant for that authorization server
WorkloadGrant grant = agent.requestWorkloadGrant("https://auth.tickets.example");

// 2. Present the grant there and get an access token for one resource
TokenResponse token = agent.redeemWorkloadGrant(RedeemWorkloadGrantRequest
    .of(grant, "https://tickets.example/mcp")
    .tokenEndpoint("https://auth.tickets.example/oauth/token"));
String accessToken = token.accessToken();
```

Before the first call works, an administrator does two things in the portal under **AI Agents → Agents → Agent platforms**: lists the authorization server with the agents that get a grant for it, and switches **Issue grants for your own agents** on.

The argument of `requestWorkloadGrant` is the issuer identifier of the other authorization server. Pass it exactly as it is listed in the portal. A trailing slash counts. `requestWorkloadGrant(audience, scopes)` asks for some of the scopes that are listed for that server. Without scopes the grant carries all of them. The call returns a `WorkloadGrant` with `grant()`, `expiresIn()`, `scope()` and `audience()`.

`redeemWorkloadGrant` sends the grant with one resource, the API or MCP server that the token is for. The grant is the only credential of this call. The SDK sends no client ID, no secret and no API key with it. `tokenEndpoint(...)` is the token endpoint of the other authorization server, an absolute `https://` URL. The SDK sends the grant to that URL only, and it does not follow a redirect. It checks the URL before it sends anything. A URL that does not start with `https://` in lower case, or that has a fragment, a `user:password@` part or white space, throws `LumoAuthValidationException`. `http://` is accepted only for `localhost`, `127.0.0.1` and `[::1]`. Without `tokenEndpoint(...)` the grant goes to the token endpoint of your own organization. `.scopes(...)` narrows what the other server would give.

A grant is valid for a few minutes and works once. The answer never holds a refresh token. When the access token expires, request a new grant and redeem it.

Three things to know:

- Use the agent's normal token. LumoAuth refuses a grant request that comes with a scope-narrowed agent token (`LumoAgent.builder().scopes(...)` or `authenticate(scopes...)`).
- An agent with a DPoP signer (`LumoAgent.builder().dpop(...)`) sends a DPoP proof with both calls, and the access token is bound to the agent's key when the other server supports DPoP. Check `token.tokenType()`. When it is `DPoP`, send the token as `Authorization: DPoP <token>` with a proof from `agent.dpop().createProof(method, url, token.accessToken(), null)` in the `DPoP` header.
- LumoAuth answers `invalid_target` when the authorization server is not listed or the agent is not named for it, and `invalid_scope` for a scope that is not listed. Both throw `LumoAuthApiException` with that `code()`.

On a plain client the same calls are `lumo.auth().requestWorkloadGrant(subjectToken, audience)`, which takes the agent's access token, and `lumo.auth().redeemWorkloadGrant(grant, resource)`. `WorkloadGrantRequest` and `RedeemWorkloadGrantRequest` carry the options.

**Your organization as the authorization server.** When your organization accepts the agents of another platform (the platform is registered under **AI Agents → Agents → Agent platforms**), an agent of that platform redeems its grant at your token endpoint. With this SDK that is `lumo.auth().redeemWorkloadGrant(grant, resource)` on a client that is configured for your organization, without `tokenEndpoint(...)`.

### Carry a request through internal services (transaction tokens)

The entry service of a call chain exchanges the token of an incoming request for a transaction token. The token lasts a few minutes and carries the user, the scope, the purpose and the requesting workload to the services behind the entry service. The organization turns the feature on.

```java
LumoAuth lumo = LumoAuth.fromEnvironment();           // LUMOAUTH_CLIENT_ID and LUMOAUTH_CLIENT_SECRET of the entry service
TransactionToken txn = lumo.auth().requestTransactionToken(
    TransactionTokenRequest.of(incomingAccessToken).purpose("schedule-meeting").scopes("calendar:read"));
internalRequest.header("Txn-Token", txn.token());
```

An internal service verifies the token locally:

```java
TransactionTokenVerifier verifier = TransactionTokenVerifier.builder()
    .issuer("https://app.lumoauth.dev/orgs/acme-corp/api/v1")          // or .customDomain("auth.acme.com")
    .build();
TransactionTokenClaims claims = verifier.verify(request.getHeader("Txn-Token"));
claims.subject(); claims.purpose(); claims.scopes(); claims.requestingWorkload(); claims.transactionId();
```

The verifier checks the `txn_token+jwt` type, an asymmetric algorithm, the signature against the organization's keys, the issuer, the audience and the times. A refusal throws `TokenVerificationException`. A transaction token is not an access token: the SDK never sends it in an `Authorization` header, `AccessTokenVerifier` refuses it, and `TransactionTokenVerifier` refuses an access token. `scopes(...)` narrows the scope of the chain; without it the chain has the scope of the incoming token. An agent calls `agent.requestTransactionToken(...)` and authenticates as itself. Keep one verifier per service, because it holds the key cache.

### Get a token for another application (identity assertion)

With Cross App Access, an application gets an access token for another application without a second consent screen. It exchanges the user's ID token for an identity assertion (ID-JAG) that names the other application's authorization server, and it presents the assertion there. LumoAuth takes both roles, and the organization turns each one on.

```java
// At the organization where the user signed in:
IdentityAssertion assertion = lumo.auth().requestIdentityAssertion(IdentityAssertionRequest
    .of(idToken, "https://auth.wiki-app.example.com").scopes("mcp:read"));

// At the organization of the other application (a LumoAuth client that is configured for it):
TokenResponse token = wikiLumo.auth().redeemIdentityAssertion(assertion.assertion());
```

The audience is the issuer of the other authorization server, exactly as its discovery document publishes it. The SDK sends it unchanged, so a trailing slash counts. Both calls authenticate with the client ID and secret of the `LumoAuth` client, or with `client(ClientAuthentication)` on the request; without a client credential they throw `LumoAuthConfigException` before any request. An assertion works once and lasts a few minutes, and the SDK never sends it as a bearer token. The token answer has no refresh token: request a new assertion when the access token expires. With a DPoP signer on the client, `redeemIdentityAssertion` binds the access token to its key.

### Verify requests from personal agents

A personal agent is an AI assistant that calls your API for one person. It sends a `Poppy-Session` header with each request (Personal Agent Protocol). `lumo.poppy()` asks LumoAuth to verify that header. The answer names the personal agent, its user and its Session, and it names the account when the request carries an access token.

The full description of the endpoints is in [Session verification](https://docs.lumoauth.dev/agents/personal-agent-protocol-verify).

**Before you start.** Your service calls LumoAuth as one of your organization's confidential applications:

1. In the portal, open **Applications** and pick the application that your API uses.
2. Add `poppy:verify` to its allowed scopes. Without that scope, every call throws `LumoAuthPermissionDeniedException`.
3. Give the SDK the application's client ID and client secret: `clientId(...)` and `clientSecret(...)` on the builder, `LUMOAUTH_CLIENT_ID` and `LUMOAUTH_CLIENT_SECRET` in the environment, or `lumoauth.client-id` and `lumoauth.client-secret` in Spring.

The SDK sends the two values in an `Authorization: Basic` header. It does not send the API key or a bearer token on these calls.

**The public origin.** A Session header is signed for the address that the personal agent called, for example `https://shop.example.com/api/orders`. Behind a proxy or a load balancer, your server sees another host. Take the origin from your configuration, and never from the `Host` header. The origin may carry a base path.

#### Protect handlers in Spring Boot

Add the starter and Spring MVC (`spring-boot-starter-web`). Set three properties:

```yaml
lumoauth:
  org-id: acme-corp
  client-id: ${LUMOAUTH_CLIENT_ID}
  client-secret: ${LUMOAUTH_CLIENT_SECRET}
  poppy:
    public-origin: https://shop.example.com
```

Then put `@RequirePoppySession` on the handlers that personal agents call:

```java
package com.example.shop;

import io.lumoauth.model.PoppyVerification;
import io.lumoauth.spring.RequirePoppySession;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@SpringBootApplication
@RestController
public class ShopApplication {

    public static void main(String[] args) {
        SpringApplication.run(ShopApplication.class, args);
    }

    // A signed-out request is enough. Keep signed-out state, such as a cart, under the Session id.
    @RequirePoppySession
    @GetMapping("/api/catalog")
    Map<String, Object> catalog(PoppyVerification who) {
        return Map.of("session", who.session().id(), "items", List.of("stormline-shell-m", "trail-socks-3"));
    }

    // This operation needs the user's account, and an access token with the scope orders:read.
    @RequirePoppySession("orders:read")
    @GetMapping("/api/orders")
    Map<String, Object> orders(PoppyVerification who) {
        return Map.of("account", who.account().sub(), "orders", List.of("ord_1042", "ord_1077"));
    }

    @RequirePoppySession({"orders:read", "orders:write"})
    @PostMapping("/api/orders/{id}/return")
    Map<String, Object> returnOrder(@PathVariable("id") String id, PoppyVerification who) {
        return Map.of("order", id, "returned", true, "personal_agent", who.clientId());
    }
}
```

For each request to such a handler, the starter makes one call to LumoAuth:

- **Verified.** The handler runs. It can take a `PoppyVerification` parameter. The same object is the request attribute `RequirePoppySessionInterceptor.VERIFICATION_ATTRIBUTE`.
- **Refused.** The handler does not run. The personal agent gets the response that LumoAuth worded, unchanged: its status, every one of its headers and its body.
- **The call failed.** The handler does not run, and the SDK exception goes to Spring's error handling. The personal agent gets a 500 without the exception's message. Nothing of LumoAuth's answer is passed on.

| Annotation attribute | Meaning | Default |
|---|---|---|
| `value` | The scopes that the operation needs. With a scope, a request without an access token is refused. | none: a signed-out request is enough |
| `resource` | The resource identifier of your service, when it takes only tokens issued for it | none |
| `allowReplay` | `true` accepts a Session JWT that was verified before. Use it only when your service checks one request in several places. | `false` |

The annotation also works on a controller class. An annotation on a method replaces the one on its class.

The starter builds the address of each request from `lumoauth.poppy.public-origin` and the raw path of the request, with the context path. It does not use the `Host` or `X-Forwarded-*` headers, and it does not read the request body. Of the request's headers it sends LumoAuth only `Poppy-Session`, `Poppy-Version`, `Poppy-Extensions`, `Authorization` and `DPoP`.

The application does not start when a handler has `@RequirePoppySession` and `lumoauth.poppy.public-origin`, `lumoauth.client-id` or `lumoauth.client-secret` is missing.

**With Spring Security.** The security filters run before the starter's check. A personal agent has no login session and sends no CSRF token, so its routes need a filter chain that lets every request through. Do not accept bearer tokens (`oauth2ResourceServer`) on that chain: LumoAuth validates the access token as part of the verification. Otherwise Spring Security answers a wrong token itself, and the personal agent does not get LumoAuth's response.

```java
@Bean
@Order(1)
SecurityFilterChain personalAgentRoutes(HttpSecurity http) throws Exception {
    return http
        .securityMatcher("/api/**")
        .authorizeHttpRequests(requests -> requests.anyRequest().permitAll())
        .csrf(csrf -> csrf.disable())
        .build();
}
```

When you define a `SecurityFilterChain`, the starter does not add its default chain for sign-in. Define a second chain for your other pages. Spring Security adds its own security headers to every response of a chain, also to a relayed refusal.

#### Verify a request in your own code

Without the starter, call `verifyRequest` and relay a refusal yourself. This example is a complete server on the JDK's `HttpServer`:

```java
import com.sun.net.httpserver.HttpServer;
import io.lumoauth.LumoAuth;
import io.lumoauth.errors.LumoAuthException;
import io.lumoauth.model.PoppyRelayResponse;
import io.lumoauth.model.PoppyRequest;
import io.lumoauth.model.PoppyVerification;
import io.lumoauth.model.PoppyVerifyOptions;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;

public class ShopApi {

    public static void main(String[] args) throws Exception {
        LumoAuth lumo = LumoAuth.builder()
            .orgId("acme-corp")
            .clientId(System.getenv("LUMOAUTH_CLIENT_ID"))
            .clientSecret(System.getenv("LUMOAUTH_CLIENT_SECRET"))
            .build();
        String publicOrigin = System.getenv("PUBLIC_ORIGIN");          // https://shop.example.com

        HttpServer server = HttpServer.create(new InetSocketAddress(8787), 0);
        server.createContext("/api/orders", exchange -> {
            try (exchange) {
                PoppyVerification who;
                try {
                    who = lumo.poppy().verifyRequest(
                        PoppyRequest.ofMultiValue(exchange.getRequestMethod(),
                            publicOrigin + exchange.getRequestURI().getRawPath(), exchange.getRequestHeaders()),
                        PoppyVerifyOptions.of("orders:read"));
                } catch (LumoAuthException e) {
                    // About this service, not about the personal agent: log it, and pass nothing on.
                    exchange.sendResponseHeaders(500, -1);
                    return;
                }
                if (!who.active()) {
                    // The response that the personal agent must get, unchanged.
                    PoppyRelayResponse refusal = who.response();
                    refusal.headers().forEach(exchange.getResponseHeaders()::set);
                    if (refusal.hasBody()) {
                        byte[] body = refusal.bodyJson().getBytes(StandardCharsets.UTF_8);
                        exchange.getResponseHeaders().set("Content-Type", "application/json");
                        exchange.sendResponseHeaders(refusal.status(), body.length);
                        exchange.getResponseBody().write(body);
                    } else {
                        exchange.sendResponseHeaders(refusal.status(), -1);
                    }
                    return;
                }
                byte[] orders = ("{\"account\":\"" + who.account().sub() + "\",\"orders\":[\"ord_1042\"]}")
                    .getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, orders.length);
                exchange.getResponseBody().write(orders);
            }
        });
        server.start();
    }
}
```

You may pass every header of the request. The SDK sends LumoAuth only the five headers that the protocol reads, so a cookie or an API key never leaves your service. It also drops the query from the address.

In a servlet application, two helpers of the starter do the same work:

```java
PoppyVerification who = lumo.poppy().verifyRequest(
    ServletRequests.toPoppyRequest(publicOrigin, request), PoppyVerifyOptions.of("orders:read"));
if (!who.active()) {
    PoppyRelay.relay(who, response);      // status, headers and body, unchanged
    return;
}
```

A result has two forms:

| | `active()` is `true` | `active()` is `false` |
|---|---|---|
| Meaning | The request is verified | LumoAuth refused the request |
| Members | `clientId()`, `clientName()`, `userId()`, `agentId()`, `session()` (`id()`, `sid()`, `isNew()`, `startedAt()`), `signedIn()`, `account()` (`sub()`, `scope()`, `scopes()`, `aud()`, `exp()`, `tokenType()`), `version()`, `extensions()` | `error()`, `errorDescription()`, `scope()`, `response()` (`status()`, `headers()`, `body()`, `bodyJson()`) |
| What you do | Run the operation | Return `response()` unchanged, and do not run the operation |

`raw()` returns the whole answer in both forms. `account()` is null for a signed-out request.

Follow these rules:

- **Relay a refusal unchanged.** Send `response().status()`, every header of `response().headers()` and the body. Send a body as JSON with `Content-Type: application/json`. When `body()` is null, send no body and no `Content-Type`.
- **Never relay an exception.** An exception is about your own service, not about the personal agent. The cause is its credentials (401), its `poppy:verify` scope (403), the organization's switch for the protocol (404) or its own rate limit (429). It can also be the network, or an answer that the SDK does not accept. Answer the personal agent with a 5xx status and fix your configuration.
- **Verify each request once.** A Session JWT is good for one verification, and a second call with the same JWT is refused. Do not cache a result.
- **Use `account().sub()` for account data.** Never use `userId()` to find an account: the personal agent chose that value.

The SDK returns a verified result only for an answer that has exactly the documented shape. For any other 200 answer it throws `LumoAuthValidationException`.

#### Look up and end a Session

`getSessionStatus` tells you the state of a Session when the personal agent sent no request. A website that joined a browser to a Session asks it on each page request. Both calls take the personal agent's `clientId()` and the `sid()` of the Session.

```java
PoppySessionStatus status = lumo.poppy().getSessionStatus(who.clientId(), who.session().sid());
if (!status.isActive()) {
    // "ended" or "unknown": drop your cookie
} else if (!status.signedIn()) {
    // the Session continues, but its account is signed out
}

boolean ended = lumo.poppy().endSession(who.clientId(), who.session().sid());   // false: it had ended before
```

`endSession` ends one Session, for example after a fraud signal. The user stays signed in, and the personal agent starts a new Session with its next request. An unknown Session throws `LumoAuthNotFoundException`. Both calls throw `LumoAuthValidationException` for an empty argument, before any request is sent.

<a id="aauth-cryptographic-agent-identity"></a>
### Give an agent a cryptographic identity (AAuth)

With AAuth, an agent holds a key pair instead of a shared secret. The agent signs every request (RFC 9421), and each token is bound to the key (proof of possession). Anyone can find the agent's public key from its identifier.

```java
Keypair keypair = AAuthKeys.generateKeypair("key-1");      // Ed25519
// Publish keypair.jwks() at https://my-agent.example.com/.well-known/jwks.json
// Keep keypair.privateKeyPem() in your secret store

AAuthClient client = AAuthClient.builder()
    .agentIdentifier("https://my-agent.example.com")
    .privateKeyPem(System.getenv("LUMOAUTH_AGENT_PRIVATE_KEY"))
    .orgId("acme-corp")
    .build();

AAuthTokenResponse grant = client.requestAuthToken(resourceToken, "read write", agentToken);
if (grant.authorizationRequired()) {
    redirect(grant.authorizationUri());                       // a person consents in the browser
    grant = client.exchangeCode(code, redirectUri, agentToken);
}

HttpResponse<byte[]> res = client.signedRequest("POST", "https://api.example.com/v1/items", grant.authToken(), body);
```

Other `AAuthClient` methods:

- `signRequest(method, url, SignOptions)` returns the `Signature`, `Signature-Input` and `Content-Digest` headers for a request that you send yourself.
- `refresh(refreshToken, resourceToken, scope, agentToken)` and `exchangeToken(authToken, resourceToken, agentToken)` renew or exchange a token.
- `revoke(token, tokenType, agentToken)` revokes an auth token or a refresh token.
- `discoverIssuer()`, `discoverAgents()`, `discoverResource(url)` and `jwks()` read the discovery documents.

LumoAuth limits an agent token's lifetime to between 60 seconds and 24 hours. Some agent servers sign tokens with their own key. Such a token must carry `iat` and `jti` claims. Its lifetime must not exceed 24 hours. If the agent publishes a JWKS document, the document must be JSON and at most 256 KB.

### Verify AAuth tokens on a resource server

An API or MCP server that accepts agent tokens verifies them locally. `JwksCache` fetches the issuer's keys once and fetches them again when the keys rotate. It keeps them for 10 minutes at most. When a refresh fails, it uses the keys that it has until one hour after the last successful fetch.

```java
JwksCache keys = new JwksCache("https://app.lumoauth.dev/orgs/acme-corp/api/v1");   // the AAuth issuer
// With a custom domain: JwksCache.forCustomDomain("auth.acme.com"). The issuer stays the platform form.

AAuthClaims claims = AAuthVerifier.verifyAuthToken(bearer, keys.verifyOptions("https://api.example.com"));
claims.verifyProofOfPossession(new IncomingRequest(method, uri, headers, body));   // the request must be signed with the bound key

if (!claims.hasScope("write")) {
    throw new ForbiddenException();
}
claims.agent(); claims.subject(); claims.scopes();
```

On Spring MVC, `ServletRequests.toIncomingRequest(request, body)` builds the `IncomingRequest` from an `HttpServletRequest`:

```java
@PostMapping("/v1/items")
ResponseEntity<?> create(HttpServletRequest request, @RequestBody byte[] body) {
    AAuthClaims claims = AAuthVerifier.verifyAuthToken(bearer(request), keys.verifyOptions("https://api.example.com"));
    claims.verifyProofOfPossession(ServletRequests.toIncomingRequest(request, body));
    …
}
```

`verifyProofOfPossession` accepts a signature once, for 300 seconds after it was made. The signature must cover the method, the host, the path, the query when there is one, and the `Signature-Key`, `Content-Digest`, `Content-Type` and `Authorization` headers. The used signatures are kept in the memory of one process. For several replicas, pass a shared cache: `claims.verifyProofOfPossession(request, Duration.ofSeconds(300), replayCache)`.

### Call any endpoint

The namespaces cover the common calls. For any other endpoint, use the request methods. They use the same credentials, base URL and error mapping.

```java
Map<String, Object> page = lumo.requestMap("GET", lumo.orgPath("/admin/users?page=2"), null);
JsonNode node          = lumo.requestNode("POST", lumo.orgPath("/admin/invites"), Map.of("email", "new@acme.com"));
HttpResponse<byte[]> r = lumo.requestRaw("GET", lumo.orgPath("/export"), null);
MyType typed           = lumo.request("GET", lumo.orgPath("/something"), null, MyType.class);
```

An address is a path that starts with one `/` or a full `http(s)` URL. Any other value throws `LumoAuthValidationException` before a request: a path that starts with `//`, a value with a backslash in the path start or the host, and a value with a control character. The client sends its credential and its own headers only to the origin of its base URL or custom domain. A request to another origin goes out without them. A request that holds a credential or a body follows a redirect only on the same origin, also with an HTTP client of yours that follows redirects.

An ID in a path cannot be `.` or `..`. An API key or a token with a line break, another control character or a character outside ASCII throws `LumoAuthConfigException`, and the message does not show it. The timeout covers the whole answer. An answer over 32 MiB is refused, and so is a key set or a metadata document over 1 MiB.

`orgPath("/x")` returns `/orgs/{orgId}/api/v1/x`. `apiClientConfig()` returns the base path, headers and HTTP client for the generated REST client (`io.lumoauth.client`). The generated Java client is `io.lumoauth:lumoauth-api-client` on Maven Central. The HTTP client in `apiClientConfig()` follows no redirect. The generated client uses OkHttp, which follows redirects by default, so turn that off: `new OkHttpClient.Builder().followRedirects(false).followSslRedirects(false).build()`.

## Errors

Every exception is unchecked and extends `LumoAuthException`. Each one has a stable `code()`, which is the same in every LumoAuth SDK. Catch the base class to handle any failure, or catch a subclass to handle one case.

```
LumoAuthException
├── LumoAuthApiException                  any non-2xx response: statusCode(), body(), bodyAsMap(), bodyField(key)
│   ├── LumoAuthAuthenticationException   401: the credential is missing, wrong or expired; invalid_client
│   │   └── TokenVerificationException    a local token check failed (io.lumoauth.verify)
│   ├── LumoAuthPermissionDeniedException 403: the caller may not do this; requiredScopes() on a scope refusal
│   ├── LumoAuthNotFoundException         404
│   └── LumoAuthRateLimitException        429: retryAfter() is an Optional<Duration>
│       ├── LumoAuthBudgetExceededException   the agent has used its budget: 429 budget_exceeded, or checkBudget() (budget())
│       ├── LumoAuthLimitExceededException    a limit rule refused the use: 429 limit_exceeded (limit(), retryAfter())
│       └── LumoAuthTooManyPendingApprovalsException  too many requests wait for a person: 429 too_many_pending_approvals (scope(), maxPending(), pending())
├── LumoAuthValidationException           bad input, or a response that the SDK cannot use (issues())
├── LumoAuthConfigException               missing or invalid configuration
├── LumoAuthNetworkException              transport failure; getCause() is the IOException
├── LumoAuthApprovalDeniedException       a person said no (approval(); null for the device flow and CIBA)
├── LumoAuthApprovalTimeoutException      nobody answered in time (approval(); null for the device flow and CIBA)
└── LumoAuthApprovalNotDeliveredException the prompt reached no device (reason(), taskId())
```

| Exception | `code()` |
|---|---|
| `LumoAuthException` | `LUMOAUTH_ERROR` |
| `LumoAuthApiException` | the body's `code` or `error` field, else `API_ERROR` |
| `LumoAuthAuthenticationException` | `AUTHENTICATION_ERROR` unless the body names a code |
| `LumoAuthPermissionDeniedException` | `PERMISSION_DENIED` unless the body names a code |
| `LumoAuthNotFoundException` | `NOT_FOUND` unless the body names a code |
| `LumoAuthRateLimitException` | `RATE_LIMITED` unless the body names a code |
| `LumoAuthValidationException` | `VALIDATION_ERROR` |
| `LumoAuthConfigException` | `CONFIG_ERROR` |
| `LumoAuthNetworkException` | `NETWORK_ERROR` |
| `LumoAuthApprovalDeniedException` | `APPROVAL_DENIED` |
| `LumoAuthApprovalTimeoutException` | `APPROVAL_TIMEOUT` |
| `LumoAuthApprovalNotDeliveredException` | `APPROVAL_NOT_DELIVERED` |
| `LumoAuthBudgetExceededException` | `budget_exceeded` for LumoAuth's 429, `BUDGET_EXCEEDED` from `checkBudget()` |
| `LumoAuthLimitExceededException` | `limit_exceeded` |
| `LumoAuthTooManyPendingApprovalsException` | `too_many_pending_approvals` |

A scope refusal has the code `forbidden`, because the server's body sets `error: "forbidden"`. Check the exception type, not the code, to detect a denial.

Some OAuth error codes choose the exception whatever the status, so a catch keeps working when LumoAuth changes a status: `invalid_client` is `LumoAuthAuthenticationException`, `unauthorized_client` and `access_denied` are `LumoAuthPermissionDeniedException`, and `budget_exceeded` is `LumoAuthBudgetExceededException`. The polling of the device flow and CIBA throws `LumoAuthApprovalDeniedException` for `access_denied` and `LumoAuthApprovalTimeoutException` for `expired_token`. Local token checks throw `TokenVerificationException`, a `LumoAuthAuthenticationException`.

```java
try {
    List<String> slugs = lumo.permissions().listSlugs();
} catch (LumoAuthRateLimitException e) {
    e.retryAfter().ifPresent(scheduler::retryIn);
} catch (LumoAuthPermissionDeniedException e) {
    if (!e.requiredScopes().isEmpty()) {
        log.warn("sign the user in again with scopes {}", e.requiredScopes());
    }
} catch (LumoAuthApiException e) {
    log.warn("LumoAuth returned {}: {}", e.statusCode(), e.getMessage());
} catch (LumoAuthNetworkException e) {
    log.warn("LumoAuth is unreachable", e);
}
```

`requiredScopes()` returns an empty list for a plain denial and for a denial that the SDK decided locally, such as `requireCapability`.

## API reference

The tables list each method, what it does and the credential that it needs. "Any" means any credential: an API key, a user access token or an agent credential.

### `lumo.permissions()`

| Method | What it does | Credential |
|---|---|---|
| `check(permission[, options])` | Whether the principal holds a permission | any; another user needs `authz:check` |
| `checkDetailed(permission, options)` | `check` with the full answer | as `check` |
| `checkBulk(permissions[, options])` | One answer per permission | as `check` |
| `checkAny(permissions[, options])`, `checkAnyDetailed` | Whether the principal holds at least one | as `check` |
| `checkAll(permissions[, options])`, `checkAllDetailed` | Whether the principal holds all of them | as `check` |
| `list()` | Every permission of the principal | user token with `authz:read`; not an API key |
| `listSlugs()` | The slugs from `list()` | as `list()` |

### `lumo.zanzibar()`

| Method | What it does | Credential |
|---|---|---|
| `check(object, relation, subject)` | Whether the relationship exists | any; another subject needs `authz:check` |
| `checkDetailed(object, relation, subject)` | `check` with the full answer | as `check` |
| `expand(object, relation)` | The tree of subjects that hold the relation | as `check` |
| `isViewer`, `isEditor`, `isOwner`, `isMember`, `isAdmin` | `check` with that relation | as `check` |

### `lumo.abac()`

| Method | What it does | Credential |
|---|---|---|
| `check(AbacCheck)`, `isAllowed(AbacCheck)` | Evaluate your policies | user token with `abac:read`, or an agent |
| `checkBulk(List<AbacCheck>[, environment])` | Up to 100 checks in one call, under one shared environment | as `check` |
| `myAttributes()` | The caller's attributes | as `check` |
| `resourceAttributes(type, id)` | A resource's attributes | as `check` |
| `attributeDefinitions([AttributeType])` | The attribute definitions | as `check` |
| `setUserAttribute(userId, slug, value)` | Set a user attribute | user token with `abac:write` and the `abac.manage` permission |
| `setResourceAttribute(type, id, slug, value)` | Set a resource attribute | as `setUserAttribute` |

### `lumo.auth()`

| Method | What it does |
|---|---|
| `authorizationUrl(AuthorizationUrlRequest)` | Build the URL that starts sign-in |
| `exchangeCode(CodeExchangeRequest)` | Exchange an authorization code for tokens |
| `refreshToken(RefreshTokenRequest)` | Get new tokens with a refresh token |
| `clientCredentials(clientId, clientSecret, scopes...)` | Get a token for a confidential client |
| `clientCredentials(ClientAuthentication, scopes[, resource])` | The same with any client authentication, optionally for one API |
| `exchangeCode(CodeExchangeRequest, ClientAuthentication)` | Exchange a code with any client authentication |
| `tokenExchange(TokenExchangeRequest)` | RFC 8693 token exchange |
| `requestWorkloadGrant(subjectToken, audience[, scopes])`, `requestWorkloadGrant(WorkloadGrantRequest)` | Ask LumoAuth for a Workload Authorization Grant that names an agent at another authorization server |
| `redeemWorkloadGrant(grant, resource)`, `redeemWorkloadGrant(RedeemWorkloadGrantRequest)` | Present a grant at a token endpoint and get an access token; the grant is the only credential |
| `requestTransactionToken(subjectToken)`, `requestTransactionToken(TransactionTokenRequest)` | Exchange the token of an incoming request for a transaction token; verify it with `TransactionTokenVerifier.verify(token)` |
| `requestIdentityAssertion(idToken, audience)`, `requestIdentityAssertion(IdentityAssertionRequest)` | Exchange a user's ID token for an identity assertion (ID-JAG) for another authorization server |
| `redeemIdentityAssertion(assertion)`, `redeemIdentityAssertion(RedeemIdentityAssertionRequest)` | Present an identity assertion at this organization's token endpoint and get an access token |
| `revoke(RevokeRequest)` | Revoke a token |
| `userinfo([accessToken])` | Read the OpenID Connect UserInfo |
| `deviceAuthorization(DeviceAuthorizationRequest)`, `pollDeviceToken(deviceCode, TokenPollOptions)` | The device flow (RFC 8628) |
| `backchannelAuthorize(BackchannelAuthorizationRequest)`, `pollBackchannelToken(authReqId, TokenPollOptions)` | CIBA, poll mode |
| `pushAuthorizationRequest(params or requestObject, ClientAuthentication)`, `authorizationUrl(clientId, requestUri)` | PAR (RFC 9126) |
| `createRequestObject(params, SigningKey[, lifetime])` | A signed request object (JAR, RFC 9101) |
| `verifyAuthorizationResponse(responseJwt, clientId[, expectedState])` | Verify a JARM response |
| `clientAttestationHeaders(attestation, instanceKey, challenge)` | The two headers of attestation-based client authentication |
| `introspect(token[, tokenTypeHint], ClientAuthentication)` | Token introspection (RFC 7662) |
| `registerClient(metadata[, initialAccessToken])`, `getClientConfiguration(clientId, registrationAccessToken)` | Dynamic client registration (RFC 7591, RFC 7592) |

### `lumo.agents()` and `LumoAgent`

| Method | What it does | Credential |
|---|---|---|
| `ask(action[, context])`, `isAllowed(action[, context])` | Ask whether an action is allowed | agent or user |
| `authorizeMcpTool(serverId, tool)` | Ask whether this agent may run a tool on a registered MCP server; a deny returns `allowed() == false` | agent |
| `me()` | Identity, capabilities and workspace | agent, or user (a user token without `authz:read` gets no capabilities) |
| `info()`, `capabilities()`, `budget()` | UserInfo, capability list and budget of the agent | agent |
| `register(RegisterAgentRequest)` | Register a new agent | user token with `admin:agents:write` |
| `LumoAgent.identity()`, `hasCapability`, `requireCapability`, `checkBudget` | Cached identity and guard methods | agent |
| `LumoAgent.authenticate(scopes...)`, `accessToken()`, `tokenScopes()`, `tokenType()` | Token handling | agent |
| `ask(action, context, traceparent)` | Ask, with the W3C trace context of the caller | agent or user |
| `listConnections()`, `getConnectionToken(connectionId[, userId])` | Token Vault | agent |
| `attest(agentId, attestationToken, scopes...)` | Workload attestation | none (the workload's OIDC token) |
| `LumoAgent.clientAuthentication()`, `createClientAssertion()` | The agent's client authentication, a new assertion | agent |
| `LumoAgent.enroll(EnrollOptions)`, `LumoAgent.enroll(capabilities...)`, `LumoAgent.enrollment()` | Enroll this machine's agent with a code, or load the stored enrollment | none (a person approves in the portal) |
| `startEnrollment(EnrollmentRequest)`, `pollEnrollment(enrollmentCode)` | The two requests of an enrollment, for a tool with its own interface | none |
| `reportUsage(tokens, costUsd)` | Report model usage once | agent |
| `LumoAgent.trackUsage(tokens[, costUsd])`, `trackUsage(modelAnswer)`, `flushUsage()`, `reportsUsage()` | Add usage up and report it, when usage tracking is on | agent |
| `reportToolCalls(receipts)` | Send tool-call receipts; returns how many LumoAuth recorded | agent |
| `LumoAgent.startUserAuthorization(request)`, `pollUserAuthorization(authReqId)`, `requireUserAuthorization(request[, onPending])` | Ask a named user for authorization while the user is somewhere else | agent |
| `LumoAgent.requestTransactionToken(subjectToken or request)` | A transaction token, with the agent as the client | agent |
| `LumoAgent.requestWorkloadGrant(audience[, scopes])` | A Workload Authorization Grant for this agent at another authorization server | agent |
| `LumoAgent.redeemWorkloadGrant(grant, resource)`, `redeemWorkloadGrant(RedeemWorkloadGrantRequest)` | An access token for a grant, from your organization or from the token endpoint that you name | none (the grant) |

### `lumo.approvals()`

| Method | What it does | Credential |
|---|---|---|
| `create(ApprovalRequest)` | Open an approval and return at once. With no push device, the result has the status `email_fallback_sent` and no token. | agent |
| `status(token)` | Read an approval's state | any |
| `waitFor(token[, WaitOptions])` | Poll until the state changes or time runs out | any |
| `redeem(token[, ApprovalRedemptionRequest])` | Record one use of an approved request right before the action. Returns only when LumoAuth recorded the use; never repeated by the SDK. | agent |
| `require(ApprovalRequest[, WaitOptions[, onCreated]])` | Create an approval, wait, and redeem one use. Returns only an approved result with its `redemption()` and throws for every other outcome. | agent |
| `requestAndWait(ApprovalRequest[, WaitOptions[, onCreated]])` | Create an approval and wait. Returns the outcome (`approved`, `denied`, `expired`, `pending`) as a value that the caller checks. It never redeems. | agent |
| `CallDigest.of(name, arguments)` | The digest of one exact call (`call_sha256`), computed without a request | none |

### `lumo.jit()` and `JitContext`

| Method | What it does | Credential |
|---|---|---|
| `createTask`, `completeTask` | Manage a task; `CreateTaskRequest.parentTaskId(id)` makes a sub-task | agent |
| `evaluateTask` | Runs the risk evaluation of a task now, and does not close it | user token with `jit:approve` |
| `request(PermissionRequest)`, `status(id)`, `token(id)` | Request a permission, read its state, get its token | agent |
| `redeem(JitRedemptionRequest)` | Record one use of a grant right before the action. Returns only when LumoAuth recorded the use; never repeated by the SDK. | the JIT token, or agent with the grant ID |
| `pending()` | The requests that are pending review | user token with `jit:approve` |
| `JitContext.requestPermission`, `call`, `callWithEscalation`, `close` | The task lifecycle in one object | agent |

### `lumo.delegation()`, `DelegationChain` and `lumo.mcp()`

| Method | What it does |
|---|---|
| `delegation().consentUrl`, `exchangeCode`, `refreshUserToken` | The user's consent step |
| `delegation().exchange(subjectToken, actorToken, scopes...)` | Token exchange for acting on a user's behalf |
| `delegation().exchangeForResource(subjectToken, actorToken, resource, scopes)` | The same, bound to a resource |
| `DelegationResource.parseActorChain(token)`, `tokenSubject(token)` | Read the chain of actors from a token |
| `DelegationChain.consentUrl`, `handleConsentCallback`, `exchange`, `exchangeForResource`, `request`, `delegateToSubAgent`, `delegateToSubAgentForResource`, `revoke`, `revokeAll` | The whole flow in one object |
| `mcp().token(serverId[, subjectToken])`, `tokenDetailed` | A token bound to one MCP server; `serverId` is the server's registered Resource URI (its https URL) |
| `mcp().authorizeTool(serverId, subjectType, subjectId, tool)` | For an MCP server: ask whether a user or agent may run a tool. Use the server's own token with `mcp:authorize`. A deny returns `allowed() == false`. |

### `lumo.poppy()`

Every call needs the client ID and client secret of a confidential application whose allowed scopes include `poppy:verify`. See [Verify requests from personal agents](#verify-requests-from-personal-agents).

| Method | What it does |
|---|---|
| `verifyRequest(PoppyRequest[, PoppyVerifyOptions])` | Ask LumoAuth who a personal agent's request is from. Returns a `PoppyVerification`. A refusal has `active() == false` and the `response()` to relay. |
| `getSessionStatus(personalAgent, sid)` | The state of a Session as a `PoppySessionStatus`: `status()` (`active`, `ended` or `unknown`), `isActive()`, `userId()`, `agentId()`, `account()`, `signedIn()`, `lastSeenAt()` |
| `endSession(personalAgent, sid)` | End a Session. Returns `true`, or `false` when it had ended before. An unknown Session throws `LumoAuthNotFoundException`. |
| `hasCredentials()` | Whether the client has a client ID and a client secret |
| `PoppyRequest.of(method, url, headers)`, `PoppyRequest.ofMultiValue(method, url, headers)` | The request that your API received: its method, its public address and its headers |
| `PoppyVerifyOptions.of(scopes...)`, `.resource(uri)`, `.allowReplay(true)` | The scopes that the operation needs, the resource identifier of your service, and whether a replay is accepted |
| `PoppyResource.buildVerifyBody(publicOrigin, method, target, headers, options)` | The JSON body that `verifyRequest` sends for a request, built without I/O |
| `PoppyResource.incomingRequest(publicOrigin, method, target, headers)` | A `PoppyRequest` whose address is the public origin followed by the raw path of the request target |
| `PoppyResource.requirePublicOrigin(origin)` | Check a public origin when your service starts. Throws `LumoAuthConfigException` for a value that is not an http(s) address. |

In the Spring Boot starter: `@RequirePoppySession`, `RequirePoppySessionInterceptor`, `PoppyVerificationArgumentResolver`, `ServletRequests.toPoppyRequest(publicOrigin, request)` and `PoppyRelay.relay(refusal, response)`.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| 401 on an ABAC, agent or JIT call with an API key | Organization API keys work only on the admin API, client registration and the permission check routes. | Call these routes with a user access token or an agent credential. |
| `LumoAuthPermissionDeniedException` from `permissions().list()`, with `requiredScopes()` = `["authz:read"]` | The user token lacks `authz:read`, or you used an API key, which can never hold it. | Request `authz:read` at sign-in and call `list()` with the user's token. |
| `LumoAuthPermissionDeniedException` with `requiredScopes()` = `["abac:read"]` or `["jit:approve"]` | The user token lacks that scope. | Allow the scope on the client and request it at sign-in. |
| `agents().me()` returns an empty `capabilities` list | You called it with a user access token that lacks `authz:read`. | Request `authz:read`, or call `me()` with the agent's own credential. |
| 403 `INSUFFICIENT_PERMISSIONS` when you check another user with `CheckOptions.forUser` | The API key or token lacks `authz:check`. | Give the API key the `authz:check` scope. |
| 404 `SUBJECT_NOT_FOUND` from `CheckOptions.forUser` | The id is not a LumoAuth user id in this organization, for example your application's own user id or an email address. | Pass the user's LumoAuth id: the `sub` claim of that user's tokens. |
| 403 on every `@RequirePermission` check after an OIDC browser login | The checks use the application's API key, and the key lacks `authz:check`. | Give the API key the `authz:check` scope. |
| 400 from `abac().checkBulk` | Older SDK versions sent `requests` instead of `checks`. | Upgrade the SDK. |
| `LumoAuthValidationException` "carries a different context" from `abac().checkBulk` | The checks in one bulk call carry different contexts, but LumoAuth applies one environment to all of them. | Pass one shared environment with `checkBulk(checks, environment)`, or split the call. |
| `invalid_grant` from token exchange | The declared token type does not match the token. Other causes: the subject user is deactivated or blocked, the subject agent is suspended, or the subject is a JIT task token. | Declare the right type (an ID token as `TOKEN_TYPE_ID_TOKEN`), and use an active user's access token. |
| `invalid_request` when an agent exchanges a refresh token for a user | A refresh token is not accepted as the subject of an exchange on a user's behalf. | Send the user's access token or ID token instead. |
| 403 `test_token_not_accepted` from approvals | The token is a portal test token. Test tokens work only for read and ask calls. | Use the agent's real credential. |
| `LumoAuthApprovalNotDeliveredException` from `approvals().require` or `requestAndWait` | The user has no enrolled push device, so LumoAuth sent an email notice (202 `email_fallback_sent`) and created no approval. | Ask the user to enroll the LumoAuth mobile app, then retry. |
| 401 `invalid_token` from `jit().pending()` with an agent | Review endpoints accept only a person's session or user token. | Call `pending()` with a reviewer's user token that holds `jit:approve`. |
| `LumoAuthConfigException` that names `poppy:verify`, from a `lumo.poppy()` call | The client has no client ID or no client secret. | Set `clientId` and `clientSecret` (`LUMOAUTH_CLIENT_ID`, `LUMOAUTH_CLIENT_SECRET`, or `lumoauth.client-id` and `lumoauth.client-secret`). |
| `LumoAuthPermissionDeniedException` `insufficient_scope` from a `lumo.poppy()` call | The application lacks the `poppy:verify` scope. | In the portal, add `poppy:verify` to the application's allowed scopes. |
| `LumoAuthNotFoundException` from `poppy().verifyRequest` | The organization slug is wrong, or the Personal Agent Protocol is switched off for the organization. | Check `orgId`, and switch the protocol on in the portal. |
| Every request of a personal agent is refused with `invalid_session`, "signed for another URL" | The address that you sent is not the address that the personal agent called. | Set the public origin to the address that personal agents call, with its base path. |
| The application does not start: "has @RequirePoppySession, but …" | A handler has the annotation and `lumoauth.poppy.public-origin`, `lumoauth.client-id` or `lumoauth.client-secret` is missing. | Set the property that the message names. |
| `LumoAuthRateLimitException` | Too many requests, or too many failed sign-in attempts from one IP address. | Wait for `retryAfter()`, then retry. |
| `LumoAuthConfigException` at build time | A required setting is missing, such as the org ID, a credential or the agent's client ID. Or the custom domain carries a path. | Set the environment variable or the builder option that the message names. Give the custom domain as a host name. |
| 404 on every organization route of a custom domain | The client has the domain as `baseUrl`, so it sends `/orgs/{orgId}/...` paths, which a custom domain does not serve. | Set `customDomain` in place of `baseUrl`. |

## Versioning and compatibility

| | Supported |
|---|---|
| SDK version | The latest release. [Maven Central](https://central.sonatype.com/artifact/io.lumoauth/lumo-auth-java/versions) lists every version, and [`release-notes`](release-notes) describes each one. |
| Minimum LumoAuth server API | 1.0.0 |
| Java | 17, 21 and newer (CI tests on 17 and 21) |
| Spring Boot | 4.x, built against 4.1 |
| Runtime dependencies | `jackson-databind` only for the core; the starter adds `spring-boot-starter`. The core reads the OpenTelemetry API when your application has it; it is an optional dependency. |
| Java modules | Automatic-Module-Name `io.lumoauth` and `io.lumoauth.spring` |

The SDK follows semantic versioning. Changes are listed in [CHANGELOG.md](CHANGELOG.md).

## Development

You need Java 17+ and Maven 3.6.3+.

```bash
mvn verify                                             # unit tests and contract tests
python3 ../sdk-contract/scripts/gen-java-routes.py     # regenerate lumo-auth-java/.../Routes.java
mvn -P release -Dgpg.skip=true package                 # sources and javadoc jars, as Maven Central requires
```

The contract tests read [`../sdk-contract`](../sdk-contract), or the directory in `LUMO_SDK_CONTRACT`. They are skipped when neither exists. Releases follow [`playbooks/sdk-publish-maven-central.md`](../playbooks/sdk-publish-maven-central.md).

Related resources:

- [SDK overview](https://docs.lumoauth.dev/developer/sdks)
- [AI agent and MCP in five minutes](https://docs.lumoauth.dev/quickstarts/ai-agent-mcp-5min) and [Agent security](https://docs.lumoauth.dev/quickstarts/ai-agent-security)
- [`sdk-contract`](../sdk-contract): the routes, errors, features and signing vectors that every SDK is built from
- Other SDKs: [JS/TS](../sdk-js), [Python](../sdk-python), [Go](../sdk-go), [PHP](../sdk-php), [C#](../sdk-csharp)

## License

[MIT](LICENSE).
