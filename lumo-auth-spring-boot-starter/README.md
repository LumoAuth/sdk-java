# lumo-auth-spring-boot-starter

Spring Boot 4 auto-configuration for the LumoAuth Java SDK: `io.lumoauth:lumo-auth-spring-boot-starter`. It is built against Spring Boot 4.1 and brings in `lumo-auth-java`.

The starter creates the SDK clients as beans. It can also sign users in, accept LumoAuth access tokens for your API, check permissions on your methods and verify the requests that personal agents send to your API. The [Spring Boot section](../README.md#spring-boot-starter) of the repository README covers each feature in detail.

## Install

The artifact is on Maven Central. Add the dependency:

```xml
<dependency>
  <groupId>io.lumoauth</groupId>
  <artifactId>lumo-auth-spring-boot-starter</artifactId>
  <version>[0,)</version>
</dependency>
```

The range resolves the latest release. In Gradle, use `implementation("io.lumoauth:lumo-auth-spring-boot-starter:latest.release")`. For reproducible builds, replace the range with the version that your build resolved; `mvn dependency:list` prints it. [Maven Central](https://central.sonatype.com/artifact/io.lumoauth/lumo-auth-spring-boot-starter/versions) lists every version.

## Quick start

```yaml
lumoauth:
  url: https://app.lumoauth.dev
  org-id: acme-corp
  api-key: ${LUMOAUTH_API_KEY}
  login:
    client-id: lumo_abc
    client-secret: ${LUMOAUTH_CLIENT_SECRET}
```

```java
@Service
class InvoiceService {
    @RequirePermission("invoice.approve")
    public void approve(String id) { /* ... */ }
}
```

An organization with its own domain sets `lumoauth.custom-domain: auth.acme.com` in place of `url` and `org-id`. Every bean then uses the domain: the clients, the verifier for access tokens, the registration for sign-in and the health indicator. No path has an `/orgs/...` segment, and the OAuth and OpenID Connect issuer is the bare domain. The AAuth issuer keeps the platform form: the `AAuthClient` bean reads it from the AAuth issuer metadata document, or takes `lumoauth.aauth.issuer`. See [Use a custom domain](../README.md#use-a-custom-domain).

The `lumoauth.url`, `org-id`, `custom-domain` and `api-key` properties also bind from `LUMOAUTH_URL`, `LUMOAUTH_ORG_ID`, `LUMOAUTH_CUSTOM_DOMAIN` and `LUMOAUTH_API_KEY`. The `client-id` and `client-secret` properties bind from `LUMOAUTH_CLIENT_ID` and `LUMOAUTH_CLIENT_SECRET`.

## Accept access tokens on your API

Add `spring-boot-starter-oauth2-resource-server` and set the audience of your API:

```yaml
lumoauth:
  org-id: acme-corp
  audience: https://api.acme.com     # or the environment variable LUMOAUTH_AUDIENCE
```

The audience is the Resource URI of your API: the value that a client sends as `resource` when it asks for a token. The starter verifies each access token in your application (signature, issuer, expiry, token type and audience). It refuses a token for another audience, also when LumoAuth signed it, and it never asks UserInfo whether a token is valid. A DPoP-bound token needs the `DPoP` scheme and a valid proof. Set `lumoauth.security.resource-metadata-url` to the address of your API's protected resource metadata (RFC 9728), and every 401 names it as `resource_metadata` in `WWW-Authenticate`.

The audience is required as soon as the application accepts access tokens. An API without `lumoauth.audience` does not start, and the failure report names the property. An application that only signs people in (`lumoauth.login.client-id`) needs no audience and accepts no access tokens. `lumoauth.security.bearer-tokens=false` turns the support off. The guide [Protect an API with access tokens](../README.md#protect-an-api-with-access-tokens) gives the exact rule, the answers to a refused request, the authorities of the principal and the set-up for your own `SecurityFilterChain` (`LumoAuthAccessTokens.configure(http)`).

`@RequirePermission` checks run with the API key and name the caller, for an access token and for an OIDC browser login. The API key needs the `authz:check` scope.

ABAC checks (`@lumo.abac` and `hasPermission(#id, 'type', 'action')`) never use the API key, because LumoAuth refuses it on the ABAC routes. They send the user's own access token as a bearer token. With a request that carries an access token, that is the incoming token when it also names LumoAuth's API in `aud`. After an OIDC login, it is the access token that Spring Security stored for the login, refreshed when it has expired. That token needs the `abac:read` scope, so the login scopes must include it:

```yaml
lumoauth:
  login:
    scopes: [openid, profile, email, abac:read]
```

With Spring's own client registration, set the same scope there:

```properties
spring.security.oauth2.client.registration.lumoauth.scope=openid,profile,email,abac:read
```

When no user access token is available, the ABAC check returns `false` and logs why. A `UserAccessTokenResolver` bean replaces the default token lookup.

## Verify requests from personal agents

A personal agent sends a `Poppy-Session` header to your API (Personal Agent Protocol). `@RequirePoppySession` asks LumoAuth to verify that header before the handler runs. It needs Spring MVC (`spring-boot-starter-web`).

```yaml
lumoauth:
  org-id: acme-corp
  client-id: ${LUMOAUTH_CLIENT_ID}           # a confidential application whose allowed scopes include poppy:verify
  client-secret: ${LUMOAUTH_CLIENT_SECRET}
  poppy:
    public-origin: https://shop.example.com  # the address that personal agents call
```

```java
@RestController
class OrdersApi {

    @RequirePoppySession                          // a signed-out request is enough
    @GetMapping("/api/catalog")
    List<String> catalog(PoppyVerification who) {
        return catalogFor(who.session().id());
    }

    @RequirePoppySession("orders:read")           // the user's account with this scope
    @GetMapping("/api/orders")
    List<String> orders(PoppyVerification who) {
        return ordersOf(who.account().sub());
    }
}
```

- **Verified:** the handler runs. It can take a `PoppyVerification` parameter, and the same object is the request attribute `RequirePoppySessionInterceptor.VERIFICATION_ATTRIBUTE`.
- **Refused:** the handler does not run. The personal agent gets LumoAuth's response unchanged: status, headers and body.
- **The call to LumoAuth failed:** the handler does not run. The exception goes to Spring's error handling, and the personal agent gets a 500 without the exception's message.

The annotation takes the scopes as its value, plus `resource` and `allowReplay`. It also works on a controller class.

The starter builds the address of each request from `lumoauth.poppy.public-origin` and the raw request path, with the context path. It never uses the `Host` or `X-Forwarded-*` headers. The application does not start when a handler has the annotation and `lumoauth.poppy.public-origin`, `lumoauth.client-id` or `lumoauth.client-secret` is missing.

With Spring Security, let the routes of personal agents through (`permitAll`), switch CSRF protection off for them and do not accept bearer tokens on them. LumoAuth validates the access token as part of the verification.

To verify in your own code, call `lumo.poppy().verifyRequest(ServletRequests.toPoppyRequest(publicOrigin, request), options)`, and write a refusal with `PoppyRelay.relay(who, response)`.

The guide [Verify requests from personal agents](../README.md#verify-requests-from-personal-agents) covers the result, the rules for Spring Security, the Session lookup and ending a Session. The endpoints are described in [Session verification](https://docs.lumoauth.dev/agents/personal-agent-protocol-verify).

## What each auto-configuration provides

| Auto-configuration | Provides | Needs on the classpath |
|---|---|---|
| `LumoAuthAutoConfiguration` | `LumoAuth`, `LumoAgent` and `AAuthClient` beans | nothing extra |
| `LumoAuthSecurityAutoConfiguration` | The `@lumo` SpEL bean, a `PermissionEvaluator` and `@RequirePermission` | Spring Security |
| `LumoAuthResourceServerAutoConfiguration` | Verification of access tokens for `lumoauth.audience`: the `LumoAuthAccessTokens` bean, an `AccessTokenVerifier`, an `OpaqueTokenIntrospector` and a default `SecurityFilterChain` for an API | Spring Security and `spring-boot-starter-oauth2-resource-server` |
| `LumoAuthLoginAutoConfiguration` | The `ClientRegistration` "lumoauth" and a default `SecurityFilterChain` | `spring-boot-starter-oauth2-client` |
| `LumoAuthHealthAutoConfiguration` | `/actuator/health/lumoauth` | Spring Boot Actuator |
| `LumoAuthPoppyAutoConfiguration` | `@RequirePoppySession` and the `PoppyVerification` handler parameter | Spring MVC |

The security dependencies are optional. Add `spring-boot-starter-oauth2-client` for sign-in, and `spring-boot-starter-oauth2-resource-server` for access tokens. The matching auto-configuration then turns on. If you define your own bean of a provided type, the starter does not create one.

## Properties

Your IDE completes and documents every `lumoauth.*` key, because the starter includes configuration metadata. `LumoAuthProperties` holds the same list. The [property reference](../README.md#configure) in the repository README gives the defaults.

When the app lists the signed-in user's permissions or reads roles from `agents().me()`, add `authz:read` to `lumoauth.login.scopes`.
