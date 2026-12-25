package io.lumoauth.spring;

import io.lumoauth.Routes;
import io.lumoauth.internal.HttpTransport;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

/**
 * {@code lumoauth.*} configuration. The top-level keys bind from the same
 * environment variables every LumoAuth SDK reads ({@code LUMOAUTH_URL},
 * {@code LUMOAUTH_ORG_ID}, {@code LUMOAUTH_API_KEY}) through Spring's relaxed binding.
 *
 * <pre>
 * lumoauth:
 *   url: https://app.lumoauth.dev
 *   org-id: acme-corp
 *   api-key: ${LUMOAUTH_API_KEY}
 *   login:
 *     client-id: lumo_abc
 *     client-secret: ${LUMOAUTH_CLIENT_SECRET}
 * </pre>
 *
 * <p>An API that personal agents call sets {@code lumoauth.client-id}, {@code lumoauth.client-secret}
 * and {@code lumoauth.poppy.public-origin}; see {@link RequirePoppySession}.
 */
@ConfigurationProperties(prefix = "lumoauth")
public class LumoAuthProperties {

    /** LumoAuth instance URL (US: https://app.lumoauth.dev, EU: https://eu.app.lumoauth.dev). */
    private String url;

    /** Organization slug, required for org-scoped calls (ABAC, agents, JIT, approvals, OAuth). Not needed with custom-domain. */
    private String orgId;

    /**
     * The organization's custom domain: a host name or an https:// origin, for example auth.acme.com.
     * Every request then goes to that domain, no path carries /orgs/{org-id}, and the issuer is the
     * bare domain. It wins over url.
     */
    private String customDomain;

    /** Organization API key, sent as X-API-Key. Without it the LumoAuth bean can only call unauthenticated endpoints. */
    private String apiKey;

    /**
     * Client ID of a confidential application of the organization. The Personal Agent Protocol calls
     * authenticate with it, and the application's allowed scopes must include poppy:verify.
     */
    private String clientId;

    /** Client secret that belongs to client-id. */
    private String clientSecret;

    /**
     * The Resource URI of this API: the value that a client sends as resource when it asks for a token,
     * and that the token carries in aud, for example https://api.acme.com. Required when this application
     * accepts LumoAuth access tokens. A token for another audience is refused. Binds from LUMOAUTH_AUDIENCE.
     */
    private String audience;

    /** Per-request timeout. */
    private Duration timeout = Duration.ofSeconds(30);

    /** Disable TLS certificate verification. Local development against a self-signed instance only. */
    private boolean skipCertValidation;

    private final Agent agent = new Agent();
    private final Aauth aauth = new Aauth();
    private final Login login = new Login();
    private final Security security = new Security();
    private final Poppy poppy = new Poppy();

    public String getUrl() {
        return url;
    }

    public void setUrl(String url) {
        this.url = url;
    }

    public String getOrgId() {
        return orgId;
    }

    public void setOrgId(String orgId) {
        this.orgId = orgId;
    }

    public String getCustomDomain() {
        return customDomain;
    }

    public void setCustomDomain(String customDomain) {
        this.customDomain = customDomain;
    }

    public String getApiKey() {
        return apiKey;
    }

    public void setApiKey(String apiKey) {
        this.apiKey = apiKey;
    }

    public String getClientId() {
        return clientId;
    }

    public void setClientId(String clientId) {
        this.clientId = clientId;
    }

    public String getClientSecret() {
        return clientSecret;
    }

    public void setClientSecret(String clientSecret) {
        this.clientSecret = clientSecret;
    }

    public String getAudience() {
        return audience;
    }

    public void setAudience(String audience) {
        this.audience = audience;
    }

    public Duration getTimeout() {
        return timeout;
    }

    public void setTimeout(Duration timeout) {
        this.timeout = timeout;
    }

    public boolean isSkipCertValidation() {
        return skipCertValidation;
    }

    public void setSkipCertValidation(boolean skipCertValidation) {
        this.skipCertValidation = skipCertValidation;
    }

    public Agent getAgent() {
        return agent;
    }

    public Aauth getAauth() {
        return aauth;
    }

    public Login getLogin() {
        return login;
    }

    public Security getSecurity() {
        return security;
    }

    public Poppy getPoppy() {
        return poppy;
    }

    /**
     * The organization's OAuth / OIDC issuer: {@code {url}/orgs/{orgId}/api/v1} on the platform host,
     * the bare domain with a custom domain. The AAuth issuer is another value: it keeps the platform
     * form on every host ({@code AAuthClient.issuer()}).
     */
    public String issuer() {
        String domain = HttpTransport.normalizeCustomDomain(customDomain);
        if (domain != null) {
            return domain;
        }
        String base = url == null || url.isBlank() ? io.lumoauth.LumoAuth.DEFAULT_BASE_URL : url;
        while (base.endsWith("/")) {
            base = base.substring(0, base.length() - 1);
        }
        return base + "/orgs/" + orgId + "/api/v1";
    }

    /** Personal Agent Protocol: handlers annotated with {@code @RequirePoppySession}. */
    public static class Poppy {
        /**
         * The address that personal agents call, for example https://shop.example.com. It may carry a
         * base path. Required as soon as a handler has @RequirePoppySession. The starter builds the
         * address of each request from it and never from the Host or X-Forwarded-* headers.
         */
        private String publicOrigin;

        public String getPublicOrigin() {
            return publicOrigin;
        }

        public void setPublicOrigin(String publicOrigin) {
            this.publicOrigin = publicOrigin;
        }
    }

    /**
     * The base address of the organization's API, where its OAuth endpoints and key set live. On the
     * platform host it is the issuer. With a custom domain it is {@code https://<domain>/api/v1}.
     */
    public String apiBaseUrl() {
        String domain = HttpTransport.normalizeCustomDomain(customDomain);
        return domain != null ? domain + HttpTransport.customDomainPath(Routes.ORG_SCOPED_PREFIX) : issuer();
    }

    /** An AI agent acting under its own OAuth client-credentials identity (creates a {@code LumoAgent} bean). */
    public static class Agent {
        /** The client ID that the agent sends to the token endpoint (LUMOAUTH_AGENT_CLIENT_ID). An enrolled agent needs none. */
        private String clientId;
        /** The agent's client secret (LUMOAUTH_AGENT_CLIENT_SECRET). */
        private String clientSecret;
        /** The key of an agent with the API key identity type (LUMOAUTH_AGENT_API_KEY). It replaces the client ID and the secret. */
        private String apiKey;
        /** PEM private key of an agent with the Private key JWT identity type (LUMOAUTH_AGENT_PRIVATE_KEY). */
        private String privateKey;
        /** The kid of the registered public key of that agent (LUMOAUTH_AGENT_KEY_ID). */
        private String keyId;
        /**
         * Name of the stored enrollment that the agent loads when it has no secret and no key
         * (LUMOAUTH_AGENT_PROFILE). Setting it creates the LumoAgent bean for an enrolled agent.
         */
        private String profile;
        /**
         * Whether the agent reports the model usage that the application hands to trackUsage. Unset:
         * LUMOAUTH_REPORT_USAGE decides, and without it nothing is reported.
         */
        private Boolean reportUsage;
        /** Scopes requested at authentication; empty for the agent's registered defaults. */
        private List<String> scopes = new ArrayList<>();
        /** OAuth callback for the delegation consent flow. */
        private String redirectUri;

        public String getClientId() {
            return clientId;
        }

        public void setClientId(String clientId) {
            this.clientId = clientId;
        }

        public String getClientSecret() {
            return clientSecret;
        }

        public void setClientSecret(String clientSecret) {
            this.clientSecret = clientSecret;
        }

        public String getApiKey() {
            return apiKey;
        }

        public void setApiKey(String apiKey) {
            this.apiKey = apiKey;
        }

        public String getPrivateKey() {
            return privateKey;
        }

        public void setPrivateKey(String privateKey) {
            this.privateKey = privateKey;
        }

        public String getKeyId() {
            return keyId;
        }

        public void setKeyId(String keyId) {
            this.keyId = keyId;
        }

        public String getProfile() {
            return profile;
        }

        public void setProfile(String profile) {
            this.profile = profile;
        }

        public Boolean getReportUsage() {
            return reportUsage;
        }

        public void setReportUsage(Boolean reportUsage) {
            this.reportUsage = reportUsage;
        }

        public List<String> getScopes() {
            return scopes;
        }

        public void setScopes(List<String> scopes) {
            this.scopes = scopes;
        }

        public String getRedirectUri() {
            return redirectUri;
        }

        public void setRedirectUri(String redirectUri) {
            this.redirectUri = redirectUri;
        }
    }

    /** An AAuth agent with a signing key (creates an {@code AAuthClient} bean). */
    public static class Aauth {
        /** The HTTPS URL uniquely identifying the agent. */
        private String agentIdentifier;
        /** The agent's Ed25519 (PKCS#8) or RSA private key, PEM. */
        private String privateKeyPem;
        /** The key ID registered with LumoAuth. */
        private String kid = "key-1";
        /**
         * The organization's AAuth issuer, https://app.lumoauth.dev/orgs/{org-id}/api/v1. Optional:
         * with custom-domain the client otherwise reads it from the AAuth issuer metadata document.
         */
        private String issuer;

        public String getAgentIdentifier() {
            return agentIdentifier;
        }

        public void setAgentIdentifier(String agentIdentifier) {
            this.agentIdentifier = agentIdentifier;
        }

        public String getPrivateKeyPem() {
            return privateKeyPem;
        }

        public void setPrivateKeyPem(String privateKeyPem) {
            this.privateKeyPem = privateKeyPem;
        }

        public String getIssuer() {
            return issuer;
        }

        public void setIssuer(String issuer) {
            this.issuer = issuer;
        }

        public String getKid() {
            return kid;
        }

        public void setKid(String kid) {
            this.kid = kid;
        }
    }

    /** Browser sign-in through Spring Security's OIDC login (creates a ClientRegistration named "lumoauth"). */
    public static class Login {
        /** The web application's OAuth client ID. Setting it enables login. */
        private String clientId;
        /** The client secret; omit for a public client, which relies on PKCE alone. */
        private String clientSecret;
        /** Requested scopes. */
        private List<String> scopes = new ArrayList<>(List.of("openid", "profile", "email"));
        /** The registration ID, which forms the login URL: /oauth2/authorization/{registration-id}. */
        private String registrationId = "lumoauth";
        /** Where users land after signing in, when the starter's default filter chain is used. */
        private String successUrl = "/";
        /** Paths everyone may reach without signing in, when the starter's default filter chain is used. */
        private List<String> permitAll = new ArrayList<>(List.of("/", "/error", "/favicon.ico"));
        /** Whether the starter contributes a default SecurityFilterChain (login + bearer tokens) when the app defines none. */
        private boolean defaultFilterChain = true;
        /**
         * Whether sign-out in the starter's default filter chain also ends the LumoAuth session (OpenID Connect
         * RP-initiated logout through the end-session endpoint of the client registration).
         */
        private boolean rpInitiatedLogout = true;
        /**
         * Where LumoAuth sends the browser after it ended the session. It must be one of the application's
         * post-logout redirect URIs in LumoAuth. {baseUrl} is the address of this app.
         */
        private String postLogoutRedirectUri = "{baseUrl}/";
        /**
         * Whether sign-in pushes each authorization request to LumoAuth first (RFC 9126), so the browser
         * carries only the client ID and a request reference. Needed for an application with "Require PAR"
         * or a FAPI profile. Spring Security 7.1 has no client-side PAR switch of its own.
         */
        private boolean usePar;
        /**
         * The application's private key (PEM: PKCS#8, PKCS#1 or SEC 1). With it the application
         * authenticates with private_key_jwt at the PAR, token and refresh requests instead of a client
         * secret, and it signs request objects with sign-requests. Register its public key on the application.
         */
        private String privateKey;
        /** The kid of the registered public key of private-key. */
        private String keyId;
        /** The JWS algorithm of private-key: ES256 for a P-256 key by default; an RSA key may use PS256 (FAPI). */
        private String keyAlgorithm;
        /** Whether each authorization request is signed with private-key (a request object, RFC 9101). */
        private boolean signRequests;
        /** The response_mode of the authorization request. jwt (JARM) makes LumoAuth sign the response, which the starter verifies. */
        private String responseMode;
        /**
         * RFC 9396 authorization details asked for at each sign-in, as a JSON array of objects that each have a
         * "type", for example [{"type":"payment_initiation","actions":["initiate"]}]. What LumoAuth granted is on
         * the signed-in user (LumoAuthOidcUser).
         */
        private String authorizationDetails;
        /**
         * Whether the tokens of the sign-in are bound to a DPoP key (RFC 9449): PAR, the code exchange and the
         * refresh carry a proof, and the session's calls present the token with a proof.
         */
        private boolean dpop;
        /**
         * The DPoP private key (PEM). Without it each instance of the app generates a key at start; set it
         * when the sessions are shared between instances, because a bound token works only with its key.
         */
        private String dpopPrivateKey;

        public boolean isUsePar() {
            return usePar;
        }

        public void setUsePar(boolean usePar) {
            this.usePar = usePar;
        }

        public String getPrivateKey() {
            return privateKey;
        }

        public void setPrivateKey(String privateKey) {
            this.privateKey = privateKey;
        }

        public String getKeyId() {
            return keyId;
        }

        public void setKeyId(String keyId) {
            this.keyId = keyId;
        }

        public String getKeyAlgorithm() {
            return keyAlgorithm;
        }

        public void setKeyAlgorithm(String keyAlgorithm) {
            this.keyAlgorithm = keyAlgorithm;
        }

        public boolean isSignRequests() {
            return signRequests;
        }

        public void setSignRequests(boolean signRequests) {
            this.signRequests = signRequests;
        }

        public String getResponseMode() {
            return responseMode;
        }

        public void setResponseMode(String responseMode) {
            this.responseMode = responseMode;
        }

        public String getAuthorizationDetails() {
            return authorizationDetails;
        }

        public void setAuthorizationDetails(String authorizationDetails) {
            this.authorizationDetails = authorizationDetails;
        }

        public boolean isDpop() {
            return dpop;
        }

        public void setDpop(boolean dpop) {
            this.dpop = dpop;
        }

        public String getDpopPrivateKey() {
            return dpopPrivateKey;
        }

        public void setDpopPrivateKey(String dpopPrivateKey) {
            this.dpopPrivateKey = dpopPrivateKey;
        }

        public String getClientId() {
            return clientId;
        }

        public void setClientId(String clientId) {
            this.clientId = clientId;
        }

        public String getClientSecret() {
            return clientSecret;
        }

        public void setClientSecret(String clientSecret) {
            this.clientSecret = clientSecret;
        }

        public List<String> getScopes() {
            return scopes;
        }

        public void setScopes(List<String> scopes) {
            this.scopes = scopes;
        }

        public String getRegistrationId() {
            return registrationId;
        }

        public void setRegistrationId(String registrationId) {
            this.registrationId = registrationId;
        }

        public String getSuccessUrl() {
            return successUrl;
        }

        public void setSuccessUrl(String successUrl) {
            this.successUrl = successUrl;
        }

        public List<String> getPermitAll() {
            return permitAll;
        }

        public void setPermitAll(List<String> permitAll) {
            this.permitAll = permitAll;
        }

        public boolean isDefaultFilterChain() {
            return defaultFilterChain;
        }

        public void setDefaultFilterChain(boolean defaultFilterChain) {
            this.defaultFilterChain = defaultFilterChain;
        }

        public boolean isRpInitiatedLogout() {
            return rpInitiatedLogout;
        }

        public void setRpInitiatedLogout(boolean rpInitiatedLogout) {
            this.rpInitiatedLogout = rpInitiatedLogout;
        }

        public String getPostLogoutRedirectUri() {
            return postLogoutRedirectUri;
        }

        public void setPostLogoutRedirectUri(String postLogoutRedirectUri) {
            this.postLogoutRedirectUri = postLogoutRedirectUri;
        }
    }

    /** Spring Security integration for bearer tokens and method security. */
    public static class Security {
        /**
         * Accept LumoAuth access tokens on this application's routes. The starter verifies each token
         * locally (signature, issuer, expiry and the audience lumoauth.audience). Set false for an
         * application that accepts no LumoAuth access tokens; set true to require the audience also in
         * an application that signs people in.
         */
        private boolean bearerTokens = true;
        /** Scopes that every access token must carry. A request without one of them gets 403 insufficient_scope. */
        private List<String> requiredScopes = new ArrayList<>();
        /** Refuse every access token that is not bound to a key with DPoP. */
        private boolean requireDpop;
        /**
         * The address that clients call, for example https://api.acme.com. The starter builds the URL of a
         * request from it when it checks a DPoP proof. Set it when the application runs behind a proxy.
         * Without it the starter uses the URL of the request, and then lumoauth.poppy.public-origin when that is set.
         */
        private String publicOrigin;
        /**
         * The address of this API's protected resource metadata (RFC 9728), for example
         * https://api.acme.com/.well-known/oauth-protected-resource. When it is set, every 401 names it in
         * WWW-Authenticate as resource_metadata, and a client reads there which issuer protects this API.
         */
        private String resourceMetadataUrl;
        /**
         * Authority prefix for the roles claim. A role becomes the prefix followed by its slug in lower case
         * ({@code ROLE_account-manager}); see {@link LumoAuthRoles}.
         */
        private String roleAuthorityPrefix = "ROLE_";
        /** Authority prefix for agent capabilities. */
        private String capabilityAuthorityPrefix = "CAPABILITY_";
        /**
         * Also list the caller's permissions and grant each as PERMISSION_{slug} (one extra request for each
         * request with a token). It works only for a token whose aud also names LumoAuth's own API.
         */
        private boolean permissionsAsAuthorities;
        /** Authority prefix for permissions when permissions-as-authorities is on. */
        private String permissionAuthorityPrefix = "PERMISSION_";

        public boolean isBearerTokens() {
            return bearerTokens;
        }

        public List<String> getRequiredScopes() {
            return requiredScopes;
        }

        public void setRequiredScopes(List<String> requiredScopes) {
            this.requiredScopes = requiredScopes == null ? new ArrayList<>() : requiredScopes;
        }

        public boolean isRequireDpop() {
            return requireDpop;
        }

        public void setRequireDpop(boolean requireDpop) {
            this.requireDpop = requireDpop;
        }

        public String getResourceMetadataUrl() {
            return resourceMetadataUrl;
        }

        public void setResourceMetadataUrl(String resourceMetadataUrl) {
            this.resourceMetadataUrl = resourceMetadataUrl;
        }

        public String getPublicOrigin() {
            return publicOrigin;
        }

        public void setPublicOrigin(String publicOrigin) {
            this.publicOrigin = publicOrigin;
        }

        public void setBearerTokens(boolean bearerTokens) {
            this.bearerTokens = bearerTokens;
        }

        public String getRoleAuthorityPrefix() {
            return roleAuthorityPrefix;
        }

        public void setRoleAuthorityPrefix(String roleAuthorityPrefix) {
            this.roleAuthorityPrefix = roleAuthorityPrefix;
        }

        public String getCapabilityAuthorityPrefix() {
            return capabilityAuthorityPrefix;
        }

        public void setCapabilityAuthorityPrefix(String capabilityAuthorityPrefix) {
            this.capabilityAuthorityPrefix = capabilityAuthorityPrefix;
        }

        public boolean isPermissionsAsAuthorities() {
            return permissionsAsAuthorities;
        }

        public void setPermissionsAsAuthorities(boolean permissionsAsAuthorities) {
            this.permissionsAsAuthorities = permissionsAsAuthorities;
        }

        public String getPermissionAuthorityPrefix() {
            return permissionAuthorityPrefix;
        }

        public void setPermissionAuthorityPrefix(String permissionAuthorityPrefix) {
            this.permissionAuthorityPrefix = permissionAuthorityPrefix;
        }
    }
}
