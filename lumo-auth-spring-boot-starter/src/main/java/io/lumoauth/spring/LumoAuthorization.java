package io.lumoauth.spring;

import io.lumoauth.LumoAuth;
import io.lumoauth.errors.LumoAuthApiException;
import io.lumoauth.errors.LumoAuthConfigException;
import io.lumoauth.errors.LumoAuthException;
import io.lumoauth.errors.LumoAuthNetworkException;
import io.lumoauth.errors.LumoAuthPermissionDeniedException;
import io.lumoauth.model.AbacCheck;
import io.lumoauth.model.CheckOptions;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.AuthenticationCredentialsNotFoundException;
import org.springframework.security.authentication.InsufficientAuthenticationException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.ClaimAccessor;
import org.springframework.security.oauth2.core.OAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.core.OAuth2Token;

import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BooleanSupplier;
import java.util.function.Predicate;

/**
 * Authorization checks for the current Spring Security principal, registered
 * as the bean {@code lumo} so they read naturally from SpEL:
 *
 * <pre>{@code
 * @PreAuthorize("@lumo.can('document.edit')")
 * @PreAuthorize("@lumo.canAny('document.edit', 'document.admin')")
 * @PreAuthorize("@lumo.isViewer('document:' + #id)")
 * @PreAuthorize("@lumo.abac('document', 'read', #id)")
 * }</pre>
 *
 * The checks run with the application's API key and name the principal as the checked subject:
 * the {@code sub} is the LumoAuth user id, and an {@code agent_<id>} sub becomes an
 * agent subject. That API key needs the {@code authz:check} scope;
 * without it every guarded request gets 502 and the reason is logged.
 * This holds for an OIDC browser login and for a request with an access token for this API
 * ({@code lumoauth.audience}): LumoAuth's own API does not accept a token that was issued for another API.
 * One case differs. When the caller's access token also names LumoAuth's API in {@code aud} and is
 * not DPoP-bound, the checks run under that token and need no API key.
 *
 * <p>{@link #abac} is different: LumoAuth refuses the API key on the ABAC routes. An ABAC check
 * always runs under the user's own access token, which needs the {@code abac:read} scope. For an
 * OIDC browser login, it is the access token of the login's {@code OAuth2AuthorizedClient}, found by the
 * {@link UserAccessTokenResolver}. For a request with an access token, it is that token when the token
 * also names LumoAuth's API in {@code aud}. When no such token is available, the check is denied
 * ({@code false}) and the reason is logged.
 *
 * <p>A check passes only when LumoAuth answers {@code "allowed": true}. When LumoAuth gives no decision,
 * the check throws a {@link LumoAuthNoDecisionException}, and the starter answers the request with 503
 * (LumoAuth could not answer) or 502 (LumoAuth refused the application's API key or request). A refused
 * caller's token gives 401. See {@link #refusalsAsDecisions}.
 */
public class LumoAuthorization {

    /** LumoAuth issues agent tokens and userinfo with {@code sub = "agent_" + agentId}. */
    private static final String AGENT_SUB_PREFIX = "agent_";

    private static final Log log = LogFactory.getLog(LumoAuthorization.class);

    private final LumoAuth lumo;
    private final UserAccessTokenResolver userTokens;
    private final io.lumoauth.jose.DpopProofSigner sessionDpop;
    private final AtomicBoolean warnedNoUserToken = new AtomicBoolean();

    public LumoAuthorization(LumoAuth lumo) {
        this(lumo, UserAccessTokenResolver.NONE);
    }

    /** @param userTokens finds the user's access token for ABAC checks after an OIDC browser login */
    public LumoAuthorization(LumoAuth lumo, UserAccessTokenResolver userTokens) {
        this(lumo, userTokens, null);
    }

    /**
     * @param sessionDpop the DPoP key that the browser sign-in binds its tokens to ({@code lumoauth.login.dpop});
     *                    a check with the session's token then presents it as {@code DPoP} with a proof
     */
    public LumoAuthorization(LumoAuth lumo, UserAccessTokenResolver userTokens, io.lumoauth.jose.DpopProofSigner sessionDpop) {
        this.lumo = lumo;
        this.userTokens = userTokens == null ? UserAccessTokenResolver.NONE : userTokens;
        this.sessionDpop = sessionDpop;
    }

    /** Whether the current principal holds a permission. */
    public boolean can(String permission) {
        return decide("permission " + permission, p -> p.client().permissions().check(permission, p.options()));
    }

    /** Whether the current principal holds every permission. */
    public boolean canAll(String... permissions) {
        return decide("permissions " + String.join(", ", permissions),
            p -> p.client().permissions().checkAll(Arrays.asList(permissions), p.options()));
    }

    /** Whether the current principal holds at least one permission. */
    public boolean canAny(String... permissions) {
        return decide("permissions " + String.join(", ", permissions),
            p -> p.client().permissions().checkAny(Arrays.asList(permissions), p.options()));
    }

    /** Whether {@code user:<principal>} has a relation to an object ("document:123"). */
    public boolean relation(String object, String relation) {
        return decide("relation " + relation + " on " + object,
            p -> p.client().zanzibar().check(object, relation, "user:" + p.name()));
    }

    public boolean isViewer(String object) {
        return relation(object, "viewer");
    }

    public boolean isEditor(String object) {
        return relation(object, "editor");
    }

    public boolean isOwner(String object) {
        return relation(object, "owner");
    }

    /**
     * An ABAC decision for the current principal, made under the user's own access token (it needs
     * {@code abac:read}). Returns {@code false} when no user access token is available, because
     * LumoAuth refuses the API key on the ABAC routes.
     */
    public boolean abac(String resourceType, String action, String resourceId) {
        Authentication authentication = currentAuthentication();
        Optional<String> token = bearerToken(authentication);
        boolean sessionToken = false;
        if (token.isEmpty()) {
            sessionToken = true;
            try {
                token = userTokens.resolve(authentication).filter(value -> !value.isBlank());
            } catch (LumoAuthNoDecisionException | AuthenticationException e) {
                // The renewal of the session's token gave no decision, or the session's tokens are refused.
                throw e;
            } catch (RuntimeException e) {
                log.debug("Looking up the user's access token failed: " + e.getMessage(), e);
                token = Optional.empty();
            }
        }
        if (token.isEmpty()) {
            String why = "ABAC check denied for '" + authentication.getName() + "': no user access token for LumoAuth's API is available. "
                + "LumoAuth refuses the API key on the ABAC routes, and it does not accept an access token that was issued for "
                + "another API. Sign in with OIDC (scope abac:read), or send a token whose aud also names LumoAuth's API.";
            if (warnedNoUserToken.compareAndSet(false, true)) {
                log.warn(why);
            } else {
                log.debug(why);
            }
            return false;
        }
        String userToken = token.get();
        LumoAuth client = sessionToken ? sessionClient(userToken) : userClient(userToken);
        return refusalsAsDecisions("ABAC " + action + " on " + resourceType, true,
            () -> client.abac().isAllowed(AbacCheck.of(resourceType, action, resourceId)));
    }

    /**
     * Runs one check for the current principal and turns LumoAuth's refusal of the check into a Spring
     * Security decision, as the ASP.NET Core integration does; see {@link #refusalsAsDecisions}.
     */
    private boolean decide(String what, Predicate<Principal> check) {
        Authentication authentication = currentAuthentication();
        Principal p = principal(authentication);
        return refusalsAsDecisions(what, bearerToken(authentication).isPresent(), () -> check.test(p));
    }

    /**
     * Only LumoAuth's answer {@code "allowed": true} lets a check pass. Every other outcome is one of these:
     * <ul>
     *   <li>LumoAuth's 401 for a check made with the caller's own access token means that this token cannot
     *       be used here (expired, revoked, or bound to another API). It becomes an
     *       {@link InsufficientAuthenticationException}, which Spring Security answers with 401 and a
     *       {@code WWW-Authenticate} challenge for a request with a token, or a new sign-in for a browser.
     *       A 403 for the caller's token is a denial ({@code false}, so 403).</li>
     *   <li>A 404 is a denial: LumoAuth does not know the subject.</li>
     *   <li>No connection, a timeout, a status 5xx and a status 429 are no decision: a
     *       {@link LumoAuthNoDecisionException} with the status 503.</li>
     *   <li>A 401 or 403 for the application's API key, another status 4xx and an answer that the SDK
     *       cannot read are no decision either: a {@link LumoAuthNoDecisionException} with the status 502.
     *       The caller is not at fault, so the answer is not 401 or 403.</li>
     *   <li>A {@link LumoAuthConfigException} is thrown as it is.</li>
     * </ul>
     * The reason is logged once as a warning. It never goes to the caller.
     */
    private static boolean refusalsAsDecisions(String what, boolean callersToken, BooleanSupplier check) {
        try {
            return check.getAsBoolean();
        } catch (LumoAuthConfigException e) {
            // The application's own set-up is wrong: a server error, as for any other fault of the application.
            throw e;
        } catch (LumoAuthApiException e) {
            int status = e.statusCode();
            if (status == 404) {
                log.warn("LumoAuth does not know the subject or the object of the " + what + " check; access denied: " + e.getMessage());
                return false;
            }
            if (status == 429 || status >= 500) {
                log.warn("LumoAuth could not answer the " + what + " check (status " + status + "); the request is refused with 503: "
                    + e.getMessage());
                throw LumoAuthNoDecisionException.unavailable(e.retryAfter().orElse(null), e);
            }
            if (callersToken && status == 401) {
                log.debug("LumoAuth refused the caller's access token for the " + what + " check: " + e.getMessage());
                throw new InsufficientAuthenticationException("LumoAuth refused the access token for the " + what + " check", e);
            }
            String scopes = e instanceof LumoAuthPermissionDeniedException denied && !denied.requiredScopes().isEmpty()
                ? " (required scopes: " + String.join(" ", denied.requiredScopes()) + ")" : "";
            if (callersToken && status == 403) {
                log.warn("LumoAuth refused the " + what + " check for the caller's access token; access denied: " + e.getMessage() + scopes);
                return false;
            }
            log.warn("LumoAuth refused the application's credential or request for the " + what + " check (status " + status
                + "); the request is refused with 502: " + e.getMessage() + scopes);
            throw LumoAuthNoDecisionException.refused(e);
        } catch (LumoAuthNetworkException e) {
            log.warn("LumoAuth could not be reached for the " + what + " check; the request is refused with 503: " + e.getMessage());
            throw LumoAuthNoDecisionException.unavailable(null, e);
        } catch (LumoAuthException e) {
            log.warn("The " + what + " check gave no answer that the SDK could read; the request is refused with 502: " + e.getMessage());
            throw LumoAuthNoDecisionException.refused(e);
        }
    }

    /**
     * {@link #can} / {@link #canAll} / {@link #canAny} for a {@link RequirePermission} declaration. A
     * declaration that names no permission is denied: a guard without a check never lets a call pass.
     */
    public boolean satisfies(List<String> permissions, RequirePermission.Mode mode) {
        if (permissions == null || permissions.isEmpty()) {
            log.warn("A @RequirePermission declaration names no permission; access denied. Name at least one permission.");
            return false;
        }
        if (permissions.size() == 1) {
            return can(permissions.get(0));
        }
        String[] slugs = permissions.toArray(new String[0]);
        return mode == RequirePermission.Mode.ANY ? canAny(slugs) : canAll(slugs);
    }

    /** The current authenticated principal, or an exception when there is none. */
    public Principal principal() {
        return principal(currentAuthentication());
    }

    private Principal principal(Authentication authentication) {
        Optional<String> bearer = bearerToken(authentication);
        LumoAuth client = bearer.map(this::userClient).orElse(lumo);
        return new Principal(authentication.getName(), client, bearer.isEmpty() ? subjectOptions(authentication.getName()) : CheckOptions.NONE);
    }

    private static Authentication currentAuthentication() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null || !authentication.isAuthenticated() || authentication instanceof AnonymousAuthenticationToken) {
            throw new AuthenticationCredentialsNotFoundException("no authenticated principal for the LumoAuth check");
        }
        if (authentication.getName() == null || authentication.getName().isBlank()) {
            // Without a name there is no subject, and a check must never become one of the application's API key.
            throw new AuthenticationCredentialsNotFoundException("the authenticated principal has no name for the LumoAuth check");
        }
        return authentication;
    }

    /** A client for the token of the browser session: DPoP-bound when the sign-in binds its tokens. */
    private LumoAuth sessionClient(String token) {
        return sessionDpop == null ? userClient(token) : LumoAuth.builder()
            .baseUrl(lumo.baseUrl())
            .customDomain(lumo.customDomain().orElse(null))
            .orgId(lumo.orgId().orElse(null))
            .apiKey(null)
            .accessToken(token)
            .dpop(sessionDpop)
            .httpClient(lumo.transport().httpClient())
            .timeout(lumo.transport().timeout())
            .build();
    }

    /** A client that sends only the user's token as {@code Authorization: Bearer}, never the API key. */
    private LumoAuth userClient(String token) {
        return LumoAuth.builder()
            .baseUrl(lumo.baseUrl())
            .customDomain(lumo.customDomain().orElse(null))
            .orgId(lumo.orgId().orElse(null))
            .apiKey(null)
            .accessToken(token)
            .httpClient(lumo.transport().httpClient())
            .timeout(lumo.transport().timeout())
            .build();
    }

    /** The check options that name a principal by its {@code sub}: users by id, agents by {@code agent_<id>}. */
    static CheckOptions subjectOptions(String sub) {
        if (sub != null && sub.startsWith(AGENT_SUB_PREFIX) && sub.length() > AGENT_SUB_PREFIX.length()) {
            return CheckOptions.forAgent(sub.substring(AGENT_SUB_PREFIX.length()));
        }
        return CheckOptions.forUser(sub);
    }

    /** The current principal, the client to check with, and the options that scope the check to them. */
    public record Principal(String name, LumoAuth client, CheckOptions options) {
    }

    /**
     * The caller's access token, when LumoAuth's own API accepts it: the token names that API in
     * {@code aud} and is not bound to a key. A token that was issued for this application's API only is
     * no credential there, so the check then runs with the application's API key. A principal without an
     * {@code aud} attribute (a set-up of the application's own) keeps its token.
     */
    private Optional<String> bearerToken(Authentication authentication) {
        Object credentials = authentication.getCredentials();
        if (!(credentials instanceof OAuth2Token token) || token.getTokenValue() == null) {
            return Optional.empty();
        }
        Map<String, Object> claims = null;
        if (authentication.getPrincipal() instanceof OAuth2AuthenticatedPrincipal principal) {
            claims = principal.getAttributes();
        } else if (credentials instanceof ClaimAccessor accessor) {
            claims = accessor.getClaims();
        }
        if (claims != null && claims.get("aud") != null) {
            Object aud = claims.get("aud");
            String issuer = lumoIssuer();
            boolean namesLumoAuth = issuer != null
                && (issuer.equals(aud) || aud instanceof Collection<?> list && list.contains(issuer));
            boolean bound = claims.get("cnf") != null;
            if (!namesLumoAuth || bound) {
                return Optional.empty();
            }
        }
        return Optional.of(token.getTokenValue());
    }

    private String lumoIssuer() {
        try {
            return lumo.transport().issuer();
        } catch (RuntimeException e) {
            return null;
        }
    }
}
