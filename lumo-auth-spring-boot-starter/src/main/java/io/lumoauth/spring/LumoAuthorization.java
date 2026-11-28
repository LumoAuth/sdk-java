package io.lumoauth.spring;

import io.lumoauth.LumoAuth;
import io.lumoauth.errors.LumoAuthAuthenticationException;
import io.lumoauth.errors.LumoAuthPermissionDeniedException;
import io.lumoauth.model.AbacCheck;
import io.lumoauth.model.CheckOptions;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.AuthenticationCredentialsNotFoundException;
import org.springframework.security.authentication.InsufficientAuthenticationException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.OAuth2Token;

import java.util.Arrays;
import java.util.List;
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
 * When the principal signed in with a LumoAuth bearer token, checks run under
 * that token, so they need no API key. Otherwise (an OIDC browser login) they run
 * with the application's API key and name the principal as the checked subject:
 * the {@code sub} is the LumoAuth user id, and an {@code agent_<id>} sub becomes an
 * agent subject. That API key needs the {@code authz:check} scope, or its owner the
 * {@code authz.check} permission; without it every check fails with
 * {@code LumoAuthPermissionDeniedException} (403 {@code INSUFFICIENT_PERMISSIONS}).
 *
 * <p>{@link #abac} is different: LumoAuth refuses the API key on the ABAC routes. An ABAC check
 * always runs under the user's own access token, which needs the {@code abac:read} scope. For a
 * bearer request, that is the incoming token. For an OIDC browser login, it is the access token of
 * the login's {@code OAuth2AuthorizedClient}, found by the {@link UserAccessTokenResolver}. When no
 * user token is available, the check is denied ({@code false}) and the reason is logged.
 *
 * <p>When LumoAuth refuses a check, the answer is a decision, never an error page: a refused caller's
 * token gives 401, a refused application credential or a 403 of LumoAuth denies the check (403). See
 * {@link #refusalsAsDecisions}.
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
                token = userTokens.resolve(authentication);
            } catch (RuntimeException e) {
                log.debug("Looking up the user's access token failed: " + e.getMessage(), e);
                token = Optional.empty();
            }
        }
        if (token.isEmpty()) {
            String why = "ABAC check denied for '" + authentication.getName() + "': no user access token is available. "
                + "LumoAuth refuses the API key on the ABAC routes. Sign in with OIDC (scope abac:read) or send a bearer token.";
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
     * LumoAuth's 401 for a check made with the caller's own access token means that this token cannot be
     * used here (expired, revoked, or bound to another API): it becomes an
     * {@link InsufficientAuthenticationException}, which Spring Security answers with 401 and a
     * {@code WWW-Authenticate: Bearer} challenge for a bearer request, or a new sign-in for a browser. A 401
     * for a check made with the application's API key, and any 403, refuse the check itself: the check is
     * denied ({@code false}, so 403) and the reason is logged. Outages and other errors are not decisions
     * and are thrown as they are.
     */
    private static boolean refusalsAsDecisions(String what, boolean callersToken, BooleanSupplier check) {
        try {
            return check.getAsBoolean();
        } catch (LumoAuthAuthenticationException e) {
            if (callersToken) {
                log.debug("LumoAuth refused the caller's access token for the " + what + " check: " + e.getMessage());
                throw new InsufficientAuthenticationException("LumoAuth refused the access token for the " + what + " check", e);
            }
            log.warn("LumoAuth refused the application's credential for the " + what + " check; access denied: " + e.getMessage());
            return false;
        } catch (LumoAuthPermissionDeniedException e) {
            log.warn("LumoAuth refused the " + what + " check; access denied: " + e.getMessage()
                + (e.requiredScopes().isEmpty() ? "" : " (required scopes: " + String.join(" ", e.requiredScopes()) + ")"));
            return false;
        }
    }

    /** {@link #can} / {@link #canAll} / {@link #canAny} for a {@link RequirePermission} declaration. */
    public boolean satisfies(List<String> permissions, RequirePermission.Mode mode) {
        if (permissions.isEmpty()) {
            return true;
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

    private static Optional<String> bearerToken(Authentication authentication) {
        Object credentials = authentication.getCredentials();
        if (credentials instanceof OAuth2Token token) {
            return Optional.ofNullable(token.getTokenValue());
        }
        return Optional.empty();
    }
}
