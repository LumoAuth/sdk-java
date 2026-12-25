package io.lumoauth.spring;

import io.lumoauth.errors.LumoAuthException;
import io.lumoauth.verify.AccessTokenClaims;
import io.lumoauth.verify.TokenVerificationException;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.springframework.security.oauth2.core.DefaultOAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.core.OAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.server.resource.BearerTokenError;
import org.springframework.security.oauth2.server.resource.BearerTokenErrors;
import org.springframework.security.oauth2.server.resource.introspection.BadOpaqueTokenException;
import org.springframework.security.oauth2.server.resource.introspection.OAuth2IntrospectionException;
import org.springframework.security.oauth2.server.resource.introspection.OpaqueTokenIntrospector;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Verifies a LumoAuth access token for Spring Security's own resource-server support
 * ({@code http.oauth2ResourceServer(o -> o.opaqueToken(...))}), for an application that keeps that set-up.
 *
 * <p>The token is verified in the application, by the same rules as {@link LumoAuthAccessTokens}:
 * signature, issuer, expiry, the token type and the audience {@code lumoauth.audience}. UserInfo is not
 * asked. Spring Security's resource-server filter reads only the {@code Bearer} scheme and passes no
 * DPoP proof, so a DPoP-bound token is refused on this path. Use {@link LumoAuthAccessTokens#configure}
 * to accept DPoP-bound tokens.
 *
 * <p>When the key set of the organization cannot be read, no token is accepted, and the request gets 503
 * {@code temporarily_unavailable} from the starter's {@link LumoAuthNoDecisionFilter}.
 *
 * <p>The principal is the one that {@link LumoAuthAccessTokens#principal} builds: its name is the
 * {@code sub} claim, its attributes are the verified claims ({@code exp} and {@code iat} as
 * {@link java.time.Instant}, which Spring Security expects), and its authorities are {@code SCOPE_<scope>},
 * {@code ROLE_<slug>} and {@code CAPABILITY_<slug>}.
 */
public class LumoAuthTokenIntrospector implements OpaqueTokenIntrospector {

    private static final Log log = LogFactory.getLog(LumoAuthTokenIntrospector.class);

    private final LumoAuthAccessTokens tokens;
    private final List<String> requiredScopes;

    public LumoAuthTokenIntrospector(LumoAuthAccessTokens tokens, List<String> requiredScopes) {
        this.tokens = tokens;
        this.requiredScopes = requiredScopes == null ? List.of()
            : requiredScopes.stream().filter(s -> s != null && !s.isBlank()).map(String::strip).toList();
    }

    @Override
    public OAuth2AuthenticatedPrincipal introspect(String token) {
        AccessTokenClaims claims;
        try {
            claims = tokens.verifier().verify(token);
        } catch (TokenVerificationException e) {
            if (e.statusCode() == 503) {
                // No token is accepted meanwhile. The cause makes the starter answer 503 instead of a server error.
                log.warn("The key set of the LumoAuth organization could not be read; no token is accepted meanwhile: " + e.getMessage());
                throw new OAuth2IntrospectionException("The key set of the LumoAuth organization could not be read",
                    LumoAuthNoDecisionException.unavailable(null, e));
            }
            log.debug("Access token refused: " + e.getMessage());
            throw new BadOpaqueTokenException("The access token was refused");
        } catch (LumoAuthException e) {
            log.warn("The access token could not be verified; the request is refused: " + e.getMessage());
            throw new OAuth2IntrospectionException("The access token could not be verified",
                LumoAuthNoDecisionException.unavailable(null, e));
        } catch (RuntimeException e) {
            throw new BadOpaqueTokenException("The access token was refused");
        }
        if (!Set.copyOf(claims.scopes()).containsAll(requiredScopes)) {
            BearerTokenError error = BearerTokenErrors.insufficientScope("The access token lacks a required scope",
                String.join(" ", requiredScopes));
            throw new OAuth2AuthenticationException(error);
        }
        OAuth2AuthenticatedPrincipal principal = tokens.principal(claims, token);
        // Spring Security reads these two attributes as Instant and fails the request on a number.
        Map<String, Object> attributes = new LinkedHashMap<>(principal.getAttributes());
        attributes.put("exp", Instant.ofEpochSecond(claims.expiresAt()));
        if (claims.issuedAt() > 0) {
            attributes.put("iat", Instant.ofEpochSecond(claims.issuedAt()));
        } else {
            attributes.remove("iat");
        }
        return new DefaultOAuth2AuthenticatedPrincipal(principal.getName(), attributes, List.copyOf(principal.getAuthorities()));
    }
}
