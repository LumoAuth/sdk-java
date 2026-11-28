package io.lumoauth.spring;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;

/**
 * Turns the values of LumoAuth's {@code roles} claim into Spring Security authorities.
 *
 * <p>LumoAuth sends role identifiers in the access token and in UserInfo, and only for an application
 * that turns on <b>User roles</b> in its JWT claims:
 * <ul>
 *   <li>{@code ROLE_TENANT_ROLE_<SLUG>} for each role that the user holds, directly or through a group.
 *       {@code <SLUG>} is the role's slug in upper case: the role {@code account-manager} is
 *       {@code ROLE_TENANT_ROLE_ACCOUNT-MANAGER};</li>
 *   <li>{@code ROLE_USER} for every signed-in user;</li>
 *   <li>{@code ROLE_TENANT_ADMIN} for a user who can open the organization portal.</li>
 * </ul>
 *
 * <p>A role becomes the prefix followed by its slug in lower case, so with the default prefix
 * {@code ROLE_} the role {@code account-manager} is {@code ROLE_account-manager} and
 * {@code hasRole("account-manager")} matches. The other identifiers lose their {@code ROLE_} marker
 * before the prefix is added: {@code ROLE_USER} stays {@code ROLE_USER}. Any other value gets the
 * prefix as it is, so the prefix is never added twice.
 *
 * <p>Use it in a {@code GrantedAuthoritiesMapper} of your own browser sign-in to give an
 * {@code OidcUser} the same authorities as a bearer token.
 */
public final class LumoAuthRoles {

    /** The marker that every LumoAuth role identifier starts with. */
    public static final String IDENTIFIER_MARKER = "ROLE_";

    /** The marker of a role of the organization, before its slug in upper case. */
    public static final String ORGANIZATION_ROLE_MARKER = "ROLE_TENANT_ROLE_";

    private LumoAuthRoles() {
    }

    /**
     * The slug of an organization role, from its identifier: {@code account-manager} for
     * {@code ROLE_TENANT_ROLE_ACCOUNT-MANAGER}. Empty for {@code ROLE_USER}, {@code ROLE_TENANT_ADMIN}
     * and any other value.
     */
    public static Optional<String> slug(String role) {
        if (role == null || !role.startsWith(ORGANIZATION_ROLE_MARKER)) {
            return Optional.empty();
        }
        String slug = role.substring(ORGANIZATION_ROLE_MARKER.length()).trim();
        return slug.isEmpty() ? Optional.empty() : Optional.of(slug.toLowerCase(Locale.ROOT));
    }

    /**
     * The authority for one value of the {@code roles} claim, with the given prefix; null for a blank
     * value or an organization role marker without a slug.
     */
    public static String toAuthority(String role, String prefix) {
        if (role == null || role.isBlank()) {
            return null;
        }
        String value = role.trim();
        String head = prefix == null ? "" : prefix;
        if (value.startsWith(ORGANIZATION_ROLE_MARKER)) {
            return slug(value).map(slug -> head + slug).orElse(null);
        }
        if (value.startsWith(IDENTIFIER_MARKER) && value.length() > IDENTIFIER_MARKER.length()) {
            return head + value.substring(IDENTIFIER_MARKER.length());
        }
        return head + value;
    }

    /** The authorities for every value of the {@code roles} claim, in order and without repeats. */
    public static List<String> toAuthorities(Collection<String> roles, String prefix) {
        Set<String> out = new LinkedHashSet<>();
        if (roles != null) {
            for (String role : roles) {
                String authority = toAuthority(role, prefix);
                if (authority != null) {
                    out.add(authority);
                }
            }
        }
        return List.copyOf(out);
    }
}
