package io.lumoauth.spring;

import io.lumoauth.model.Models;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest;
import org.springframework.security.oauth2.core.oidc.IdTokenClaimNames;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;

import java.io.Serial;
import java.util.List;
import java.util.Map;

/**
 * The signed-in person of a sign-in whose token response carried RFC 9396 {@code authorization_details}:
 * Spring Security's {@link DefaultOidcUser} plus the details that LumoAuth granted, every member kept.
 * They may differ from what {@code lumoauth.login.authorization-details} asked for.
 *
 * <pre>{@code
 * @GetMapping("/payment")
 * String payment(@AuthenticationPrincipal OidcUser user) {
 *     List<Map<String, Object>> granted = user instanceof LumoAuthOidcUser u ? u.authorizationDetails() : List.of();
 *     ...
 * }
 * }</pre>
 */
public final class LumoAuthOidcUser extends DefaultOidcUser {

    @Serial
    private static final long serialVersionUID = 1L;

    /** The member of the token response. */
    public static final String AUTHORIZATION_DETAILS = "authorization_details";

    private final List<Map<String, Object>> authorizationDetails;

    public LumoAuthOidcUser(OidcUser user, String nameAttributeKey, List<Map<String, Object>> authorizationDetails) {
        super(user.getAuthorities(), user.getIdToken(), user.getUserInfo(),
            nameAttributeKey == null || nameAttributeKey.isBlank() ? IdTokenClaimNames.SUB : nameAttributeKey);
        this.authorizationDetails = Models.receivedAuthorizationDetails(authorizationDetails);
    }

    /** The granted RFC 9396 authorization details; never empty for this type. */
    public List<Map<String, Object>> authorizationDetails() {
        return authorizationDetails;
    }

    /**
     * {@code user} with the authorization details of the token response that {@code request} carries, or
     * {@code user} itself when there are none.
     */
    static OidcUser withGrantedDetails(OidcUser user, OidcUserRequest request) {
        List<Map<String, Object>> details = Models.receivedAuthorizationDetails(request.getAdditionalParameters().get(AUTHORIZATION_DETAILS));
        if (user == null || details.isEmpty()) {
            return user;
        }
        String nameKey = request.getClientRegistration().getProviderDetails().getUserInfoEndpoint().getUserNameAttributeName();
        return new LumoAuthOidcUser(user, nameKey, details);
    }
}
