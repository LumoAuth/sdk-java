package io.lumoauth.model;

import java.util.List;
import java.util.Map;

/**
 * A request of an agent for a named user's authorization while the user is somewhere else (CIBA,
 * started by the agent): {@code agent.requireUserAuthorization(request)}.
 *
 * <pre>{@code
 * UserAuthorizationToken token = agent.requireUserAuthorization(UserAuthorizationRequest
 *     .forUser("ada@acme.com", Map.of("type", "email_access", "actions", List.of("send")))
 *     .bindingMessage("Send Q3 report to board list"));
 * }</pre>
 *
 * @param loginHint            the user, by e-mail address or user name. Exactly one of this and {@code idTokenHint}.
 * @param idTokenHint          the user, by an ID token of theirs
 * @param authorizationDetails what the agent asks for: one object with a {@code type}. A list must hold exactly one.
 * @param bindingMessage       a short text that the user sees with the request, at most 255 characters
 * @param requestedExpiry      how many seconds the user has to answer; 0 for the server's default
 * @param requestedTtl         how many seconds the issued token lasts; 0 for the server's default
 */
public record UserAuthorizationRequest(String loginHint, String idTokenHint, List<Map<String, Object>> authorizationDetails,
                                       String bindingMessage, int requestedExpiry, int requestedTtl) {

    public UserAuthorizationRequest {
        authorizationDetails = authorizationDetails == null ? null : List.copyOf(authorizationDetails);
    }

    /** A request that names the user by e-mail address or user name. */
    public static UserAuthorizationRequest forUser(String loginHint, Map<String, Object> authorizationDetail) {
        return new UserAuthorizationRequest(loginHint, null, authorizationDetail == null ? null : List.of(authorizationDetail),
            null, 0, 0);
    }

    /** A request that names the user by an ID token of theirs. */
    public static UserAuthorizationRequest forIdToken(String idTokenHint, Map<String, Object> authorizationDetail) {
        return new UserAuthorizationRequest(null, idTokenHint, authorizationDetail == null ? null : List.of(authorizationDetail),
            null, 0, 0);
    }

    public UserAuthorizationRequest bindingMessage(String value) {
        return new UserAuthorizationRequest(loginHint, idTokenHint, authorizationDetails, value, requestedExpiry, requestedTtl);
    }

    public UserAuthorizationRequest requestedExpiry(int seconds) {
        return new UserAuthorizationRequest(loginHint, idTokenHint, authorizationDetails, bindingMessage, seconds, requestedTtl);
    }

    public UserAuthorizationRequest requestedTtl(int seconds) {
        return new UserAuthorizationRequest(loginHint, idTokenHint, authorizationDetails, bindingMessage, requestedExpiry, seconds);
    }

    /** The record without the ID token, which shows only as present or absent. */
    @Override
    public String toString() {
        return "UserAuthorizationRequest[loginHint=" + loginHint + ", idTokenHint=" + Models.secret(idTokenHint)
            + ", bindingMessage=" + bindingMessage + ", requestedExpiry=" + requestedExpiry
            + ", requestedTtl=" + requestedTtl + "]";
    }
}
