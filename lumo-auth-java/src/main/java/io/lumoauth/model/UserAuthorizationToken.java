package io.lumoauth.model;

import java.util.List;
import java.util.Map;

/**
 * The token that an agent gets after a user approved its request (CIBA, started by the agent). It
 * is a short-lived JIT token for what was approved. There is no refresh token.
 *
 * @param accessToken          the token
 * @param tokenType            {@code Bearer} or {@code DPoP}
 * @param expiresIn            the lifetime in seconds
 * @param authorizationDetails the approved list, which can be narrower than what the agent asked for
 * @param jitRequestId         the JIT request that the approval belongs to
 * @param taskId               the JIT task of the token
 */
public record UserAuthorizationToken(String accessToken, String tokenType, int expiresIn,
                                     List<Map<String, Object>> authorizationDetails, String jitRequestId, String taskId) {

    public UserAuthorizationToken {
        authorizationDetails = Models.receivedAuthorizationDetails(authorizationDetails);
    }

    /** The record without the token, which shows only as present or absent. */
    @Override
    public String toString() {
        return "UserAuthorizationToken[accessToken=" + Models.secret(accessToken) + ", tokenType=" + tokenType
            + ", expiresIn=" + expiresIn + ", jitRequestId=" + jitRequestId + ", taskId=" + taskId + "]";
    }
}
