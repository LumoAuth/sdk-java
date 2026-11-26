package io.lumoauth.model;

import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.Map;

/**
 * LumoAuth's answer about a request that a personal agent sent to your API.
 *
 * <p>When {@link #active} is true the request is verified: {@link #clientId} is the personal agent,
 * {@link #session} is its Session and {@link #account} is the user's account, or null for a
 * signed-out request. When {@link #active} is false LumoAuth refused the request: return
 * {@link #response} to the personal agent unchanged and do not run the operation.
 *
 * <pre>{@code
 * PoppyVerification who = lumo.poppy().verifyRequest(incoming, PoppyVerifyOptions.of("orders:read"));
 * if (!who.active()) {
 *     // answer with who.response(): status, headers and body
 *     return;
 * }
 * loadOrders(who.account().sub());
 * }</pre>
 *
 * <p>The SDK returns a result only for an answer that is exactly one of the two. Any other answer
 * is an exception, so a request is never treated as verified by mistake.
 *
 * @param active           whether the request is verified
 * @param clientId         the personal agent: the {@code client_id} that LumoAuth checked. Verified only.
 * @param clientName       the personal agent's own name for itself. Verified only.
 * @param userId           the personal agent's stable name for its user at your company. It is not
 *                         an account: never use it to find account data. Verified only.
 * @param agentId          which of the personal agent's agents this is, or null
 * @param session          the Session. Verified only.
 * @param signedIn         whether the request carried a valid access token
 * @param account          the account of a signed-in request, or null
 * @param version          the {@code Poppy-Version} of the request. Verified only.
 * @param extensions       the extensions that the request declares, as name and version
 * @param error            the protocol's error, such as {@code invalid_session}. Refused only.
 * @param errorDescription a sentence about the refusal. Refused only.
 * @param scope            the scopes that the refusal asks for, or null. Refused only.
 * @param response         the response that the personal agent must get. Refused only.
 */
public record PoppyVerification(
    @JsonProperty("active") boolean active,
    @JsonProperty("client_id") String clientId,
    @JsonProperty("client_name") String clientName,
    @JsonProperty("user_id") String userId,
    @JsonProperty("agent_id") String agentId,
    @JsonProperty("session") PoppySession session,
    @JsonProperty("signed_in") boolean signedIn,
    @JsonProperty("account") PoppyAccount account,
    @JsonProperty("version") String version,
    @JsonProperty("extensions") Map<String, String> extensions,
    @JsonProperty("error") String error,
    @JsonProperty("error_description") String errorDescription,
    @JsonProperty("scope") String scope,
    @JsonProperty("response") PoppyRelayResponse response,
    Map<String, Object> raw
) implements RawPayload<PoppyVerification> {

    public PoppyVerification {
        extensions = Models.map(extensions);
        raw = Models.map(raw);
    }

    @Override
    public PoppyVerification withRaw(Map<String, Object> newRaw) {
        return new PoppyVerification(active, clientId, clientName, userId, agentId, session, signedIn, account,
            version, extensions, error, errorDescription, scope, response, newRaw);
    }
}
