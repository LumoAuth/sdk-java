package io.lumoauth.model;

import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.Map;

/**
 * One redeemed use of a just-in-time grant. {@code jit().redeem} returns it only when LumoAuth counted
 * the use, so an object of this type means that the action may run once.
 *
 * @param grantId              the grant
 * @param agentId              the agent that holds the grant
 * @param taskId               the task of the grant
 * @param authorizationDetails the granted permission
 * @param callSha256           the digest of the call that was redeemed
 * @param amount               the amount that was redeemed, as text
 * @param currency             the currency of the amount
 * @param use                  which use this is, counted from 1
 * @param maxUses              how many uses the grant has
 * @param usesRemaining        how many uses are left
 * @param expiresAt            until when the grant can be redeemed
 */
public record JitRedemption(
    @JsonProperty("grant_id") String grantId,
    @JsonProperty("agent_id") String agentId,
    @JsonProperty("task_id") String taskId,
    @JsonProperty("authorization_details") Map<String, Object> authorizationDetails,
    @JsonProperty("call_sha256") String callSha256,
    @JsonProperty("amount") String amount,
    @JsonProperty("currency") String currency,
    @JsonProperty("use") Integer use,
    @JsonProperty("max_uses") Integer maxUses,
    @JsonProperty("uses_remaining") Integer usesRemaining,
    @JsonProperty("expires_at") String expiresAt
) {
}
