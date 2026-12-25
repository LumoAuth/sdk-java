package io.lumoauth.model;

import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.Map;

/**
 * One redeemed use of an approval. {@code approvals().redeem} returns it only when LumoAuth recorded
 * the use, so an object of this type means that the action may run once.
 *
 * @param use                  which use this is, counted from 1
 * @param maxUses              how many uses the approval has
 * @param usesRemaining        how many uses are left
 * @param expiresAt            until when the approval can be redeemed
 * @param authorizationDetails the approved facts of the action
 * @param callSha256           the digest of the call that was redeemed
 * @param amount               the amount that was redeemed, as text
 * @param currency             the currency of the amount
 */
public record ApprovalRedemption(
    @JsonProperty("use") Integer use,
    @JsonProperty("max_uses") Integer maxUses,
    @JsonProperty("uses_remaining") Integer usesRemaining,
    @JsonProperty("expires_at") String expiresAt,
    @JsonProperty("authorization_details") Map<String, Object> authorizationDetails,
    @JsonProperty("call_sha256") String callSha256,
    @JsonProperty("amount") String amount,
    @JsonProperty("currency") String currency
) {
}
