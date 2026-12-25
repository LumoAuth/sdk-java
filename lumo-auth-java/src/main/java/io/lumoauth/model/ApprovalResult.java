package io.lumoauth.model;

import com.fasterxml.jackson.annotation.JsonProperty;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * The state of a push-approval request.
 *
 * @param status  {@link #STATUS_PENDING}, {@link #STATUS_APPROVED}, {@link #STATUS_DENIED}, {@link #STATUS_EXPIRED},
 *                or {@link #STATUS_EMAIL_FALLBACK_SENT} (only from {@code create}; see {@link #emailFallbackSent()})
 * @param token   the approval token; present it as the credential for the side-effecting call the approval
 *                authorises. It is null when the status is {@link #STATUS_EMAIL_FALLBACK_SENT}.
 * @param message the server's explanation, when it sends one
 * @param delivery             how the request reached the person, such as {@code inbox} and {@code push}
 *                             (from {@code create})
 * @param approvalUrl          the page where the person answers (from {@code create})
 * @param maxUses              how many times the approval can be redeemed
 * @param usesRemaining        how many uses are left (from {@code status})
 * @param redeemableUntil      until when the approval can be redeemed (from {@code status})
 * @param authorizationDetails the facts of the action as LumoAuth stored them (from {@code create})
 * @param redemption           the use that {@code approvals().require} redeemed before it returned; null
 *                             from every other call
 */
public record ApprovalResult(
    @JsonProperty("status") String status,
    @JsonProperty("approval_token") String token,
    @JsonProperty("task_id") String taskId,
    @JsonProperty("impact") ApprovalImpact impact,
    @JsonProperty("reason") String reason,
    @JsonProperty("expires_at") String expiresAt,
    @JsonProperty("responded_at") String respondedAt,
    @JsonProperty("approved_by") Approver approvedBy,
    @JsonProperty("message") String message,
    @JsonProperty("delivery") List<String> delivery,
    @JsonProperty("approval_url") String approvalUrl,
    @JsonProperty("max_uses") Integer maxUses,
    @JsonProperty("uses_remaining") Integer usesRemaining,
    @JsonProperty("redeemable_until") String redeemableUntil,
    @JsonProperty("authorization_details") Map<String, Object> authorizationDetails,
    @JsonProperty("redemption") ApprovalRedemption redemption
) {
    public ApprovalResult {
        delivery = delivery == null ? List.of() : List.copyOf(delivery);
        authorizationDetails = authorizationDetails == null ? null
            : java.util.Collections.unmodifiableMap(new java.util.LinkedHashMap<>(authorizationDetails));
    }

    /** The constructor of the first nine members, kept for source compatibility. */
    public ApprovalResult(String status, String token, String taskId, ApprovalImpact impact, String reason,
                          String expiresAt, String respondedAt, Approver approvedBy, String message) {
        this(status, token, taskId, impact, reason, expiresAt, respondedAt, approvedBy, message, null, null, null, null, null, null,
            null);
    }

    /**
     * This result with the redemption that {@code approvals().require} made: the use that LumoAuth
     * counted for the action.
     */
    public ApprovalResult withRedemption(ApprovalRedemption made) {
        return new ApprovalResult(status, token, taskId, impact, reason, expiresAt, respondedAt, approvedBy, message,
            delivery, approvalUrl, maxUses, usesRemaining, redeemableUntil, authorizationDetails, made);
    }

    /** True when {@code approvals().require} redeemed one use of this approval. */
    public boolean redeemed() {
        return redemption != null;
    }

    public static final String STATUS_PENDING = "pending";
    public static final String STATUS_APPROVED = "approved";
    public static final String STATUS_DENIED = "denied";
    public static final String STATUS_EXPIRED = "expired";
    /**
     * The approval prompt reached no push device. LumoAuth emailed the user a notice that has no
     * approval link, and there is no approval token to poll.
     */
    public static final String STATUS_EMAIL_FALLBACK_SENT = "email_fallback_sent";

    /** The constructor without {@code message}, kept for source compatibility. */
    public ApprovalResult(String status, String token, String taskId, ApprovalImpact impact, String reason,
                          String expiresAt, String respondedAt, Approver approvedBy) {
        this(status, token, taskId, impact, reason, expiresAt, respondedAt, approvedBy, null);
    }

    /** A pending placeholder for a token, used before the first status poll. */
    public static ApprovalResult pending(String token) {
        return new ApprovalResult(STATUS_PENDING, token, null, null, null, null, null, null, null);
    }

    /** True only for the exact status {@code approved}. Every other status, and no status, is false. */
    public boolean approved() {
        return STATUS_APPROVED.equals(status);
    }

    public boolean pending() {
        return STATUS_PENDING.equals(status);
    }

    public boolean denied() {
        return STATUS_DENIED.equals(status);
    }

    /** True when the request expired at LumoAuth before the person answered. */
    public boolean expired() {
        return STATUS_EXPIRED.equals(status);
    }

    /**
     * True when the prompt reached no push device (202 {@code email_fallback_sent}). The user has no enrolled
     * device, or the user does not exist. Nobody can approve this request, so do not poll it.
     */
    public boolean emailFallbackSent() {
        return STATUS_EMAIL_FALLBACK_SENT.equals(status);
    }

    public ApprovalResult withToken(String newToken) {
        return new ApprovalResult(status, newToken, taskId, impact, reason, expiresAt, respondedAt, approvedBy, message,
            delivery, approvalUrl, maxUses, usesRemaining, redeemableUntil, authorizationDetails, redemption);
    }

    public Optional<Instant> expiresAtInstant() {
        return Models.parseInstant(expiresAt);
    }

    /** The record without the approval token, which shows only as present or absent. */
    @Override
    public String toString() {
        return "ApprovalResult[status=" + status + ", token=" + Models.secret(token) + ", taskId=" + taskId + ", impact=" + impact
            + ", reason=" + reason + ", expiresAt=" + expiresAt + ", respondedAt=" + respondedAt + ", approvedBy=" + approvedBy
            + ", message=" + message + ", delivery=" + delivery + ", approvalUrl=" + Models.secret(approvalUrl)
            + ", maxUses=" + maxUses + ", usesRemaining=" + usesRemaining + ", redeemableUntil=" + redeemableUntil
            + ", authorizationDetails=" + authorizationDetails + ", redemption=" + redemption + "]";
    }
}
