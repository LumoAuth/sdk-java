package io.lumoauth.errors;

import io.lumoauth.model.ApprovalResult;

/**
 * A push approval expired, or the wait deadline passed, before anyone responded.
 * {@link #approval()} is the last observed state.
 */
public class LumoAuthApprovalTimeoutException extends LumoAuthException {

    private final transient ApprovalResult approval;

    public LumoAuthApprovalTimeoutException(ApprovalResult approval) {
        super(ErrorCodes.APPROVAL_TIMEOUT, "approval timed out before the user responded", null);
        this.approval = approval;
    }

    /**
     * A push approval whose wait ended before an answer, with the reason: the request expired at
     * LumoAuth, the caller's wait ended, or the waiting thread was interrupted (the cause).
     * {@link #approval()} is the last state that the SDK read.
     */
    public LumoAuthApprovalTimeoutException(ApprovalResult approval, String message, Throwable cause) {
        super(ErrorCodes.APPROVAL_TIMEOUT, message, cause);
        this.approval = approval;
    }

    /**
     * A refusal or an expiry that has no push approval behind it: the device flow
     * ({@code access_denied} / {@code expired_token} or the poll deadline) and CIBA. {@link #approval()} is
     * null; the cause is LumoAuth's answer, when there was one.
     */
    public LumoAuthApprovalTimeoutException(String message, Throwable cause) {
        super(ErrorCodes.APPROVAL_TIMEOUT, message, cause);
        this.approval = null;
    }

    /** The final payload of a push approval; null for the device flow and CIBA. */
    public ApprovalResult approval() {
        return approval;
    }
}
