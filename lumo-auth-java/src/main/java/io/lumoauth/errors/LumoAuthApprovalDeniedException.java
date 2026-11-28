package io.lumoauth.errors;

import io.lumoauth.model.ApprovalResult;

/** A human explicitly denied a push approval. {@link #approval()} is the final payload, for audit. */
public class LumoAuthApprovalDeniedException extends LumoAuthException {

    private final transient ApprovalResult approval;

    public LumoAuthApprovalDeniedException(ApprovalResult approval) {
        super(ErrorCodes.APPROVAL_DENIED, "approval was denied", null);
        this.approval = approval;
    }

    /**
     * A refusal or an expiry that has no push approval behind it: the device flow
     * ({@code access_denied} / {@code expired_token} or the poll deadline) and CIBA. {@link #approval()} is
     * null; the cause is LumoAuth's answer, when there was one.
     */
    public LumoAuthApprovalDeniedException(String message, Throwable cause) {
        super(ErrorCodes.APPROVAL_DENIED, message, cause);
        this.approval = null;
    }

    /** The final payload of a push approval; null for the device flow and CIBA. */
    public ApprovalResult approval() {
        return approval;
    }
}
