package io.lumoauth.model;

import io.lumoauth.CallDigest;
import io.lumoauth.errors.LumoAuthValidationException;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * A push-approval request.
 *
 * <pre>{@code
 * ApprovalRequest.builder("wire-001", "Wire $4,500 to vendor INV-7741", "ada@acme.com")
 *     .impact(ApprovalImpact.HIGH)
 *     .call("send_wire", Map.of("vendor", "INV-7741", "amount", "4500.00", "currency", "USD"))
 *     .build();
 * }</pre>
 *
 * @param taskId     the task the agent is operating against. Required.
 * @param reason     the description shown on the approver's phone. Required.
 * @param onBehalfOf the user the agent is acting for (email or user ID). Null: LumoAuth asks the
 *                   agent's owner.
 * @param impact     the severity tier; defaults to {@link ApprovalImpact#MEDIUM}.
 * @param meta       structured fields (vendor, amount, ...) shown to the user.
 * @param authorizationDetails one object that states the action as facts: {@code type}, {@code actions},
 *                   {@code identifier}, {@code amount}, {@code currency}, {@code max_uses},
 *                   {@code call_sha256}. The SDK sends it unchanged. Null: none.
 * @param expiresIn  how long the person has to answer, in whole seconds. Null: LumoAuth's default.
 * @param call       the one call that the approval is for. The SDK sends its digest, so that the
 *                   approval can be redeemed for this call only. Null: none.
 * @param redeem     whether {@code approvals().require} redeems one use before it returns. Default true.
 */
public record ApprovalRequest(String taskId, String reason, String onBehalfOf, ApprovalImpact impact, Map<String, Object> meta,
                              Map<String, Object> authorizationDetails, Integer expiresIn, Call call, boolean redeem) {

    /** The most characters of the name of a call: LumoAuth's limit for {@code authorization_details.type}. */
    public static final int MAX_CALL_NAME_LENGTH = 128;

    /**
     * The one call that an approval is for: the name of the tool or action and its arguments.
     *
     * @param name      1 to 128 characters, exactly as the code that runs the call receives it
     * @param arguments the arguments as a JSON object; an empty map for a call without arguments
     */
    public record Call(String name, Map<String, Object> arguments) {

        public Call {
            arguments = arguments == null ? Map.of() : Collections.unmodifiableMap(new LinkedHashMap<>(arguments));
        }

        /** The digest of this call, as {@link CallDigest#of} computes it. */
        public String digest() {
            // Characters, as LumoAuth counts them: a pair of surrogates is one.
            if (name == null || name.isEmpty() || name.codePointCount(0, name.length()) > MAX_CALL_NAME_LENGTH) {
                throw new LumoAuthValidationException("the name of the call must have 1 to 128 characters");
            }
            return CallDigest.of(name, arguments);
        }
    }

    public ApprovalRequest {
        impact = impact == null ? ApprovalImpact.MEDIUM : impact;
        meta = Models.map(meta);
        authorizationDetails = authorizationDetails == null ? null
            : Collections.unmodifiableMap(new LinkedHashMap<>(authorizationDetails));
    }

    /** The constructor of the first five members, kept for source compatibility. */
    public ApprovalRequest(String taskId, String reason, String onBehalfOf, ApprovalImpact impact, Map<String, Object> meta) {
        this(taskId, reason, onBehalfOf, impact, meta, null, null, null, true);
    }

    /** A request that a named user answers. */
    public static Builder builder(String taskId, String reason, String onBehalfOf) {
        return new Builder(taskId, reason, onBehalfOf);
    }

    /** A request that the agent's owner answers. {@link Builder#onBehalfOf} names another user. */
    public static Builder builder(String taskId, String reason) {
        return new Builder(taskId, reason, null);
    }

    /** The digest of {@link #call}, or null for a request without a call. */
    public String callSha256() {
        return call == null ? null : call.digest();
    }

    /**
     * The {@code authorization_details} that the SDK sends: the caller's object, with the digest of
     * the call when the request has one. The caller's own object is never changed.
     *
     * @throws LumoAuthValidationException the caller's object holds a {@code call_sha256} of another call
     */
    public Map<String, Object> sentAuthorizationDetails() {
        if (call == null) {
            return authorizationDetails;
        }
        String digest = call.digest();
        Map<String, Object> sent = new LinkedHashMap<>();
        if (authorizationDetails == null) {
            sent.put("type", call.name());
        } else {
            Object given = authorizationDetails.get("call_sha256");
            if (given != null && !digest.equals(given)) {
                throw new LumoAuthValidationException(
                    "authorizationDetails holds a call_sha256 that is not the digest of the call: leave it out, or pass the same call");
            }
            sent.putAll(authorizationDetails);
        }
        sent.put("call_sha256", digest);
        return sent;
    }

    public Map<String, Object> toBody() {
        if (taskId == null || taskId.isBlank()) {
            throw new LumoAuthValidationException("taskId is required");
        }
        if (reason == null || reason.isBlank()) {
            throw new LumoAuthValidationException("reason is required");
        }
        if (onBehalfOf != null && onBehalfOf.isBlank()) {
            // An empty name is more likely a lost value than a wish for the owner's approval.
            throw new LumoAuthValidationException(
                "onBehalfOf is empty: name the user, or leave it out so that LumoAuth asks the agent's owner");
        }
        if (expiresIn != null && expiresIn <= 0) {
            throw new LumoAuthValidationException("expiresIn must be a positive number of seconds");
        }
        Map<String, Object> details = sentAuthorizationDetails();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("task_id", taskId);
        body.put("reason", reason);
        body.put("impact", impact.wire());
        if (onBehalfOf != null) {
            body.put("on_behalf_of", onBehalfOf);
        }
        if (!meta.isEmpty()) {
            body.put("meta", meta);
        }
        if (expiresIn != null) {
            body.put("expires_in", expiresIn);
        }
        if (details != null) {
            body.put("authorization_details", details);
        }
        return body;
    }

    public static final class Builder {
        private final String taskId;
        private final String reason;
        private String onBehalfOf;
        private ApprovalImpact impact;
        private Map<String, Object> meta;
        private Map<String, Object> authorizationDetails;
        private Integer expiresIn;
        private Call call;
        private boolean redeem = true;

        private Builder(String taskId, String reason, String onBehalfOf) {
            this.taskId = taskId;
            this.reason = reason;
            this.onBehalfOf = onBehalfOf;
        }

        public Builder impact(ApprovalImpact value) {
            this.impact = value;
            return this;
        }

        public Builder meta(Map<String, Object> value) {
            this.meta = value;
            return this;
        }

        /** The user who answers, by email or user ID. Without it LumoAuth asks the agent's owner. */
        public Builder onBehalfOf(String value) {
            this.onBehalfOf = value;
            return this;
        }

        /**
         * States the action as facts, in one object. The person approves these facts, and the
         * redemption checks the action against them. Write an amount as a string.
         */
        public Builder authorizationDetails(Map<String, Object> value) {
            this.authorizationDetails = value;
            return this;
        }

        /** How long the person has to answer, in whole seconds. */
        public Builder expiresIn(int seconds) {
            this.expiresIn = seconds;
            return this;
        }

        /**
         * The one call that the approval is for: the name of the tool or action and its arguments. The
         * approval then counts for this call only. Pass the name and the arguments exactly as the
         * code that runs the call receives them.
         */
        public Builder call(String name, Map<String, Object> arguments) {
            this.call = new Call(name, arguments);
            return this;
        }

        /**
         * Whether {@code approvals().require} redeems one use before it returns. The default is true.
         * Pass false for an approval with more than one use and for code that runs the action in
         * another process; that code then calls {@code approvals().redeem} right before each run.
         */
        public Builder redeem(boolean value) {
            this.redeem = value;
            return this;
        }

        public ApprovalRequest build() {
            return new ApprovalRequest(taskId, reason, onBehalfOf, impact, meta, authorizationDetails, expiresIn, call, redeem);
        }
    }
}
