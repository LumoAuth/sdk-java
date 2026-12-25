package io.lumoauth.model;

import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.Map;

/**
 * The decision returned by the Ask API.
 *
 * @param decidedBy what made the decision: {@link #DECIDED_BY_CAPABILITY} (the agent's capabilities),
 *                  {@link #DECIDED_BY_PDP} (LumoAuth's policy decision point: a policy or relationship
 *                  allowed what the capabilities do not cover, and every decision for a user) or
 *                  {@link #DECIDED_BY_DENY_OVERRIDE} (an explicit ABAC deny); null when the server did not say
 */
public record AgentAskResult(
    @JsonProperty("allowed") boolean allowed,
    @JsonProperty("action") String action,
    @JsonProperty("reason") String reason,
    @JsonProperty("audit_id") String auditId,
    @JsonProperty("context") Map<String, Object> context,
    @JsonProperty("decided_by") String decidedBy,
    Map<String, Object> raw
) implements RawPayload<AgentAskResult> {

    /** {@code decided_by}: the agent's capabilities decided. */
    public static final String DECIDED_BY_CAPABILITY = "capability";
    /** {@code decided_by}: the policy decision point decided. */
    public static final String DECIDED_BY_PDP = "pdp";
    /** {@code decided_by}: an explicit ABAC deny overrode the capability. */
    public static final String DECIDED_BY_DENY_OVERRIDE = "deny_override";

    public AgentAskResult {
        context = Models.map(context);
        raw = Models.map(raw);
    }

    /** The result without {@code decidedBy}, as the SDK modelled it before. */
    public AgentAskResult(boolean allowed, String action, String reason, String auditId, Map<String, Object> context,
                          Map<String, Object> raw) {
        this(allowed, action, reason, auditId, context, null, raw);
    }

    /**
     * The {@code action_id} of this decision ({@code act_...}), or null when the answer has none. Pass it
     * to {@link ToolCallReceipt#actionId} so that the receipt of the call names the decision it ran under.
     */
    public String actionId() {
        return raw.get("action_id") instanceof String id && !id.isEmpty() ? id : null;
    }

    @Override
    public AgentAskResult withRaw(Map<String, Object> newRaw) {
        return new AgentAskResult(allowed, action, reason, auditId, context, decidedBy, newRaw);
    }
}
