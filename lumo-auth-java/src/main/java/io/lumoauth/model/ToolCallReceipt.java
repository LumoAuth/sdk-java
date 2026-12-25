package io.lumoauth.model;

import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.internal.CanonicalJson;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * One tool call that an agent reports to LumoAuth: which tool, how the call was decided and how it
 * ended. A receipt never holds arguments or results. {@link #arguments(Object)} keeps only the
 * SHA-256 digest of the arguments.
 *
 * <pre>{@code
 * agent.reportToolCalls(ToolCallReceipt.of("github__create_issue", ToolCallReceipt.APPROVED)
 *     .serverId("github").outcome(ToolCallReceipt.SUCCEEDED).durationMs(840).arguments(toolArguments));
 * }</pre>
 *
 * @param tool            the tool's name, at most 200 characters. Required.
 * @param serverId        the MCP server or tool group that the tool belongs to
 * @param decision        one of {@code allowed}, {@code approved}, {@code denied}, {@code refused},
 *                        {@code expired} and {@code blocked}. Required.
 * @param outcome         one of {@code succeeded}, {@code failed} and {@code not_run}. A call that was
 *                        denied, refused, expired or blocked did not run: its outcome is {@code not_run}.
 * @param durationMs      how long the call took, in milliseconds
 * @param argumentsSha256 the digest of the arguments: 64 lower-case hex characters
 * @param auditId         the {@code audit_id} of the Ask answer that decided the call: 16 lower-case hex
 *                        characters
 * @param occurredAt      when the call happened, as an RFC 3339 time in UTC. Defaults to the time at
 *                        which the receipt was created.
 * @param errorCode       a short code for a failed call: 1 to 64 letters, digits, {@code _}, {@code .},
 *                        {@code :} or {@code -}. Never an error message with data in it.
 * @param actionId        the {@code action_id} of the LumoAuth decision that the call ran under
 * @param taskId          the task that the call belongs to
 * @param traceparent     the W3C traceparent of this one call, for a report that is sent later
 */
public record ToolCallReceipt(String tool, String serverId, String decision, String outcome, Long durationMs,
                              String argumentsSha256, String auditId, String occurredAt, String errorCode,
                              String actionId, String taskId, String traceparent) {

    public static final String ALLOWED = "allowed";
    public static final String APPROVED = "approved";
    public static final String DENIED = "denied";
    public static final String REFUSED = "refused";
    public static final String EXPIRED = "expired";
    public static final String BLOCKED = "blocked";
    public static final String SUCCEEDED = "succeeded";
    public static final String FAILED = "failed";
    public static final String NOT_RUN = "not_run";

    private static final List<String> DECISIONS = List.of(ALLOWED, APPROVED, DENIED, REFUSED, EXPIRED, BLOCKED);
    private static final List<String> DID_NOT_RUN = List.of(DENIED, REFUSED, EXPIRED, BLOCKED);
    private static final List<String> OUTCOMES = List.of(SUCCEEDED, FAILED, NOT_RUN);
    private static final Pattern SHA256 = Pattern.compile("^[0-9a-f]{64}$");
    private static final Pattern AUDIT_ID = Pattern.compile("^[0-9a-f]{16}$");
    private static final Pattern ACTION_ID = Pattern.compile("^act_[0-9a-f]{24}$");
    private static final Pattern CODE_100 = Pattern.compile("^[A-Za-z0-9_.:-]{1,100}$");
    private static final Pattern CODE_64 = Pattern.compile("^[A-Za-z0-9_.:-]{1,64}$");
    private static final long MAX_DURATION_MS = 86_400_000L;

    /** A receipt for a tool and a decision, dated now. */
    public static ToolCallReceipt of(String tool, String decision) {
        return new ToolCallReceipt(tool, null, decision, null, null, null, null,
            Instant.now().truncatedTo(ChronoUnit.SECONDS).toString(), null, null, null, null);
    }

    /**
     * The hex SHA-256 digest of the canonical JSON of a tool call's arguments. Every LumoAuth SDK
     * computes the same digest for the same arguments. No arguments count as the empty object.
     */
    public static String argumentsSha256(Object arguments) {
        return CanonicalJson.sha256(arguments);
    }

    public ToolCallReceipt serverId(String value) {
        return new ToolCallReceipt(tool, value, decision, outcome, durationMs, argumentsSha256, auditId, occurredAt, errorCode, actionId, taskId, traceparent);
    }

    public ToolCallReceipt outcome(String value) {
        return new ToolCallReceipt(tool, serverId, decision, value, durationMs, argumentsSha256, auditId, occurredAt, errorCode, actionId, taskId, traceparent);
    }

    public ToolCallReceipt durationMs(long value) {
        return new ToolCallReceipt(tool, serverId, decision, outcome, value, argumentsSha256, auditId, occurredAt, errorCode, actionId, taskId, traceparent);
    }

    /** Sets the digest of the arguments. The receipt keeps the digest and no reference to the arguments. */
    public ToolCallReceipt arguments(Object arguments) {
        return withArgumentsSha256(CanonicalJson.sha256(arguments));
    }

    /** Sets a digest that you computed with {@link #argumentsSha256(Object)}. */
    public ToolCallReceipt withArgumentsSha256(String digest) {
        return new ToolCallReceipt(tool, serverId, decision, outcome, durationMs, digest, auditId, occurredAt, errorCode, actionId, taskId, traceparent);
    }

    public ToolCallReceipt auditId(String value) {
        return new ToolCallReceipt(tool, serverId, decision, outcome, durationMs, argumentsSha256, value, occurredAt, errorCode, actionId, taskId, traceparent);
    }

    public ToolCallReceipt occurredAt(Instant value) {
        return occurredAt(value == null ? null : value.toString());
    }

    public ToolCallReceipt occurredAt(String value) {
        return new ToolCallReceipt(tool, serverId, decision, outcome, durationMs, argumentsSha256, auditId, value, errorCode, actionId, taskId, traceparent);
    }

    public ToolCallReceipt errorCode(String value) {
        return new ToolCallReceipt(tool, serverId, decision, outcome, durationMs, argumentsSha256, auditId, occurredAt, value, actionId, taskId, traceparent);
    }

    /** The {@code action_id} of the LumoAuth decision that this call ran under. */
    public ToolCallReceipt actionId(String value) {
        return new ToolCallReceipt(tool, serverId, decision, outcome, durationMs, argumentsSha256, auditId, occurredAt, errorCode, value, taskId, traceparent);
    }

    public ToolCallReceipt taskId(String value) {
        return new ToolCallReceipt(tool, serverId, decision, outcome, durationMs, argumentsSha256, auditId, occurredAt, errorCode, actionId, value, traceparent);
    }

    /** The W3C traceparent of this one call. Use it when the report is sent later or in a batch. */
    public ToolCallReceipt traceparent(String value) {
        return new ToolCallReceipt(tool, serverId, decision, outcome, durationMs, argumentsSha256, auditId, occurredAt, errorCode, actionId, taskId, value);
    }

    /**
     * The JSON object of the receipt: the members that have a value, and no others.
     *
     * @throws LumoAuthValidationException an empty tool, an unknown decision or outcome, an outcome that
     *                                     says the call ran after a decision against it, a duration
     *                                     below 0, a digest that is not 64 lower-case hex characters,
     *                                     or an audit ID, action ID, task ID, traceparent or error code
     *                                     that does not have its form
     */
    public Map<String, Object> toBody() {
        if (tool == null || tool.isBlank()) {
            throw new LumoAuthValidationException("a tool-call receipt needs the tool's name");
        }
        if (tool.codePointCount(0, tool.length()) > 200) {
            throw new LumoAuthValidationException("the tool's name must have at most 200 characters");
        }
        if (decision == null || !DECISIONS.contains(decision)) {
            throw new LumoAuthValidationException("the decision of a receipt must be one of " + String.join(", ", DECISIONS));
        }
        if (outcome != null && !OUTCOMES.contains(outcome)) {
            throw new LumoAuthValidationException("the outcome of a receipt must be one of " + String.join(", ", OUTCOMES));
        }
        String sentOutcome = outcome;
        if (DID_NOT_RUN.contains(decision)) {
            if (outcome != null && !NOT_RUN.equals(outcome)) {
                throw new LumoAuthValidationException("a call with the decision \"" + decision
                    + "\" did not run: its outcome is not_run");
            }
            sentOutcome = NOT_RUN;
        }
        if (durationMs != null && (durationMs < 0 || durationMs > MAX_DURATION_MS)) {
            throw new LumoAuthValidationException("durationMs must be between 0 and 86400000");
        }
        if (argumentsSha256 != null && !SHA256.matcher(argumentsSha256).matches()) {
            throw new LumoAuthValidationException("argumentsSha256 must be 64 lower-case hex characters: "
                + "use ToolCallReceipt.argumentsSha256(arguments)");
        }
        check(auditId, AUDIT_ID, "auditId must be 16 lower-case hex characters: use the audit_id of the Ask answer");
        check(actionId, ACTION_ID, "actionId must be act_ and 24 lower-case hex characters");
        check(taskId, CODE_100, "taskId must be 1 to 100 letters, digits, _, ., : or -");
        check(errorCode, CODE_64, "errorCode must be a short code of 1 to 64 letters, digits, _, ., : or -, not a message");
        if (traceparent != null && !traceparent.isEmpty() && !io.lumoauth.TraceContext.isValid(traceparent)) {
            throw new LumoAuthValidationException("traceparent is not a valid W3C traceparent");
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("tool", tool);
        put(body, "server_id", serverId);
        body.put("decision", decision);
        put(body, "outcome", sentOutcome);
        if (durationMs != null) {
            body.put("duration_ms", durationMs);
        }
        put(body, "arguments_sha256", argumentsSha256);
        put(body, "audit_id", auditId);
        put(body, "occurred_at", occurredAt);
        put(body, "error_code", errorCode);
        put(body, "action_id", actionId);
        put(body, "task_id", taskId);
        put(body, "traceparent", traceparent);
        return body;
    }

    /** An absent value passes. The message never repeats the value. */
    private static void check(String value, Pattern form, String message) {
        if (value != null && !value.isEmpty() && !form.matcher(value).matches()) {
            throw new LumoAuthValidationException(message);
        }
    }

    private static void put(Map<String, Object> body, String name, String value) {
        if (value != null && !value.isBlank()) {
            body.put(name, value);
        }
    }
}
