package io.lumoauth.model;

import com.fasterxml.jackson.annotation.JsonProperty;

import java.time.Instant;
import java.util.Map;
import java.util.Optional;

/**
 * An ephemeral JIT task: an isolated agent sub-identity that permissions attach to.
 *
 * @param taskId        the task
 * @param caepSessionId the session that revocation events name
 * @param expiresAt     when the task ends by itself
 * @param parentTaskId  the task that this task is a part of; null for a task without a parent
 * @param raw           the complete decoded response
 */
public record JitTask(
    @JsonProperty("task_id") String taskId,
    @JsonProperty("caep_session_id") String caepSessionId,
    @JsonProperty("expires_at") String expiresAt,
    @JsonProperty("parent_task_id") String parentTaskId,
    Map<String, Object> raw
) implements RawPayload<JitTask> {

    public JitTask {
        raw = Models.map(raw);
    }

    /** A task without a parent task. */
    public JitTask(String taskId, String caepSessionId, String expiresAt, Map<String, Object> raw) {
        this(taskId, caepSessionId, expiresAt, null, raw);
    }

    @Override
    public JitTask withRaw(Map<String, Object> newRaw) {
        return new JitTask(taskId, caepSessionId, expiresAt, parentTaskId, newRaw);
    }

    public Optional<Instant> expiresAtInstant() {
        return Models.parseInstant(expiresAt);
    }
}
