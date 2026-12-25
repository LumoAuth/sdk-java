package io.lumoauth.model;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * An ephemeral task.
 *
 * @param name         a human-readable label ("Analyse Q4 report").
 * @param type         a category ("research", "analysis").
 * @param onBehalfOf   the user's email when the agent acts for someone.
 * @param parentTaskId the task that this task is a part of, when an agent splits its work into
 *                     sub-tasks. LumoAuth records the link, and the answer repeats it.
 */
public record CreateTaskRequest(String name, String type, String onBehalfOf, String parentTaskId) {

    public static final CreateTaskRequest EMPTY = new CreateTaskRequest(null, null, null, null);

    /** A task without a parent task. */
    public CreateTaskRequest(String name, String type, String onBehalfOf) {
        this(name, type, onBehalfOf, null);
    }

    public static CreateTaskRequest named(String name) {
        return new CreateTaskRequest(name, null, null, null);
    }

    public CreateTaskRequest type(String newType) {
        return new CreateTaskRequest(name, newType, onBehalfOf, parentTaskId);
    }

    public CreateTaskRequest onBehalfOf(String user) {
        return new CreateTaskRequest(name, type, user, parentTaskId);
    }

    /** Makes the task a sub-task of {@code taskId}: the body member {@code parent_task_id}. */
    public CreateTaskRequest parentTaskId(String taskId) {
        return new CreateTaskRequest(name, type, onBehalfOf, taskId);
    }

    public Map<String, Object> toBody() {
        Map<String, Object> body = new LinkedHashMap<>();
        if (name != null && !name.isBlank()) {
            body.put("name", name);
        }
        if (type != null && !type.isBlank()) {
            body.put("type", type);
        }
        if (onBehalfOf != null && !onBehalfOf.isBlank()) {
            body.put("on_behalf_of", onBehalfOf);
        }
        if (parentTaskId != null && !parentTaskId.isBlank()) {
            body.put("parent_task_id", parentTaskId);
        }
        return body;
    }
}
