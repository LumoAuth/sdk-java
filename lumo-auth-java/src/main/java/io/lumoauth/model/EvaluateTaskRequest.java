package io.lumoauth.model;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The body of the evaluation of a JIT task. LumoAuth does not read its members and records no outcome.
 *
 * @param result has no effect; defaults to {@link TaskResult#COMPLETED}
 * @param notes  has no effect
 */
public record EvaluateTaskRequest(TaskResult result, String notes) {

    public static EvaluateTaskRequest completed() {
        return new EvaluateTaskRequest(TaskResult.COMPLETED, null);
    }

    public static EvaluateTaskRequest of(TaskResult result, String notes) {
        return new EvaluateTaskRequest(result, notes);
    }

    public Map<String, Object> toBody() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("result", (result == null ? TaskResult.COMPLETED : result).wire());
        if (notes != null && !notes.isBlank()) {
            body.put("notes", notes);
        }
        return body;
    }
}
