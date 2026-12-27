package io.lumoauth.resources;

import com.fasterxml.jackson.databind.JsonNode;
import io.lumoauth.Routes;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.internal.ApiRequest;
import io.lumoauth.internal.HttpTransport;
import io.lumoauth.internal.Json;
import io.lumoauth.model.CreateTaskRequest;
import io.lumoauth.errors.LumoAuthApprovalDeniedException;
import io.lumoauth.model.EvaluateTaskRequest;
import io.lumoauth.model.JitRedemption;
import io.lumoauth.model.JitRedemptionRequest;
import io.lumoauth.model.JitRequest;
import io.lumoauth.model.JitTask;
import io.lumoauth.model.PermissionRequest;
import io.lumoauth.model.TokenResponse;

import java.net.http.HttpResponse;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * The Just-in-Time permission endpoints: ephemeral tasks, RFC 9396
 * permission requests, and short-lived scoped tokens. For the full lifecycle
 * with automatic cleanup use {@link io.lumoauth.JitContext}, which wraps this.
 */
public final class JitResource {

    private final HttpTransport http;

    public JitResource(HttpTransport http) {
        this.http = http;
    }

    /** Opens an ephemeral task whose JIT tokens are revoked together when it completes. */
    public JitTask createTask(CreateTaskRequest params) {
        CreateTaskRequest request = params == null ? CreateTaskRequest.EMPTY : params;
        JitTask task = http.call(Routes.JIT_CREATE_TASK, null, ApiRequest.json(request.toBody()), JitTask.class);
        if (task == null || task.taskId() == null || task.taskId().isEmpty()) {
            throw new LumoAuthValidationException("the server did not return a task_id");
        }
        return task;
    }

    /** Closes a task and revokes every JIT token issued under it. */
    public void completeTask(String taskId) {
        requireTaskId(taskId);
        http.callNode(Routes.JIT_COMPLETE_TASK, Map.of("taskId", taskId), null);
    }

    /**
     * Runs the risk evaluation of a task now. This is a reviewer call: it takes a user access token with the
     * {@code jit:approve} scope, never an agent credential. LumoAuth suspends the task and revokes its tokens
     * when a risk rule applies, and answers {@code action}: {@code continue}, {@code suspended} or {@code none}.
     * The call does not close the task ({@link #completeTask} does), and LumoAuth does not read {@code params}.
     */
    public Map<String, Object> evaluateTask(String taskId, EvaluateTaskRequest params) {
        requireTaskId(taskId);
        EvaluateTaskRequest request = params == null ? EvaluateTaskRequest.completed() : params;
        JsonNode node = http.callNode(Routes.JIT_EVALUATE_TASK, Map.of("taskId", taskId), ApiRequest.json(request.toBody()));
        return Json.toMap(node);
    }

    /**
     * Asks for a Just-in-Time permission. Low-risk requests come back approved;
     * higher-risk ones enter human-in-the-loop review as pending.
     */
    public JitRequest request(PermissionRequest params) {
        return http.call(Routes.JIT_REQUEST, null, ApiRequest.json(params.toBody()), JitRequest.class);
    }

    /** The current state of a permission request. */
    public JitRequest status(String requestId) {
        requireRequestId(requestId);
        return http.call(Routes.JIT_REQUEST_STATUS, Map.of("requestId", requestId), null, JitRequest.class);
    }

    /** Exchanges an approved request for a short-lived, narrowly scoped JIT access token. */
    public TokenResponse token(String requestId) {
        requireRequestId(requestId);
        TokenResponse token = http.call(Routes.JIT_TOKEN, Map.of("requestId", requestId), null, TokenResponse.class);
        if (token == null || token.accessToken() == null || token.accessToken().isEmpty()) {
            throw new LumoAuthValidationException("the JIT token endpoint returned no access_token");
        }
        return token;
    }

    /**
     * Redeems one use of a just-in-time grant. Call it right before the action, and run the action only
     * when it returns. The SDK sends the request once and never repeats it, because a second request
     * could spend a second use.
     *
     * <p>{@link JitRedemptionRequest#withToken} presents the JIT token as the credential: the request
     * then carries no credential of this client and no DPoP proof. {@link JitRedemptionRequest#forGrant}
     * names the grant, and the agent client's own credential authenticates the request.
     *
     * @throws LumoAuthValidationException before any request: no token and no grant ID, a digest that is
     *                                     not 64 lower-case hexadecimal characters, or an amount without
     *                                     a currency
     * @throws io.lumoauth.errors.LumoAuthApiException LumoAuth refused: {@code code()} is for example
     *                                     {@code grant_used}, {@code call_mismatch}, {@code amount_mismatch},
     *                                     {@code grant_not_active}, {@code call_required} or
     *                                     {@code amount_required}. A limit rule gives a
     *                                     {@link io.lumoauth.errors.LumoAuthLimitExceededException}.
     * @throws LumoAuthApprovalDeniedException the answer does not say that the use was counted
     */
    public JitRedemption redeem(JitRedemptionRequest params) {
        if (params == null) {
            throw new LumoAuthValidationException("a redemption request is required");
        }
        // toBody validates, so a request with a wrong value never leaves the process.
        ApiRequest request = ApiRequest.json(params.toBody());
        if (params.usesToken()) {
            // The JIT token is the credential: nothing of this client goes with it.
            request = request.noCredentials().header("Authorization", "Bearer " + params.token());
        }
        Routes.Route route = http.resolve(Routes.JIT_REDEEM, null);
        HttpResponse<byte[]> response = http.sendRaw(route.method(), route.path(), request);
        if (response.statusCode() < 200 || response.statusCode() >= 300) {
            throw HttpTransport.errorFromResponse(response);
        }
        JsonNode node;
        try {
            node = response.body() == null || response.body().length == 0 ? null : Json.parse(response.body(), "jit.redeem");
        } catch (RuntimeException e) {
            node = null;
        }
        JsonNode redeemed = node == null || !node.isObject() ? null : node.get("redeemed");
        // Only HTTP 200 with the JSON boolean true is a counted use.
        if (response.statusCode() != 200 || redeemed == null || !redeemed.isBoolean() || !redeemed.booleanValue()) {
            throw new LumoAuthApprovalDeniedException(
                "LumoAuth did not confirm the redemption of the grant: do not run the action", null);
        }
        return Json.convert(node, JitRedemption.class, "jit.redeem");
    }

    /**
     * The permission requests awaiting human approval. This is a reviewer call: it takes a browser
     * session or a user access token with the {@code jit:approve} scope, never an agent credential.
     */
    public List<JitRequest> pending() {
        // LumoAuth answers {pending_requests, count, data, pagination}; `data` is the list.
        // A bare array and the older `requests` envelope are still accepted.
        JsonNode node = http.callNode(Routes.JIT_PENDING, null, null);
        if (node == null) {
            return List.of();
        }
        JsonNode array = node.isArray() ? node : firstArray(node, "data", "pending_requests", "requests");
        if (array == null || !array.isArray()) {
            throw new LumoAuthValidationException("could not decode the pending requests response");
        }
        List<JitRequest> out = new ArrayList<>();
        for (JsonNode item : array) {
            out.add(Json.convert(item, JitRequest.class, "jit.pending"));
        }
        return List.copyOf(out);
    }

    private static JsonNode firstArray(JsonNode node, String... keys) {
        for (String key : keys) {
            JsonNode value = node.get(key);
            if (value != null && value.isArray()) {
                return value;
            }
        }
        return null;
    }

    private static void requireTaskId(String taskId) {
        if (taskId == null || taskId.isBlank()) {
            throw new LumoAuthValidationException("a task ID is required");
        }
    }

    private static void requireRequestId(String requestId) {
        if (requestId == null || requestId.isBlank()) {
            throw new LumoAuthValidationException("a request ID is required");
        }
    }
}
