package io.lumoauth.model;

import io.lumoauth.errors.LumoAuthValidationException;

import java.util.Map;

/**
 * Optional arguments shared by every RBAC check.
 *
 * <pre>{@code
 * lumo.permissions().check("document.edit", CheckOptions.forUser("0199a2c4-…"));
 * lumo.permissions().check("document.edit", CheckOptions.forAgent("agt_c8ed16883d441af8"));
 * lumo.permissions().check("document.edit", CheckOptions.withContext(Map.of("pep", Map.of("ip", ip))));
 * }</pre>
 *
 * <p>Without a user or an agent, the check is about the caller: the owner of the API key,
 * or the subject of the access token. To ask about someone else, the caller needs the
 * {@code authz:check} scope (an API key can hold it).
 * The SDK sends the subject as {@code "subject": {"type": "user"|"agent", "id": …}}.
 * Without that right the server answers 403 {@code INSUFFICIENT_PERMISSIONS}; an id that
 * is not in the organization gets 404 {@code SUBJECT_NOT_FOUND}.
 *
 * <p>An empty ID, or null given to {@link #forUser}, {@link #forAgent}, {@link #user} or {@link #agent},
 * is a {@link LumoAuthValidationException}. It never means the caller.
 *
 * @param context attributes for ABAC evaluation alongside the RBAC decision
 * @param userId  the LumoAuth user id (a UUID, the {@code sub} claim of that user's tokens)
 *                of the user that the check is about
 * @param agentId the agent id ({@code agt_…}) of the agent that the check is about;
 *                set at most one of {@code userId} and {@code agentId}
 */
public record CheckOptions(Map<String, Object> context, String userId, String agentId) {

    public static final CheckOptions NONE = new CheckOptions(null, null, null);

    public CheckOptions {
        context = Models.map(context);
        // A blank ID is most often a missing session. It must not turn into a check of the caller.
        requireId(userId == null || !userId.isBlank(), "user");
        requireId(agentId == null || !agentId.isBlank(), "agent");
        if (userId != null && agentId != null) {
            throw new IllegalArgumentException("set either userId or agentId, not both");
        }
    }

    /** The 1.0 two-argument form: context and a user id. */
    public CheckOptions(Map<String, Object> context, String userId) {
        this(context, requireId(userId, "user"), null);
    }

    private static String requireId(String id, String what) {
        requireId(id != null && !id.isBlank(), what);
        return id;
    }

    private static void requireId(boolean given, String what) {
        if (!given) {
            throw new LumoAuthValidationException("the " + what + " ID of the check is empty. For a check about the caller itself, "
                + "leave the " + what + " out");
        }
    }

    /** A check about the user with this LumoAuth user id (UUID). */
    public static CheckOptions forUser(String userId) {
        return new CheckOptions(null, requireId(userId, "user"), null);
    }

    /** A check about the agent with this agent id ({@code agt_…}). */
    public static CheckOptions forAgent(String agentId) {
        return new CheckOptions(null, null, requireId(agentId, "agent"));
    }

    public static CheckOptions withContext(Map<String, Object> context) {
        return new CheckOptions(context, null, null);
    }

    public CheckOptions context(Map<String, Object> newContext) {
        return new CheckOptions(newContext, userId, agentId);
    }

    /** A copy about this user; clears any agent. */
    public CheckOptions user(String newUserId) {
        return new CheckOptions(context, requireId(newUserId, "user"), null);
    }

    /** A copy about this agent; clears any user. */
    public CheckOptions agent(String newAgentId) {
        return new CheckOptions(context, null, requireId(newAgentId, "agent"));
    }
}
