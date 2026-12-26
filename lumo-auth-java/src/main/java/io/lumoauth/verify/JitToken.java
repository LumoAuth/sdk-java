package io.lumoauth.verify;

import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.model.Models;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * A verified JIT token: the approval of a just-in-time request.
 *
 * @param authorizationDetails the approved RFC 9396 entries ({@code permissions.authorization_details})
 * @param subject              {@code sub}: the user, or {@code agent_agt_...} for an agent acting on its own
 * @param agentId              the agent that the approval was issued to ({@code agt_...})
 * @param taskId               the task of the approval ({@code task_...}), or null
 * @param requestId            the approved request ({@code jit_...}), or null
 * @param expiresAt            {@code exp}, seconds since the epoch
 * @param claims               every claim
 */
public record JitToken(List<Map<String, Object>> authorizationDetails, String subject, String agentId, String taskId,
                       String requestId, long expiresAt, Map<String, Object> claims) {

    public JitToken {
        authorizationDetails = Models.list(authorizationDetails);
        claims = Models.map(claims);
    }

    /** Whether the approval covers every required entry (see {@link #missing}). */
    public boolean covers(List<Map<String, Object>> required) {
        return missing(required).isEmpty();
    }

    /**
     * The required entries that the approval does not cover. An approved entry covers a required one
     * when its {@code type} equals the required {@code type} or is {@code *}; when the required entry
     * names {@code actions}, the approved {@code actions} contain {@code *} or every one of them; the
     * same for {@code locations}; and when the required entry names an {@code identifier}, the approved
     * {@code identifier} equals it or is {@code *}.
     *
     * @throws LumoAuthValidationException a required entry is malformed: {@code actions} or {@code locations} is
     *                                     not a list of strings, or {@code identifier} is not a non-empty string.
     *                                     Leave a member out when the operation has no such limit.
     */
    public List<Map<String, Object>> missing(List<Map<String, Object>> required) {
        List<Map<String, Object>> out = new ArrayList<>();
        if (required == null) {
            return out;
        }
        for (Map<String, Object> entry : required) {
            requireWellFormed(entry);
            if (authorizationDetails.stream().noneMatch(granted -> entryCovers(entry, granted))) {
                out.add(entry);
            }
        }
        return out;
    }

    /** Refuses a required entry whose limits could not be read: ignoring them would widen the approval. */
    private static void requireWellFormed(Map<String, Object> entry) {
        for (String name : List.of("actions", "locations")) {
            if (entry.get(name) != null && !isTextList(entry.get(name))) {
                throw new LumoAuthValidationException("a required entry is malformed: " + name + " must be a list of strings");
            }
        }
        if (entry.containsKey("identifier") && !(entry.get("identifier") instanceof String id && !id.isBlank())) {
            throw new LumoAuthValidationException("a required entry is malformed: identifier must be a non-empty string");
        }
    }

    /** Whether {@code granted} covers {@code required}. A malformed member on either side is not covered. */
    static boolean entryCovers(Map<String, Object> required, Map<String, Object> granted) {
        if (!(required.get("type") instanceof String type) || type.isBlank()) {
            return false;
        }
        Object grantedType = granted.get("type");
        if (!type.equals(grantedType) && !"*".equals(grantedType)) {
            return false;
        }
        if (!listCovers(required.get("actions"), granted.get("actions"))
            || !listCovers(required.get("locations"), granted.get("locations"))) {
            return false;
        }
        if (required.containsKey("identifier")) {
            Object grantedId = granted.get("identifier");
            return required.get("identifier") instanceof String id && !id.isBlank()
                && (id.equals(grantedId) || "*".equals(grantedId));
        }
        return true;
    }

    private static boolean listCovers(Object required, Object granted) {
        if (required == null) {
            return true;
        }
        if (!isTextList(required)) {
            return false;
        }
        List<?> wanted = (List<?>) required;
        return wanted.isEmpty() || isTextList(granted) && (((List<?>) granted).contains("*") || ((List<?>) granted).containsAll(wanted));
    }

    private static boolean isTextList(Object value) {
        return value instanceof List<?> list && list.stream().allMatch(String.class::isInstance);
    }
}
