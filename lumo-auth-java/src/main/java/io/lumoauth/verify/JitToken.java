package io.lumoauth.verify;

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
     */
    public List<Map<String, Object>> missing(List<Map<String, Object>> required) {
        List<Map<String, Object>> out = new ArrayList<>();
        if (required == null) {
            return out;
        }
        for (Map<String, Object> entry : required) {
            if (authorizationDetails.stream().noneMatch(granted -> entryCovers(entry, granted))) {
                out.add(entry);
            }
        }
        return out;
    }

    static boolean entryCovers(Map<String, Object> required, Map<String, Object> granted) {
        if (!(required.get("type") instanceof String type)) {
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
        if (required.get("identifier") instanceof String id && !id.isEmpty()) {
            Object grantedId = granted.get("identifier");
            return id.equals(grantedId) || "*".equals(grantedId);
        }
        return true;
    }

    private static boolean listCovers(Object required, Object granted) {
        if (!(required instanceof List<?> wanted) || wanted.isEmpty()) {
            return true;
        }
        if (!(granted instanceof List<?> have)) {
            return false;
        }
        List<String> haveText = have.stream().map(String::valueOf).toList();
        return haveText.contains("*") || wanted.stream().map(String::valueOf).allMatch(haveText::contains);
    }
}
