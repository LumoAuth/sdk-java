package io.lumoauth.model;

import com.fasterxml.jackson.annotation.JsonProperty;

import java.time.Instant;
import java.util.Map;
import java.util.Optional;

/**
 * The state of a Session, asked when the personal agent sent no request.
 *
 * @param status     {@code active}, {@code ended}, or {@code unknown} when no Session has that {@code sid}
 * @param userId     the personal agent's name for its user, or null
 * @param agentId    which of the personal agent's agents the Session belongs to, or null
 * @param account    the id of the account that the Session used, or null
 * @param signedIn   true while the Session is active, it used an account, and the personal agent
 *                   still holds a valid refresh token for that account
 * @param lastSeenAt when the Session was last used, as an ISO 8601 timestamp, or null
 */
public record PoppySessionStatus(
    @JsonProperty("status") String status,
    @JsonProperty("user_id") String userId,
    @JsonProperty("agent_id") String agentId,
    @JsonProperty("account") String account,
    @JsonProperty("signed_in") boolean signedIn,
    @JsonProperty("last_seen_at") String lastSeenAt,
    Map<String, Object> raw
) implements RawPayload<PoppySessionStatus> {

    public static final String ACTIVE = "active";
    public static final String ENDED = "ended";
    public static final String UNKNOWN = "unknown";

    public PoppySessionStatus {
        raw = Models.map(raw);
    }

    /** Whether the Session still stands. */
    public boolean isActive() {
        return ACTIVE.equals(status);
    }

    /** {@link #lastSeenAt} as an instant, when LumoAuth sent a timestamp that parses. */
    public Optional<Instant> lastSeenAtInstant() {
        return Models.parseInstant(lastSeenAt);
    }

    @Override
    public PoppySessionStatus withRaw(Map<String, Object> newRaw) {
        return new PoppySessionStatus(status, userId, agentId, account, signedIn, lastSeenAt, newRaw);
    }
}
