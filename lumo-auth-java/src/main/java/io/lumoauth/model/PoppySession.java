package io.lumoauth.model;

import com.fasterxml.jackson.annotation.JsonProperty;

import java.time.Instant;
import java.util.Optional;

/**
 * The Session of a verified request from a personal agent.
 *
 * @param id        LumoAuth's id of the Session. Store your own Session state under it, such as a cart.
 * @param sid       the Session ID that the personal agent chose. {@code getSessionStatus} and
 *                  {@code endSession} take it.
 * @param isNew     true when this request started the Session ({@code new} on the wire)
 * @param startedAt when the Session started, as an ISO 8601 timestamp
 */
public record PoppySession(
    @JsonProperty("id") long id,
    @JsonProperty("sid") String sid,
    @JsonProperty("new") boolean isNew,
    @JsonProperty("started_at") String startedAt
) {
    /** {@link #startedAt} as an instant, when LumoAuth sent a timestamp that parses. */
    public Optional<Instant> startedAtInstant() {
        return Models.parseInstant(startedAt);
    }
}
