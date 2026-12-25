package io.lumoauth.model;

import java.util.Optional;

/**
 * The answer to one poll of an agent's request for a user's authorization.
 *
 * @param status      what LumoAuth answered
 * @param description the text of a pending answer: it says whether the request waits for the user
 *                    or for a reviewer; null when the answer has none
 * @param result      the token, when the status is {@link Status#APPROVED}; else null
 */
public record UserAuthorizationPoll(Status status, String description, UserAuthorizationToken result) {

    /** What one poll can answer without an exception. */
    public enum Status {
        /** Nobody answered yet: poll again after the interval. */
        PENDING,
        /** The poll came too early: add 5 seconds to the interval, then poll again. */
        SLOW_DOWN,
        /** The request was approved, and {@link UserAuthorizationPoll#result()} holds the token. */
        APPROVED
    }

    public boolean approved() {
        return status == Status.APPROVED;
    }

    /** The token, when the request was approved. */
    public Optional<UserAuthorizationToken> token() {
        return Optional.ofNullable(result);
    }
}
