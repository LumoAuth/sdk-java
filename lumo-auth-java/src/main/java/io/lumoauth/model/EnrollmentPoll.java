package io.lumoauth.model;

import java.util.Optional;

/**
 * The answer to one poll of an agent enrollment ({@code lumo.agents().pollEnrollment(code)}).
 *
 * @param status what LumoAuth answered
 * @param result the enrollment, when the status is {@link Status#APPROVED}; else null
 */
public record EnrollmentPoll(Status status, AgentEnrollment result) {

    /** What one poll can answer without an exception. */
    public enum Status {
        /** The person has not answered: poll again after the interval. */
        PENDING,
        /** The poll came too early: add 5 seconds to the interval, then poll again. */
        SLOW_DOWN,
        /** The person approved, and {@link EnrollmentPoll#result()} holds the enrollment. */
        APPROVED
    }

    public boolean approved() {
        return status == Status.APPROVED;
    }

    /** The enrollment, when the person approved. */
    public Optional<AgentEnrollment> enrollment() {
        return Optional.ofNullable(result);
    }
}
