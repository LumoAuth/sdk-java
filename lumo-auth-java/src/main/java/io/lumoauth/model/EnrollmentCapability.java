package io.lumoauth.model;

/**
 * One capability that an agent asks for at enrollment. The approver sees every capability and can
 * tick or clear each one. LumoAuth grades the scope itself and can only raise the risk level, and it
 * ticks a capability in advance only when it reads the scope as a plain read.
 *
 * @param scope   the capability, written {@code <resource>:<action>}, such as {@code invoices:read}
 * @param risk    the risk level that the agent states, such as {@code read}, {@code write},
 *                {@code execute} or {@code external}
 * @param label   the text that the approval page shows for the capability
 * @param checked whether the agent asks for the capability to start ticked
 */
public record EnrollmentCapability(String scope, String risk, String label, boolean checked) {

    /** A capability by its scope alone: risk {@code read}, the scope as its label, and ticked. */
    public static EnrollmentCapability of(String scope) {
        return new EnrollmentCapability(scope, "read", scope, true);
    }

    /** A capability with a stated risk level and label, not ticked in advance. */
    public static EnrollmentCapability of(String scope, String risk, String label) {
        return new EnrollmentCapability(scope, risk, label, false);
    }

    /** This capability with another answer to "ticked in advance". */
    public EnrollmentCapability checked(boolean value) {
        return new EnrollmentCapability(scope, risk, label, value);
    }
}
