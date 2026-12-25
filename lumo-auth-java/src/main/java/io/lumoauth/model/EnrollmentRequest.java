package io.lumoauth.model;

import io.lumoauth.aauth.Jwk;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * The start request of an agent enrollment: {@code lumo.agents().startEnrollment(request)}. Most
 * applications call {@code LumoAgent.enroll}, which builds this request, creates the key and stores
 * the result. Use the request alone in a tool that shows the code in its own interface.
 *
 * @param name         the agent's name on the approval page, at most 100 characters
 * @param host         {@code other}, or {@code openclaw} or {@code hermes} for those agent hosts
 * @param hostLabel    the name of the machine, at most 100 characters; null for none
 * @param publicKey    the public key of the key pair that the machine created. Only public members are sent.
 * @param capabilities the capabilities that the agent asks for, 1 to 200
 * @param delegation   whether the agent asks to act on behalf of the person who approves
 */
public record EnrollmentRequest(String name, String host, String hostLabel, Jwk publicKey,
                                List<EnrollmentCapability> capabilities, boolean delegation) {

    public static final String HOST_OTHER = "other";

    public EnrollmentRequest {
        capabilities = Models.list(capabilities);
    }

    /** A request with the name, the public key and capabilities given by their scopes. */
    public static EnrollmentRequest of(String name, Jwk publicKey, String... scopes) {
        List<EnrollmentCapability> list = new ArrayList<>();
        for (String scope : scopes == null ? new String[0] : scopes) {
            list.add(EnrollmentCapability.of(scope));
        }
        return new EnrollmentRequest(name, HOST_OTHER, null, publicKey, list, false);
    }

    public EnrollmentRequest host(String value) {
        return new EnrollmentRequest(name, value, hostLabel, publicKey, capabilities, delegation);
    }

    public EnrollmentRequest hostLabel(String value) {
        return new EnrollmentRequest(name, host, value, publicKey, capabilities, delegation);
    }

    public EnrollmentRequest capabilities(List<EnrollmentCapability> value) {
        return new EnrollmentRequest(name, host, hostLabel, publicKey, value, delegation);
    }

    public EnrollmentRequest capabilities(EnrollmentCapability... value) {
        return capabilities(value == null ? null : Arrays.asList(value));
    }

    public EnrollmentRequest delegation(boolean value) {
        return new EnrollmentRequest(name, host, hostLabel, publicKey, capabilities, value);
    }
}
