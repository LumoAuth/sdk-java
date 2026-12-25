package io.lumoauth.model;

/**
 * What a person needs to approve an agent enrollment. {@code LumoAgent.enroll} gives these values to
 * the {@code onCode} function. They are public: the secret enrollment code of the flow is not among them.
 *
 * @param userCode                the short code that the person types on the approval page
 * @param verificationUri         the approval page
 * @param verificationUriComplete the approval page with the code filled in
 * @param keyFingerprint          the fingerprint of this machine's key. The person approves only when
 *                                the page shows the same fingerprint.
 * @param expiresIn               how many seconds the person has
 */
public record EnrollmentCode(String userCode, String verificationUri, String verificationUriComplete,
                             String keyFingerprint, long expiresIn) {
}
