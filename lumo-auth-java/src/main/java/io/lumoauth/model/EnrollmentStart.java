package io.lumoauth.model;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * The answer to the start request of an agent enrollment.
 *
 * @param enrollmentCode          the secret of the flow, for {@code agents().pollEnrollment} only. Do
 *                                not show it, log it or store it.
 * @param userCode                the short code that the person types on the approval page
 * @param verificationUri         the approval page
 * @param verificationUriComplete the approval page with the code filled in
 * @param keyFingerprint          the fingerprint of the key that LumoAuth registered
 * @param preTicked               how many capabilities are ticked when the approval page opens; null
 *                                when the server does not say
 * @param expiresIn               how many seconds the person has
 * @param interval                the least number of seconds between two polls
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record EnrollmentStart(
    @JsonProperty("enrollment_code") String enrollmentCode,
    @JsonProperty("user_code") String userCode,
    @JsonProperty("verification_uri") String verificationUri,
    @JsonProperty("verification_uri_complete") String verificationUriComplete,
    @JsonProperty("key_fingerprint") String keyFingerprint,
    @JsonProperty("pre_ticked") Integer preTicked,
    @JsonProperty("expires_in") long expiresIn,
    @JsonProperty("interval") long interval
) {

    /** The values to show to the person: every member except the enrollment code. */
    public EnrollmentCode code() {
        return new EnrollmentCode(userCode, verificationUri, verificationUriComplete, keyFingerprint, expiresIn);
    }

    /** The record without the enrollment code, which shows only as present or absent. */
    @Override
    public String toString() {
        return "EnrollmentStart[enrollmentCode=" + Models.secret(enrollmentCode) + ", userCode=" + userCode
            + ", verificationUri=" + verificationUri + ", keyFingerprint=" + keyFingerprint
            + ", preTicked=" + preTicked + ", expiresIn=" + expiresIn + ", interval=" + interval + "]";
    }
}
