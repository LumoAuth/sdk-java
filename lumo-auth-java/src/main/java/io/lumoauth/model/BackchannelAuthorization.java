package io.lumoauth.model;

import com.fasterxml.jackson.annotation.JsonProperty;

import java.time.Duration;

/**
 * The answer to a CIBA authentication request (CIBA Core §7.3). Poll with
 * {@code lumo.auth().pollBackchannelToken(authReqId(), pollOptions(client))}. An unknown person gets an
 * answer of the same shape, so the answer never says whether the hint named somebody.
 *
 * @param authReqId the handle to poll with; keep it secret
 * @param expiresIn seconds the request waits for the person
 * @param interval  the shortest wait between two polls, in seconds (0 when not sent: then 5)
 */
public record BackchannelAuthorization(
    @JsonProperty("auth_req_id") String authReqId,
    @JsonProperty("expires_in") int expiresIn,
    @JsonProperty("interval") int interval
) {

    /** Polling options with this answer's interval and lifetime. */
    public TokenPollOptions pollOptions(ClientAuthentication client) {
        return TokenPollOptions.of(client)
            .interval(interval > 0 ? Duration.ofSeconds(interval) : null)
            .expiresIn(expiresIn > 0 ? Duration.ofSeconds(expiresIn) : null);
    }

    @Override
    public String toString() {
        return "BackchannelAuthorization[authReqId=" + Models.secret(authReqId) + ", expiresIn=" + expiresIn
            + ", interval=" + interval + "]";
    }
}
