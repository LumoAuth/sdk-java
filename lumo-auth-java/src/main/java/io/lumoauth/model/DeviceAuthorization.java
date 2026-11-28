package io.lumoauth.model;

import com.fasterxml.jackson.annotation.JsonProperty;

import java.time.Duration;
import java.util.Map;

/**
 * The answer to a device authorization request (RFC 8628 §3.2). Show {@link #userCode()} and
 * {@link #verificationUri()} (or a QR code of {@link #verificationUriComplete()}) to the person, then
 * poll with {@code lumo.auth().pollDeviceToken(deviceCode(), pollOptions(client))}.
 *
 * @param deviceCode              the code that the device presents at the token endpoint; keep it secret
 * @param userCode                the short code that the person types, for example {@code WDJB-MJHT}
 * @param verificationUri         the page where the person types the code
 * @param verificationUriComplete the page with the code filled in, or null
 * @param expiresIn               seconds until both codes expire
 * @param interval                the shortest wait between two polls, in seconds (0 when not sent: then 5)
 */
public record DeviceAuthorization(
    @JsonProperty("device_code") String deviceCode,
    @JsonProperty("user_code") String userCode,
    @JsonProperty("verification_uri") String verificationUri,
    @JsonProperty("verification_uri_complete") String verificationUriComplete,
    @JsonProperty("expires_in") int expiresIn,
    @JsonProperty("interval") int interval,
    Map<String, Object> raw
) implements RawPayload<DeviceAuthorization> {

    public DeviceAuthorization {
        raw = Models.map(raw);
    }

    @Override
    public DeviceAuthorization withRaw(Map<String, Object> value) {
        return new DeviceAuthorization(deviceCode, userCode, verificationUri, verificationUriComplete, expiresIn, interval, value);
    }

    /** Polling options with this answer's interval and lifetime, for the client that started the flow. */
    public TokenPollOptions pollOptions(ClientAuthentication client) {
        return TokenPollOptions.of(client)
            .interval(interval > 0 ? Duration.ofSeconds(interval) : null)
            .expiresIn(expiresIn > 0 ? Duration.ofSeconds(expiresIn) : null);
    }

    /** The record without the device code, which redeems the tokens. */
    @Override
    public String toString() {
        return "DeviceAuthorization[deviceCode=" + Models.secret(deviceCode) + ", userCode=" + userCode
            + ", verificationUri=" + verificationUri + ", expiresIn=" + expiresIn + ", interval=" + interval + "]";
    }
}
