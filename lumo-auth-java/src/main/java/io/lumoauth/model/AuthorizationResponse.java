package io.lumoauth.model;

import java.util.Map;
import java.util.Optional;

/**
 * The parameters of an authorization response, read from a verified JARM response JWT (or from the
 * plain callback query): a code and its state, or an error.
 *
 * @param code             the authorization code, or null for an error
 * @param state            the state of the request
 * @param iss              the issuer that answered (RFC 9207)
 * @param error            the error code, or null
 * @param errorDescription the error text, or null
 * @param claims           every claim of the response JWT (empty for a plain callback)
 */
public record AuthorizationResponse(String code, String state, String iss, String error, String errorDescription,
                                    Map<String, Object> claims) {

    public AuthorizationResponse {
        claims = Models.map(claims);
    }

    /** Whether the response carries an error instead of a code. */
    public boolean isError() {
        return error != null && !error.isEmpty();
    }

    public Optional<String> codeOpt() {
        return Optional.ofNullable(Models.blankToNull(code));
    }

    /** Without the code, which redeems tokens. */
    @Override
    public String toString() {
        return "AuthorizationResponse[code=" + Models.secret(code) + ", state=" + Models.secret(state) + ", iss=" + iss
            + ", error=" + error + ", errorDescription=" + errorDescription + "]";
    }
}
