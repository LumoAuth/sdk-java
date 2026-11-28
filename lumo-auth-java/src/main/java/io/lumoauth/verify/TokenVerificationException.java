package io.lumoauth.verify;

import io.lumoauth.errors.LumoAuthAuthenticationException;

/**
 * A token, a DPoP proof or a signed authorization response was refused by local verification.
 * {@link #code()} says why, {@link #statusCode()} is the HTTP status that a resource server answers
 * with: 401, or 503 when the issuer's keys could not be read. The message names the rule that failed
 * and never contains the token.
 */
public class TokenVerificationException extends LumoAuthAuthenticationException {

    /** The access token is not acceptable. */
    public static final String INVALID_TOKEN = "invalid_token";
    /** The DPoP proof, or the binding of the token to it, is not acceptable. */
    public static final String INVALID_DPOP_PROOF = "invalid_dpop_proof";
    /** The issuer's discovery document or key set could not be read. */
    public static final String KEYS_UNAVAILABLE = "jwks_fetch_failed";
    /** The JIT token is not acceptable. */
    public static final String INVALID_JIT_TOKEN = "invalid_jit_token";
    /** The JIT token is valid but belongs to another caller. */
    public static final String JIT_TOKEN_NOT_FOR_CALLER = "jit_token_not_for_caller";
    /** The JARM response JWT is not acceptable. */
    public static final String INVALID_AUTHORIZATION_RESPONSE = "invalid_authorization_response";

    public TokenVerificationException(String code, String message) {
        super(KEYS_UNAVAILABLE.equals(code) ? 503 : 401, code, message, null);
    }
}
