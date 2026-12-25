package io.lumoauth.model;

/**
 * A transaction token: a signed token that lasts a few minutes and carries the user, the scope, the
 * purpose and the requesting workload to the internal services of one call chain. It is not an
 * access token, and the SDK never sends it in an {@code Authorization} header by itself. Pass it to
 * your internal services in the {@code Txn-Token} header, and verify it there with
 * {@code TransactionTokenVerifier}.
 *
 * @param token           the transaction token
 * @param expiresIn       the lifetime in seconds
 * @param issuedTokenType {@code urn:ietf:params:oauth:token-type:txn_token}
 */
public record TransactionToken(String token, int expiresIn, String issuedTokenType) {

    /** The record without the token, which shows only as present or absent. */
    @Override
    public String toString() {
        return "TransactionToken[token=" + Models.secret(token) + ", expiresIn=" + expiresIn
            + ", issuedTokenType=" + issuedTokenType + "]";
    }
}
