package io.lumoauth.verify;

import java.util.List;
import java.util.Map;

/**
 * The verified claims of a transaction token.
 *
 * @param transactionId      {@code txn}: the id of the call chain, the same in every service
 * @param subject            {@code sub}: the user or the agent that the chain works for
 * @param purpose            {@code purp}: what the chain does; null when the token names none
 * @param scope              {@code azd.scope}: the scope of the chain; null when the token names none
 * @param requestingWorkload {@code req_ctx.req_wl}: the workload that asked for the token
 * @param requestIp          {@code req_ctx.req_ip}: the address of the first request; null when absent
 * @param issuedAt           {@code iat}, in seconds since the epoch
 * @param expiresAt          {@code exp}, in seconds since the epoch
 * @param claims             every claim of the token
 */
public record TransactionTokenClaims(String transactionId, String subject, String purpose, String scope,
                                     String requestingWorkload, String requestIp, long issuedAt, long expiresAt,
                                     Map<String, Object> claims) {

    public TransactionTokenClaims {
        claims = claims == null ? Map.of() : java.util.Collections.unmodifiableMap(new java.util.LinkedHashMap<>(claims));
    }

    /** The scope values, split on white space. */
    public List<String> scopes() {
        return scope == null || scope.isBlank() ? List.of() : List.of(scope.strip().split("\\s+"));
    }

    public boolean hasScope(String value) {
        return scopes().contains(value);
    }
}
