package io.lumoauth.model;

import java.util.Arrays;
import java.util.List;

/**
 * A request for a transaction token: {@code lumo.auth().requestTransactionToken(request)}.
 *
 * @param subjectToken     the token of the incoming request. Required.
 * @param subjectTokenType what {@code subjectToken} is; null for an access token. An ID token and a
 *                         JWT are also accepted; a refresh token is not.
 * @param purpose          what the call chain does, such as {@code schedule-meeting}: 1 to 64
 *                         printable ASCII characters without a space; null for none
 * @param scopes           a narrower scope for the call chain; empty for the scope of the subject token
 * @param client           how the application authenticates; null for the client ID and secret of
 *                         the {@code LumoAuth} client
 */
public record TransactionTokenRequest(String subjectToken, String subjectTokenType, String purpose, List<String> scopes,
                                      ClientAuthentication client) {

    public TransactionTokenRequest {
        scopes = Models.list(scopes);
    }

    public static TransactionTokenRequest of(String subjectToken) {
        return new TransactionTokenRequest(subjectToken, null, null, null, null);
    }

    public TransactionTokenRequest subjectTokenType(String value) {
        return new TransactionTokenRequest(subjectToken, value, purpose, scopes, client);
    }

    public TransactionTokenRequest purpose(String value) {
        return new TransactionTokenRequest(subjectToken, subjectTokenType, value, scopes, client);
    }

    public TransactionTokenRequest scopes(List<String> value) {
        return new TransactionTokenRequest(subjectToken, subjectTokenType, purpose, value, client);
    }

    public TransactionTokenRequest scopes(String... value) {
        return scopes(value == null ? null : Arrays.asList(value));
    }

    public TransactionTokenRequest client(ClientAuthentication value) {
        return new TransactionTokenRequest(subjectToken, subjectTokenType, purpose, scopes, value);
    }

    /** The record without the subject token, which shows only as present or absent. */
    @Override
    public String toString() {
        return "TransactionTokenRequest[subjectToken=" + Models.secret(subjectToken) + ", subjectTokenType=" + subjectTokenType
            + ", purpose=" + purpose + ", scopes=" + scopes + "]";
    }
}
