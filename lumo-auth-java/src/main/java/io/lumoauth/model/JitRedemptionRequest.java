package io.lumoauth.model;

import io.lumoauth.CallDigest;
import io.lumoauth.errors.LumoAuthValidationException;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * A request to redeem one use of a just-in-time grant, for {@code jit().redeem}. There are two forms.
 * {@link #withToken} presents the JIT token of the grant as the credential. {@link #forGrant} names
 * the grant by its ID, and the agent client's own credential authenticates the request.
 *
 * <pre>{@code
 * lumo.jit().redeem(JitRedemptionRequest.withToken(jitToken).call("create_refund", arguments));
 * agent.jit().redeem(JitRedemptionRequest.forGrant(grantId).amount("50.00", "USD"));
 * }</pre>
 *
 * @param token      the JIT token of the grant, or null for the form with a grant ID
 * @param grantId    the ID of the grant, or null for the form with a JIT token
 * @param callSha256 the digest of the exact call: 64 lower-case hexadecimal characters
 * @param amount     the amount of this action as a decimal string such as {@code "50.00"}
 * @param currency   the ISO 4217 code of the amount's currency in upper case; required with an amount
 */
public record JitRedemptionRequest(String token, String grantId, String callSha256, String amount, String currency) {

    private static final Pattern CURRENCY = Pattern.compile("^[A-Z]{3}$");

    /** A redemption with the JIT token of the grant as the credential. */
    public static JitRedemptionRequest withToken(String jitToken) {
        return new JitRedemptionRequest(jitToken, null, null, null, null);
    }

    /** A redemption of the grant with this ID, with the agent client's own credential. */
    public static JitRedemptionRequest forGrant(String grantId) {
        return new JitRedemptionRequest(null, grantId, null, null, null);
    }

    /** The digest of the call that is about to run, from {@link CallDigest#of}. */
    public JitRedemptionRequest callSha256(String digest) {
        return new JitRedemptionRequest(token, grantId, digest, amount, currency);
    }

    /** The call that is about to run. The SDK computes its digest. */
    public JitRedemptionRequest call(String name, Object arguments) {
        return callSha256(CallDigest.of(name, arguments));
    }

    /** The amount of the action that is about to run, as a decimal string, with its currency. */
    public JitRedemptionRequest amount(String value, String currencyCode) {
        return new JitRedemptionRequest(token, grantId, callSha256, value, currencyCode);
    }

    /** True for the form that presents a JIT token. */
    public boolean usesToken() {
        return token != null;
    }

    /**
     * The JSON object of the request: the members that have a value, and no others.
     *
     * @throws LumoAuthValidationException neither or both of token and grant ID, a digest that is not 64
     *                                     lower-case hexadecimal characters, an amount that is not a
     *                                     decimal string, or an amount without a currency code
     */
    public Map<String, Object> toBody() {
        boolean byToken = token != null && !token.isBlank();
        boolean byGrant = grantId != null && !grantId.isBlank();
        if (byToken == byGrant) {
            throw new LumoAuthValidationException(byToken
                ? "give the JIT token or the grant ID, not both"
                : "a redemption needs the JIT token of the grant (withToken) or its ID (forGrant)");
        }
        if (callSha256 != null && !CallDigest.isDigest(callSha256)) {
            throw new LumoAuthValidationException(
                "callSha256 must be 64 lower-case hexadecimal characters: use CallDigest.of(name, arguments)");
        }
        if (amount != null && amount.isBlank()) {
            throw new LumoAuthValidationException("amount is empty: give a decimal string such as \"50.00\" or leave it out");
        }
        if (amount != null && (currency == null || !CURRENCY.matcher(currency).matches())) {
            throw new LumoAuthValidationException("an amount needs its currency as an ISO 4217 code in upper case, such as USD");
        }
        if (amount == null && currency != null) {
            throw new LumoAuthValidationException("a currency needs an amount");
        }
        Map<String, Object> body = new LinkedHashMap<>();
        if (byGrant) {
            body.put("grant_id", grantId);
        }
        if (callSha256 != null) {
            body.put("call_sha256", callSha256);
        }
        if (amount != null) {
            body.put("amount", amount);
            body.put("currency", currency);
        }
        return body;
    }

    /** The record without the JIT token, which shows only as present or absent. */
    @Override
    public String toString() {
        return "JitRedemptionRequest[token=" + Models.secret(token) + ", grantId=" + grantId + ", callSha256=" + callSha256
            + ", amount=" + amount + ", currency=" + currency + "]";
    }
}
