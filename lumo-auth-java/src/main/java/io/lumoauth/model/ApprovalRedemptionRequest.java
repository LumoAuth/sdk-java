package io.lumoauth.model;

import io.lumoauth.errors.LumoAuthValidationException;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * What the agent is about to do, for {@code approvals().redeem}. LumoAuth compares each value with
 * the facts that the person approved, and it refuses the redemption when one differs.
 *
 * <pre>{@code
 * lumo.approvals().redeem(token, ApprovalRedemptionRequest.forAmount("50.00", "USD"));
 * }</pre>
 *
 * @param callSha256 the digest of the exact call: 64 lower-case hex characters
 * @param amount     the amount of this action, as text such as {@code "50.00"}. A number has more than
 *                   one spelling, so the amount is a string.
 * @param currency   the currency of the amount
 */
public record ApprovalRedemptionRequest(String callSha256, String amount, String currency) {

    /** A redemption that states nothing about the action. */
    public static ApprovalRedemptionRequest empty() {
        return new ApprovalRedemptionRequest(null, null, null);
    }

    public static ApprovalRedemptionRequest forCall(String callSha256) {
        return new ApprovalRedemptionRequest(callSha256, null, null);
    }

    public static ApprovalRedemptionRequest forAmount(String amount, String currency) {
        return new ApprovalRedemptionRequest(null, amount, currency);
    }

    public ApprovalRedemptionRequest callSha256(String value) {
        return new ApprovalRedemptionRequest(value, amount, currency);
    }

    public ApprovalRedemptionRequest amount(String value, String currencyCode) {
        return new ApprovalRedemptionRequest(callSha256, value, currencyCode);
    }

    /** The JSON object of the request: the members that have a value, and no others. */
    public Map<String, Object> toBody() {
        Map<String, Object> body = new LinkedHashMap<>();
        put(body, "call_sha256", callSha256);
        put(body, "amount", amount);
        put(body, "currency", currency);
        return body;
    }

    private static void put(Map<String, Object> body, String name, String value) {
        if (value == null) {
            return;
        }
        if (value.isBlank()) {
            throw new LumoAuthValidationException(name + " is empty: give a value or leave it out");
        }
        body.put(name, value);
    }
}
