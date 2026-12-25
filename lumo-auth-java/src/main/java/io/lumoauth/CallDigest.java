package io.lumoauth;

import com.fasterxml.jackson.databind.JsonNode;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.internal.CanonicalJson;
import io.lumoauth.internal.Json;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * The digest of one exact call ({@code call_sha256}): the name of a tool or action with its
 * arguments. LumoAuth computes the same digest, so an approval or a grant that carries it can be
 * redeemed for this call and for no other.
 *
 * <pre>{@code
 * String digest = CallDigest.of("create_refund", Map.of("order_id", "order_8841", "amount", "50.00", "currency", "USD"));
 * lumo.approvals().redeem(token, ApprovalRedemptionRequest.forCall(digest));
 * }</pre>
 *
 * <p>The digest is the lower-case hex SHA-256 of the UTF-8 bytes of the canonical JSON (RFC 8785) of
 * {@code {"arguments": A, "name": N}}. The order of the keys and white space do not change it. A
 * changed value, a changed name and a changed order of an array do. Numbers are doubles: write an
 * amount of money, and a whole number beyond 2^53, as a string.
 */
public final class CallDigest {

    private static final Pattern DIGEST = Pattern.compile("^[0-9a-f]{64}$");

    private CallDigest() {
    }

    /**
     * The digest of a call.
     *
     * @param name      the name of the tool or action, exactly as the code that runs it receives it
     * @param arguments the arguments as a JSON object: a {@code Map}, a Jackson {@code JsonNode} object,
     *                  or a record or bean that is written as an object. Null counts as no arguments.
     * @throws LumoAuthValidationException a null name, arguments that are not a JSON object, or a value
     *                                     without a JSON form, such as a number that is not finite
     */
    public static String of(String name, Object arguments) {
        return CanonicalJson.sha256Hex(canonical(name, arguments));
    }

    /** The canonical text that {@link #of} digests. Compare it with LumoAuth's to find a difference. */
    public static String canonical(String name, Object arguments) {
        if (name == null) {
            throw new LumoAuthValidationException("the name of the call is required");
        }
        Map<String, Object> call = new LinkedHashMap<>();
        call.put("arguments", object(arguments));
        call.put("name", name);
        return CanonicalJson.strict(call);
    }

    /** Whether a text has the form of a call digest: 64 lower-case hexadecimal characters. */
    public static boolean isDigest(String value) {
        return value != null && DIGEST.matcher(value).matches();
    }

    private static Object object(Object arguments) {
        if (arguments == null) {
            return Map.of();
        }
        if (arguments instanceof Map<?, ?>) {
            return arguments;
        }
        JsonNode node;
        try {
            node = arguments instanceof JsonNode given ? given : Json.mapper().valueToTree(arguments);
        } catch (RuntimeException e) {
            node = null;
        }
        if (node == null || node.isNull() && !(arguments instanceof JsonNode)) {
            throw new LumoAuthValidationException("the arguments of a call must be a JSON object");
        }
        if (node.isNull()) {
            return Map.of();
        }
        if (!node.isObject()) {
            throw new LumoAuthValidationException("the arguments of a call must be a JSON object");
        }
        return Json.toValue(node);
    }
}
