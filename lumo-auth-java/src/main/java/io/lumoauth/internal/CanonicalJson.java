package io.lumoauth.internal;

import com.fasterxml.jackson.databind.JsonNode;
import io.lumoauth.errors.LumoAuthValidationException;

import java.lang.reflect.Array;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.math.MathContext;
import java.math.RoundingMode;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HexFormat;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * The canonical JSON text of a value (RFC 8785, the JSON Canonicalization Scheme), for the digests
 * that every LumoAuth SDK and the server compute alike: the keys of every object sorted by UTF-16
 * code unit, no white space, and strings and numbers written as ECMAScript's {@code JSON.stringify}
 * writes them. This class is the one routine of the SDK for it.
 *
 * <p>Two callers use it. The digest of a tool-call receipt accepts every value: one without a JSON
 * form gives the text {@code "[unserializable]"}, so that a receipt is still sent
 * ({@link #of(Object)}). The digest of an exact call refuses such a value, because an approval must
 * not be bound to a text that stands for many calls ({@link #strict(Object)}).
 */
public final class CanonicalJson {

    /** The canonical text of a value that has no JSON form, for a receipt. */
    public static final String UNSERIALIZABLE = "\"[unserializable]\"";

    private static final BigInteger MAX_SAFE = BigInteger.valueOf(1L << 53);

    private CanonicalJson() {
    }

    /** The canonical text. A null value counts as the empty object. A value without a JSON form gives {@link #UNSERIALIZABLE}. */
    public static String of(Object value) {
        if (value == null) {
            return "{}";
        }
        try {
            return text(value, false);
        } catch (Unserializable | StackOverflowError e) {
            return UNSERIALIZABLE;
        }
    }

    /**
     * The canonical text of a value that must have a JSON form.
     *
     * @throws LumoAuthValidationException a number that is not finite, a cycle, a map key that is not a
     *                                     string, a string with half of a surrogate pair, or an object
     *                                     without a JSON form
     */
    public static String strict(Object value) {
        try {
            return text(value, true);
        } catch (Unserializable | StackOverflowError e) {
            throw new LumoAuthValidationException("the value has no JSON form: it holds a number that is not finite, "
                + "a cycle, a key that is not a string, or an object that cannot be written as JSON");
        }
    }

    /** The lower-case hex SHA-256 digest of {@link #of(Object)} in UTF-8. */
    public static String sha256(Object value) {
        return sha256Hex(of(value));
    }

    /** The lower-case hex SHA-256 digest of a text in UTF-8. */
    public static String sha256Hex(String text) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }

    private static String text(Object value, boolean strict) {
        StringBuilder out = new StringBuilder();
        write(value, out, Collections.newSetFromMap(new IdentityHashMap<>()), 0, strict);
        return out.toString();
    }

    private static final class Unserializable extends RuntimeException {
        private static final long serialVersionUID = 1L;

        Unserializable() {
            super(null, null, false, false);
        }
    }

    private static void write(Object value, StringBuilder out, Set<Object> open, int depth, boolean strict) {
        if (depth > 200) {
            throw new Unserializable();
        }
        if (value == null) {
            out.append("null");
        } else if (value instanceof String s) {
            string(s, out, strict);
        } else if (value instanceof Boolean b) {
            out.append(b ? "true" : "false");
        } else if (value instanceof Number n) {
            out.append(number(n));
        } else if (value instanceof Character c) {
            string(String.valueOf(c), out, strict);
        } else if (value instanceof Enum<?> e) {
            string(e.name(), out, strict);
        } else if (value instanceof JsonNode node) {
            write(Json.toValue(node), out, open, depth, strict);
        } else if (value instanceof Map<?, ?> map) {
            enter(map, open);
            TreeMap<String, Object> sorted = new TreeMap<>();
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                if (!(entry.getKey() instanceof String key)) {
                    throw new Unserializable();
                }
                sorted.put(key, entry.getValue());
            }
            out.append('{');
            boolean first = true;
            for (Map.Entry<String, Object> entry : sorted.entrySet()) {
                if (!first) {
                    out.append(',');
                }
                first = false;
                string(entry.getKey(), out, strict);
                out.append(':');
                write(entry.getValue(), out, open, depth + 1, strict);
            }
            out.append('}');
            open.remove(map);
        } else if (value instanceof Iterable<?> items) {
            enter(items, open);
            list(items, out, open, depth, strict);
            open.remove(items);
        } else if (value.getClass().isArray()) {
            List<Object> items = new ArrayList<>();
            for (int i = 0; i < Array.getLength(value); i++) {
                items.add(Array.get(value, i));
            }
            list(items, out, open, depth, strict);
        } else {
            // A record or a bean: its JSON form is the one that the SDK's JSON mapper gives it.
            if (value.getClass() == Object.class) {
                throw new Unserializable();
            }
            Object tree;
            try {
                tree = Json.toValue(Json.mapper().valueToTree(value));
            } catch (RuntimeException e) {
                throw new Unserializable();
            }
            if (tree instanceof Map<?, ?> members && members.isEmpty() && !value.getClass().isRecord()) {
                // An object that shows no member has no JSON form.
                throw new Unserializable();
            }
            if (tree == null || tree == value || !(tree instanceof Map || tree instanceof List || tree instanceof String
                || tree instanceof Number || tree instanceof Boolean)) {
                throw new Unserializable();
            }
            write(tree, out, open, depth + 1, strict);
        }
    }

    private static void enter(Object container, Set<Object> open) {
        if (!open.add(container)) {
            throw new Unserializable();
        }
    }

    private static void list(Iterable<?> items, StringBuilder out, Set<Object> open, int depth, boolean strict) {
        out.append('[');
        boolean first = true;
        for (Object item : items) {
            if (!first) {
                out.append(',');
            }
            first = false;
            write(item, out, open, depth + 1, strict);
        }
        out.append(']');
    }

    private static void string(String value, StringBuilder out, boolean strict) {
        out.append('"');
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\b' -> out.append("\\b");
                case '\f' -> out.append("\\f");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    boolean pairedHigh = Character.isHighSurrogate(c) && i + 1 < value.length()
                        && Character.isLowSurrogate(value.charAt(i + 1));
                    boolean half = Character.isSurrogate(c) && !pairedHigh;
                    if (half && strict) {
                        // Half of a surrogate pair is not a character and has no UTF-8 form.
                        throw new Unserializable();
                    }
                    if (c < 0x20 || half) {
                        out.append(String.format("\\u%04x", (int) c));
                    } else if (pairedHigh) {
                        out.append(c).append(value.charAt(++i));
                    } else {
                        out.append(c);
                    }
                }
            }
        }
        out.append('"');
    }

    /** A number as ECMAScript's Number-to-string conversion writes it. */
    private static String number(Number n) {
        if (n instanceof Integer || n instanceof Long || n instanceof Short || n instanceof Byte) {
            long v = n.longValue();
            return v != Long.MIN_VALUE && Math.abs(v) <= (1L << 53) ? Long.toString(v) : fromDouble((double) v);
        }
        if (n instanceof BigInteger big) {
            return big.abs().compareTo(MAX_SAFE) <= 0 ? big.toString() : fromDouble(big.doubleValue());
        }
        if (n instanceof Float f) {
            if (f.isNaN() || f.isInfinite()) {
                throw new Unserializable();
            }
            // A float is written with its own shortest digits, as a JSON mapper writes it.
            return fromDecimal(new BigDecimal(Float.toString(f)));
        }
        if (n instanceof BigDecimal decimal) {
            return fromDouble(decimal.doubleValue());
        }
        return fromDouble(n.doubleValue());
    }

    private static String fromDouble(double d) {
        if (Double.isNaN(d) || Double.isInfinite(d)) {
            throw new Unserializable();
        }
        if (d == 0) {
            return "0";
        }
        return fromDecimal(shortest(d));
    }

    /**
     * The decimal with the fewest digits that reads back as the same double, and of those the one
     * nearest to the double. This is the digit string of ECMAScript's Number-to-string conversion. The
     * JDK's own {@code Double.toString} gives more digits for some values before Java 19.
     */
    static BigDecimal shortest(double d) {
        BigDecimal exact = new BigDecimal(d);
        for (int digits = 1; digits <= 17; digits++) {
            BigDecimal down = exact.round(new MathContext(digits, RoundingMode.DOWN));
            BigDecimal up = exact.round(new MathContext(digits, RoundingMode.UP));
            boolean downReads = down.doubleValue() == d;
            boolean upReads = up.doubleValue() == d;
            if (downReads && upReads) {
                int nearer = exact.subtract(down).abs().compareTo(up.subtract(exact).abs());
                if (nearer != 0) {
                    return nearer < 0 ? down : up;
                }
                // A tie: the decimal whose last digit is even.
                return down.unscaledValue().testBit(0) ? up : down;
            }
            if (downReads) {
                return down;
            }
            if (upReads) {
                return up;
            }
        }
        return exact;
    }

    private static String fromDecimal(BigDecimal value) {
        if (value.signum() == 0) {
            return "0";
        }
        String sign = value.signum() < 0 ? "-" : "";
        BigDecimal abs = value.abs().stripTrailingZeros();
        String digits = abs.unscaledValue().toString();
        int k = digits.length();
        // The value is 0.digits x 10^n.
        int n = k - abs.scale();
        StringBuilder out = new StringBuilder(sign);
        if (k <= n && n <= 21) {
            out.append(digits).append("0".repeat(n - k));
        } else if (0 < n && n <= 21) {
            out.append(digits, 0, n).append('.').append(digits, n, k);
        } else if (-6 < n && n <= 0) {
            out.append("0.").append("0".repeat(-n)).append(digits);
        } else {
            int exponent = n - 1;
            out.append(digits.charAt(0));
            if (k > 1) {
                out.append('.').append(digits, 1, k);
            }
            out.append('e').append(exponent < 0 ? '-' : '+').append(Math.abs(exponent));
        }
        return out.toString();
    }
}
