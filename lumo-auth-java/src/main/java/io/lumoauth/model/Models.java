package io.lumoauth.model;

import io.lumoauth.errors.LumoAuthValidationException;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/** Small helpers shared by the model records. */
public final class Models {

    private Models() {
    }

    /** An unmodifiable copy, or an empty list for null. Null elements are kept. */
    public static <T> List<T> list(List<T> in) {
        return in == null ? List.of() : Collections.unmodifiableList(new ArrayList<>(in));
    }

    /** An unmodifiable copy, or an empty map for null. Null values are kept. */
    public static <K, V> Map<K, V> map(Map<K, V> in) {
        return in == null ? Map.of() : Collections.unmodifiableMap(new LinkedHashMap<>(in));
    }

    /** Null for blank strings, so {@code Optional.ofNullable} works on wire values. */
    public static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value;
    }

    /** Parses an ISO-8601 timestamp (with offset or {@code Z}) the server sent. */
    public static Optional<Instant> parseInstant(String value) {
        if (value == null || value.isBlank()) {
            return Optional.empty();
        }
        try {
            return Optional.of(OffsetDateTime.parse(value).toInstant());
        } catch (DateTimeParseException e) {
            try {
                return Optional.of(Instant.parse(value));
            } catch (DateTimeParseException ignored) {
                return Optional.empty();
            }
        }
    }

    /**
     * For the {@code toString()} of a type that holds a credential: says whether the value is
     * there, and never prints it.
     */
    public static String secret(Object value) {
        return value == null || value instanceof String s && s.isEmpty() ? "absent" : "present";
    }

    /** For {@code toString()}: the names of headers or members, sorted, without their values. */
    public static String names(Map<String, ?> map) {
        return map == null ? "[]" : new java.util.TreeSet<>(map.keySet()).toString();
    }

    /** Splits a space-separated OAuth scope string, dropping empties. */
    public static List<String> splitScopes(String scope) {
        if (scope == null || scope.isBlank()) {
            return List.of();
        }
        return List.of(scope.trim().split("\\s+"));
    }

    /** Renders scopes for the wire. */
    public static String joinScopes(List<String> scopes) {
        return scopes == null ? "" : String.join(" ", scopes);
    }

    /**
     * RFC 9396 authorization details for a request: an unmodifiable copy, or an empty list for null.
     * Each entry must be an object with a non-empty string {@code type}; anything more (known types,
     * their fields) is the server's to check.
     *
     * @throws LumoAuthValidationException for an entry without a type
     */
    public static List<Map<String, Object>> authorizationDetails(List<? extends Map<String, ?>> in) {
        if (in == null) {
            return List.of();
        }
        List<Map<String, Object>> out = new ArrayList<>(in.size());
        for (Map<String, ?> entry : in) {
            if (entry == null || !(entry.get("type") instanceof String type) || type.isEmpty()) {
                throw new LumoAuthValidationException("each authorization_details entry must be an object with a non-empty string \"type\"");
            }
            out.add(Collections.unmodifiableMap(new LinkedHashMap<>(entry)));
        }
        return Collections.unmodifiableList(out);
    }

    /**
     * RFC 9396 authorization details as received (token response, access-token claim, introspection):
     * the objects of a JSON array with every member kept; an empty list when there are none.
     */
    public static List<Map<String, Object>> receivedAuthorizationDetails(Object value) {
        if (!(value instanceof List<?> list)) {
            return List.of();
        }
        List<Map<String, Object>> out = new ArrayList<>(list.size());
        for (Object entry : list) {
            if (entry instanceof Map<?, ?> map) {
                Map<String, Object> copy = new LinkedHashMap<>();
                map.forEach((k, v) -> copy.put(String.valueOf(k), v));
                out.add(Collections.unmodifiableMap(copy));
            }
        }
        return Collections.unmodifiableList(out);
    }

    /** The {@code type} of each authorization details entry, for a {@code toString} without the values. */
    static List<Object> detailTypes(List<Map<String, Object>> details) {
        return details.stream().map(entry -> entry.get("type")).toList();
    }
}
