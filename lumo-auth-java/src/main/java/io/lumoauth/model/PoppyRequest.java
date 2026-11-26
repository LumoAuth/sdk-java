package io.lumoauth.model;

import java.util.AbstractMap;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;

/**
 * A request that a personal agent sent to your API, as {@code lumo.poppy().verifyRequest} takes it.
 *
 * <pre>{@code
 * PoppyRequest incoming = PoppyRequest.of("GET", "https://shop.example.com/api/orders",
 *     Map.of("Poppy-Session", sessionJwt, "Poppy-Version", "1.0", "Authorization", authorization));
 * }</pre>
 *
 * <p>You may pass every header of the request. The SDK sends LumoAuth only the five headers that
 * the protocol reads, so a cookie or an API key never leaves your service.
 *
 * @param method  the method of the request, in any case
 * @param url     the public address that the personal agent called. Build it from your configured
 *                public origin, never from the {@code Host} header. The SDK drops a query and a fragment.
 * @param headers the headers of the request as name and value pairs, in any case. A header may repeat.
 */
public record PoppyRequest(String method, String url, List<Map.Entry<String, String>> headers) {

    public PoppyRequest {
        List<Map.Entry<String, String>> copy = new ArrayList<>();
        if (headers != null) {
            for (Map.Entry<String, String> header : headers) {
                if (header != null && header.getKey() != null) {
                    copy.add(new AbstractMap.SimpleImmutableEntry<>(header.getKey(), header.getValue()));
                }
            }
        }
        headers = List.copyOf(copy);
    }

    /** A request whose headers have one value each. */
    public static PoppyRequest of(String method, String url, Map<String, String> headers) {
        return new PoppyRequest(method, url, headers == null ? List.of() : new ArrayList<>(headers.entrySet()));
    }

    /**
     * A request whose headers can have several values each, such as
     * {@code java.net.http.HttpHeaders.map()}.
     */
    public static PoppyRequest ofMultiValue(String method, String url, Map<String, ? extends Collection<String>> headers) {
        List<Map.Entry<String, String>> pairs = new ArrayList<>();
        if (headers != null) {
            headers.forEach((name, values) -> {
                if (values != null) {
                    values.forEach(value -> pairs.add(new AbstractMap.SimpleImmutableEntry<>(name, value)));
                }
            });
        }
        return new PoppyRequest(method, url, pairs);
    }

    /** The method, the address and the header names. Header values are never printed. */
    @Override
    public String toString() {
        TreeSet<String> names = new TreeSet<>(String.CASE_INSENSITIVE_ORDER);
        headers.forEach(header -> names.add(header.getKey()));
        return "PoppyRequest[method=" + method + ", url=" + url + ", headers=" + names + "]";
    }
}
