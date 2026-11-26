package io.lumoauth.spring;

import io.lumoauth.aauth.IncomingRequest;
import io.lumoauth.model.PoppyRequest;
import io.lumoauth.resources.PoppyResource;
import jakarta.servlet.http.HttpServletRequest;

import java.net.URI;
import java.util.AbstractMap;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Adapts a servlet request for the SDK.
 *
 * <p>For AAuth proof-of-possession verification:
 *
 * <pre>{@code
 * AAuthClaims claims = AAuthVerifier.verifyAuthToken(bearer, verifyOptions);
 * claims.verifyProofOfPossession(ServletRequests.toIncomingRequest(request, body));
 * }</pre>
 *
 * The body must be the exact bytes received (read it once, e.g. through a
 * {@code ContentCachingRequestWrapper}), since Content-Digest is computed over them.
 *
 * <p>For Personal Agent Protocol Session verification, see {@link #toPoppyRequest}.
 */
public final class ServletRequests {

    private ServletRequests() {
    }

    public static IncomingRequest toIncomingRequest(HttpServletRequest request, byte[] body) {
        Map<String, String> headers = new LinkedHashMap<>();
        Enumeration<String> names = request.getHeaderNames();
        while (names != null && names.hasMoreElements()) {
            String name = names.nextElement();
            headers.put(name, request.getHeader(name));
        }
        StringBuilder url = new StringBuilder(request.getRequestURL());
        if (request.getQueryString() != null && !request.getQueryString().isEmpty()) {
            url.append('?').append(request.getQueryString());
        }
        return new IncomingRequest(request.getMethod(), URI.create(url.toString()), headers, body);
    }

    /**
     * The request of a personal agent, as {@code lumo.poppy().verifyRequest} takes it.
     *
     * <p>The address is the public origin followed by {@link HttpServletRequest#getRequestURI()}:
     * the raw path as the client sent it, with the context path. The {@code Host} and
     * {@code X-Forwarded-*} headers are not read. Only the five headers of the protocol are
     * copied, and the request body is not read.
     *
     * @param publicOrigin the address that personal agents call, from your configuration,
     *                     such as {@code https://shop.example.com}
     */
    public static PoppyRequest toPoppyRequest(String publicOrigin, HttpServletRequest request) {
        List<Map.Entry<String, String>> headers = new ArrayList<>();
        for (String name : PoppyResource.FORWARDED_HEADERS) {
            Enumeration<String> values = request.getHeaders(name);
            while (values != null && values.hasMoreElements()) {
                headers.add(new AbstractMap.SimpleImmutableEntry<>(name, values.nextElement()));
            }
        }
        return PoppyResource.incomingRequest(publicOrigin, request.getMethod(), request.getRequestURI(), headers);
    }
}
