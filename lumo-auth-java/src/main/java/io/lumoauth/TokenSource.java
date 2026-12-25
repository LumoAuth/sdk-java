package io.lumoauth;

/**
 * The minimal contract the JIT and delegation helpers need: where the
 * instance lives, which org it belongs to, and a bearer token that stays
 * fresh. {@link LumoAgent} satisfies it.
 */
public interface TokenSource {
    String baseUrl();

    String orgId();

    /**
     * The organization's custom domain, or null when it has none. With a custom domain,
     * {@link #baseUrl} is that domain and no request path carries the organization.
     */
    default String customDomain() {
        return null;
    }

    /** A valid access token, authenticating or refreshing as needed. */
    String accessToken();

    /**
     * The DPoP signer that the token is bound to, or null for a bearer token. Helpers that call with the
     * token (JIT, delegation) then present it with the {@code DPoP} scheme and a proof.
     */
    default io.lumoauth.jose.DpopProofSigner dpop() {
        return null;
    }

    /**
     * The function that gives the W3C {@code traceparent} for each request, or null. The JIT and
     * delegation helpers use it for their own requests, so that they continue the caller's trace.
     */
    default java.util.function.Supplier<String> traceparentProvider() {
        return null;
    }
}
