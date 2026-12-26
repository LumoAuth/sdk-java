package io.lumoauth;

import io.lumoauth.internal.Credentials;

/**
 * Supplies the bearer token for a request. It is called once per request, so an
 * implementation can refresh transparently. {@code null} means that there is no user
 * token here, and the client falls back to its API key. An empty or blank token is an
 * error: the call throws {@link io.lumoauth.errors.LumoAuthConfigException} before any request.
 *
 * <pre>{@code
 * LumoAuth lumo = LumoAuth.builder()
 *     .tokenProvider(() -> tokenCache.currentAccessToken())
 *     .build();
 * }</pre>
 */
@FunctionalInterface
public interface TokenProvider {
    /** The bearer token for this request, or null when there is none. Never an empty string. */
    String token();

    /**
     * A provider for a token that never changes.
     *
     * @throws io.lumoauth.errors.LumoAuthConfigException the token is null or empty, or it holds a character
     *                                                    that a token cannot have
     */
    static TokenProvider fixed(String token) {
        Credentials.require("the access token", token);
        return () -> token;
    }
}
