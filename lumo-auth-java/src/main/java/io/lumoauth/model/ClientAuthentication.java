package io.lumoauth.model;

import io.lumoauth.errors.LumoAuthValidationException;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;
import java.util.function.Supplier;

/**
 * How an application authenticates itself at the token endpoint (RFC 6749 §2.3, RFC 7523 §2.2). A
 * confidential application needs it for a token exchange of its own; an agent that acts with its
 * {@code actorToken} does not.
 *
 * <pre>{@code
 * ClientAuthentication.secretBasic(clientId, clientSecret)      // Authorization: Basic (client_secret_basic)
 * ClientAuthentication.secretPost(clientId, clientSecret)       // client_id and client_secret in the form
 * ClientAuthentication.privateKeyJwt(clientId, () -> signAssertion())   // a signed client assertion JWT
 * }</pre>
 *
 * The SDK has no JWT signer of its own: for {@code private_key_jwt}, sign each assertion with your JOSE
 * library ({@code iss} and {@code sub} = the client ID, {@code aud} = the organization's issuer, a short
 * {@code exp} and a new {@code jti}). The supplier is called once per request, because LumoAuth accepts
 * each {@code jti} once.
 */
public final class ClientAuthentication {

    /** The token endpoint authentication method that this value uses. */
    public enum Method {
        CLIENT_SECRET_BASIC, CLIENT_SECRET_POST, PRIVATE_KEY_JWT
    }

    /** RFC 7523 client assertion type. */
    public static final String ASSERTION_TYPE_JWT_BEARER = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

    private final Method method;
    private final String clientId;
    private final String clientSecret;
    private final Supplier<String> assertion;

    private ClientAuthentication(Method method, String clientId, String clientSecret, Supplier<String> assertion) {
        if (clientId == null || clientId.isBlank()) {
            throw new LumoAuthValidationException("clientId is required for client authentication");
        }
        if (method != Method.PRIVATE_KEY_JWT && (clientSecret == null || clientSecret.isBlank())) {
            throw new LumoAuthValidationException("clientSecret is required for " + method.name().toLowerCase(java.util.Locale.ROOT));
        }
        if (method == Method.PRIVATE_KEY_JWT && assertion == null) {
            throw new LumoAuthValidationException("an assertion supplier is required for private_key_jwt");
        }
        this.method = method;
        this.clientId = clientId;
        this.clientSecret = clientSecret;
        this.assertion = assertion;
    }

    /** {@code client_secret_basic}: the client ID and secret in an {@code Authorization: Basic} header. */
    public static ClientAuthentication secretBasic(String clientId, String clientSecret) {
        return new ClientAuthentication(Method.CLIENT_SECRET_BASIC, clientId, clientSecret, null);
    }

    /** {@code client_secret_post}: the client ID and secret as form fields. */
    public static ClientAuthentication secretPost(String clientId, String clientSecret) {
        return new ClientAuthentication(Method.CLIENT_SECRET_POST, clientId, clientSecret, null);
    }

    /** {@code private_key_jwt}: a client assertion that {@code assertion} signs, one for each request. */
    public static ClientAuthentication privateKeyJwt(String clientId, Supplier<String> assertion) {
        return new ClientAuthentication(Method.PRIVATE_KEY_JWT, clientId, null, assertion);
    }

    public Method method() {
        return method;
    }

    public String clientId() {
        return clientId;
    }

    /**
     * Adds the authentication to a token request: form fields, and for {@code client_secret_basic} the
     * {@code Authorization} header. SDK-internal.
     */
    public void applyTo(Map<String, String> form, Map<String, String> headers) {
        switch (method) {
            case CLIENT_SECRET_BASIC -> headers.put("Authorization", "Basic " + Base64.getEncoder().encodeToString(
                (formEncode(clientId) + ":" + formEncode(clientSecret)).getBytes(StandardCharsets.UTF_8)));
            case CLIENT_SECRET_POST -> {
                form.put("client_id", clientId);
                form.put("client_secret", clientSecret);
            }
            case PRIVATE_KEY_JWT -> {
                String jwt = assertion.get();
                if (jwt == null || jwt.isBlank()) {
                    throw new LumoAuthValidationException("the assertion supplier returned no client assertion");
                }
                form.put("client_id", clientId);
                form.put("client_assertion_type", ASSERTION_TYPE_JWT_BEARER);
                form.put("client_assertion", jwt);
            }
            default -> throw new IllegalStateException("unknown method " + method);
        }
    }

    /** RFC 6749 §2.3.1: the ID and the secret are form-encoded before they are joined. */
    private static String formEncode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    /** Without the secret: it shows only as present or absent. */
    @Override
    public String toString() {
        return "ClientAuthentication[method=" + method + ", clientId=" + clientId + ", clientSecret=" + Models.secret(clientSecret)
            + "]";
    }
}
