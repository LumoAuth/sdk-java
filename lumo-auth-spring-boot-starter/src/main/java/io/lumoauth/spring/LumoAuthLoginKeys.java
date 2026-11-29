package io.lumoauth.spring;

import io.lumoauth.jose.ClientAssertionSigner;
import io.lumoauth.jose.DpopProofSigner;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.internal.Json;
import io.lumoauth.jose.SigningKey;
import io.lumoauth.model.Models;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

/**
 * The keys and request settings of the browser sign-in, read from {@code lumoauth.login.*}: the
 * application's private key ({@code private-key}, for {@code private_key_jwt} and signed request
 * objects), the DPoP key ({@code dpop}, {@code dpop-private-key}), the response mode and the RFC 9396
 * authorization details ({@code authorization-details}). Each can be absent.
 */
public final class LumoAuthLoginKeys {

    private final SigningKey clientKey;
    private final DpopProofSigner dpop;
    private final boolean signRequests;
    private final String responseMode;
    private final List<Map<String, Object>> authorizationDetails;

    public LumoAuthLoginKeys(SigningKey clientKey, DpopProofSigner dpop, boolean signRequests, String responseMode) {
        this(clientKey, dpop, signRequests, responseMode, null);
    }

    /**
     * @param authorizationDetails RFC 9396 authorization details for each sign-in (objects with a non-empty
     *                             {@code type}), or null
     */
    public LumoAuthLoginKeys(SigningKey clientKey, DpopProofSigner dpop, boolean signRequests, String responseMode,
                             List<? extends Map<String, ?>> authorizationDetails) {
        if (signRequests && clientKey == null) {
            throw new IllegalStateException("lumoauth.login.sign-requests needs lumoauth.login.private-key");
        }
        this.clientKey = clientKey;
        this.dpop = dpop;
        this.signRequests = signRequests;
        this.responseMode = responseMode == null || responseMode.isBlank() ? null : responseMode.strip();
        this.authorizationDetails = Models.authorizationDetails(authorizationDetails);
    }

    /** The keys that the properties name. */
    public static LumoAuthLoginKeys from(LumoAuthProperties.Login login) {
        SigningKey key = login.getPrivateKey() == null || login.getPrivateKey().isBlank() ? null
            : SigningKey.fromPem(login.getPrivateKey(), blankToNull(login.getKeyAlgorithm()), blankToNull(login.getKeyId()));
        DpopProofSigner dpop = !login.isDpop() ? null
            : login.getDpopPrivateKey() == null || login.getDpopPrivateKey().isBlank() ? DpopProofSigner.generate()
            : DpopProofSigner.fromPem(login.getDpopPrivateKey());
        return new LumoAuthLoginKeys(key, dpop, login.isSignRequests(), login.getResponseMode(),
            authorizationDetails(login.getAuthorizationDetails()));
    }

    /** {@code lumoauth.login.authorization-details}: a JSON array of objects, each with a non-empty {@code type}. */
    @SuppressWarnings("unchecked")
    static List<Map<String, Object>> authorizationDetails(String json) {
        if (json == null || json.isBlank()) {
            return List.of();
        }
        String rule = "lumoauth.login.authorization-details must be a JSON array of objects, each with a non-empty \"type\"";
        Object value = Json.toValue(Json.tryParse(json.getBytes(StandardCharsets.UTF_8)));
        if (!(value instanceof List<?> list) || !list.stream().allMatch(Map.class::isInstance)) {
            throw new IllegalStateException(rule);
        }
        try {
            return Models.authorizationDetails((List<Map<String, Object>>) list);
        } catch (LumoAuthValidationException e) {
            // No cause: the message that names the property is the root of the start failure.
            throw new IllegalStateException(rule);
        }
    }

    /** The application's key, or null. */
    public SigningKey clientKey() {
        return clientKey;
    }

    /** The assertion signer of the application's key, or null. */
    public ClientAssertionSigner assertionSigner() {
        return clientKey == null ? null : ClientAssertionSigner.of(clientKey);
    }

    /** The DPoP signer, or null. */
    public DpopProofSigner dpop() {
        return dpop;
    }

    /** Whether authorization requests are signed (JAR). */
    public boolean signRequests() {
        return signRequests;
    }

    /** The RFC 9396 authorization details of each sign-in; empty for none. */
    public List<Map<String, Object>> authorizationDetails() {
        return authorizationDetails;
    }

    /** The response mode of the authorization request, or null. */
    public String responseMode() {
        return responseMode;
    }

    /** Whether the response mode asks for a signed response (JARM). */
    public boolean signedResponses() {
        return responseMode != null && responseMode.endsWith("jwt");
    }

    private static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value.strip();
    }

    @Override
    public String toString() {
        return "LumoAuthLoginKeys[clientKey=" + clientKey + ", dpop=" + dpop + ", signRequests=" + signRequests
            + ", responseMode=" + responseMode + "]";
    }
}
