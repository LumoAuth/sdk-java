package io.lumoauth.spring;

import io.lumoauth.jose.ClientAssertionSigner;
import io.lumoauth.jose.DpopProofSigner;
import io.lumoauth.jose.SigningKey;

/**
 * The keys of the browser sign-in, read from {@code lumoauth.login.*}: the application's private key
 * ({@code private-key}, for {@code private_key_jwt} and signed request objects) and the DPoP key
 * ({@code dpop}, {@code dpop-private-key}). Either can be absent.
 */
public final class LumoAuthLoginKeys {

    private final SigningKey clientKey;
    private final DpopProofSigner dpop;
    private final boolean signRequests;
    private final String responseMode;

    public LumoAuthLoginKeys(SigningKey clientKey, DpopProofSigner dpop, boolean signRequests, String responseMode) {
        if (signRequests && clientKey == null) {
            throw new IllegalStateException("lumoauth.login.sign-requests needs lumoauth.login.private-key");
        }
        this.clientKey = clientKey;
        this.dpop = dpop;
        this.signRequests = signRequests;
        this.responseMode = responseMode == null || responseMode.isBlank() ? null : responseMode.strip();
    }

    /** The keys that the properties name. */
    public static LumoAuthLoginKeys from(LumoAuthProperties.Login login) {
        SigningKey key = login.getPrivateKey() == null || login.getPrivateKey().isBlank() ? null
            : SigningKey.fromPem(login.getPrivateKey(), blankToNull(login.getKeyAlgorithm()), blankToNull(login.getKeyId()));
        DpopProofSigner dpop = !login.isDpop() ? null
            : login.getDpopPrivateKey() == null || login.getDpopPrivateKey().isBlank() ? DpopProofSigner.generate()
            : DpopProofSigner.fromPem(login.getDpopPrivateKey());
        return new LumoAuthLoginKeys(key, dpop, login.isSignRequests(), login.getResponseMode());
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
