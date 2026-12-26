package io.lumoauth.model;

import io.lumoauth.errors.LumoAuthConfigException;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.internal.Credentials;
import io.lumoauth.jose.ClientAssertionSigner;
import io.lumoauth.jose.Jws;
import io.lumoauth.jose.SigningKey;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;
import java.util.function.Supplier;

/**
 * How an application authenticates itself at the token, PAR, device authorization, CIBA and
 * introspection endpoints (RFC 6749 §2.3, RFC 7523 §2.2, OAuth attestation-based client
 * authentication). A confidential application needs it for a token exchange of its own; an agent that
 * acts with its {@code actorToken} does not.
 *
 * <pre>{@code
 * ClientAuthentication.none(clientId)                            // a public client: client_id only
 * ClientAuthentication.secretBasic(clientId, clientSecret)      // Authorization: Basic (client_secret_basic)
 * ClientAuthentication.secretPost(clientId, clientSecret)       // client_id and client_secret in the form
 * ClientAuthentication.privateKeyJwt(clientId, signer)          // a client assertion that the SDK signs
 * ClientAuthentication.privateKeyJwt(clientId, () -> signAssertion())   // a client assertion that you sign
 * ClientAuthentication.attestation(clientId, () -> attestationJwt, instanceKey)   // attest_jwt_client_auth
 * }</pre>
 *
 * With a {@link ClientAssertionSigner} the SDK signs each assertion for the organization's issuer
 * ({@code iss} and {@code sub} = the client ID, {@code aud} = the issuer identifier, a short
 * {@code exp} and a new {@code jti}). A supplier is called once per request, because LumoAuth accepts
 * each {@code jti} once.
 */
public final class ClientAuthentication {

    /** The token endpoint authentication method that this value uses. */
    public enum Method {
        CLIENT_SECRET_BASIC, CLIENT_SECRET_POST, PRIVATE_KEY_JWT,
        /** A public client: {@code client_id} only ({@code token_endpoint_auth_method: none}). */
        NONE,
        /** {@code attest_jwt_client_auth}: the client attestation and its proof of possession in two headers. */
        ATTEST_JWT_CLIENT_AUTH
    }

    /** RFC 7523 client assertion type. */
    public static final String ASSERTION_TYPE_JWT_BEARER = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
    /** The header that carries the client attestation JWT. */
    public static final String ATTESTATION_HEADER = "OAuth-Client-Attestation";
    /** The header that carries the client attestation proof of possession. */
    public static final String ATTESTATION_POP_HEADER = "OAuth-Client-Attestation-PoP";
    /** The {@code typ} of a client attestation PoP JWT. */
    public static final String ATTESTATION_POP_TYP = "oauth-client-attestation-pop+jwt";
    /** How long a PoP is valid; LumoAuth requires {@code exp} and accepts at most 10 minutes. */
    public static final long ATTESTATION_POP_LIFETIME_SECONDS = 60;

    private final Method method;
    private final String clientId;
    private final String clientSecret;
    private final Supplier<String> assertion;
    private final ClientAssertionSigner signer;
    private final SigningKey instanceKey;
    private final String challenge;

    private ClientAuthentication(Method method, String clientId, String clientSecret, Supplier<String> assertion,
                                 ClientAssertionSigner signer, SigningKey instanceKey, String challenge) {
        if (clientId == null || clientId.isBlank()) {
            throw new LumoAuthValidationException("clientId is required for client authentication");
        }
        if ((method == Method.CLIENT_SECRET_BASIC || method == Method.CLIENT_SECRET_POST)
            && (clientSecret == null || clientSecret.isBlank())) {
            throw new LumoAuthValidationException("clientSecret is required for " + method.name().toLowerCase(java.util.Locale.ROOT));
        }
        if (method == Method.PRIVATE_KEY_JWT && assertion == null && signer == null) {
            throw new LumoAuthValidationException("an assertion supplier or a signer is required for private_key_jwt");
        }
        if (method == Method.ATTEST_JWT_CLIENT_AUTH && (assertion == null || instanceKey == null)) {
            throw new LumoAuthValidationException("attest_jwt_client_auth needs the client attestation and the instance key");
        }
        this.method = method;
        this.clientId = clientId;
        this.clientSecret = Credentials.checkSecret("clientSecret", clientSecret);
        this.assertion = assertion;
        this.signer = signer;
        this.instanceKey = instanceKey;
        this.challenge = challenge;
    }

    private ClientAuthentication(Method method, String clientId, String clientSecret, Supplier<String> assertion) {
        this(method, clientId, clientSecret, assertion, null, null, null);
    }

    /** A public client, which authenticates with its {@code client_id} alone (PKCE protects its code). */
    public static ClientAuthentication none(String clientId) {
        return new ClientAuthentication(Method.NONE, clientId, null, null);
    }

    /**
     * {@code private_key_jwt} with an assertion that the SDK signs for each request, addressed to the
     * organization's issuer identifier.
     */
    public static ClientAuthentication privateKeyJwt(String clientId, ClientAssertionSigner signer) {
        if (signer == null) {
            throw new LumoAuthValidationException("a ClientAssertionSigner is required");
        }
        return new ClientAuthentication(Method.PRIVATE_KEY_JWT, clientId, null, null, signer, null, null);
    }

    /**
     * {@code attest_jwt_client_auth}: the client attestation JWT that the client's attester issued
     * ({@code typ: oauth-client-attestation+jwt}, {@code sub} = the client ID, {@code cnf.jwk} = the
     * instance key), sent as it is in {@value #ATTESTATION_HEADER}, and a proof of possession signed
     * with {@code instanceKey} for each request, in {@value #ATTESTATION_POP_HEADER}. {@code client_id}
     * goes in the body too. The supplier is called once per request, so it may renew an attestation.
     */
    public static ClientAuthentication attestation(String clientId, Supplier<String> attestationJwt, SigningKey instanceKey) {
        return new ClientAuthentication(Method.ATTEST_JWT_CLIENT_AUTH, clientId, null, attestationJwt, null, instanceKey, null);
    }

    /** This attestation-based authentication with a server challenge, put in every PoP as {@code challenge}. */
    public ClientAuthentication withChallenge(String value) {
        if (method != Method.ATTEST_JWT_CLIENT_AUTH) {
            throw new LumoAuthValidationException("a challenge applies to attest_jwt_client_auth only");
        }
        return new ClientAuthentication(method, clientId, null, assertion, null, instanceKey, value);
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
     * {@code Authorization} header. SDK-internal. A method that signs for the issuer needs
     * {@link #applyTo(Map, Map, String)}.
     */
    public void applyTo(Map<String, String> form, Map<String, String> headers) {
        applyTo(form, headers, null);
    }

    /**
     * Adds the authentication to a request: form fields and headers. {@code issuer} is the organization's
     * issuer identifier, the audience of an assertion or a PoP that the SDK signs. SDK-internal.
     */
    public void applyTo(Map<String, String> form, Map<String, String> headers, String issuer) {
        switch (method) {
            case NONE -> form.put("client_id", clientId);
            case ATTEST_JWT_CLIENT_AUTH -> {
                headers.putAll(attestationHeaders(requireIssuer(issuer)));
                form.put("client_id", clientId);
            }
            case CLIENT_SECRET_BASIC -> headers.put("Authorization", "Basic " + Base64.getEncoder().encodeToString(
                (formEncode(clientId) + ":" + formEncode(clientSecret)).getBytes(StandardCharsets.UTF_8)));
            case CLIENT_SECRET_POST -> {
                form.put("client_id", clientId);
                form.put("client_secret", clientSecret);
            }
            case PRIVATE_KEY_JWT -> {
                String jwt = signer != null ? signer.create(clientId, requireIssuer(issuer)) : assertion.get();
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

    /**
     * The two headers of attestation-based client authentication, with a new PoP for {@code issuer}.
     * SDK-internal; use {@code lumo.auth().clientAttestationHeaders(...)} to build them yourself.
     */
    public Map<String, String> attestationHeaders(String issuer) {
        if (method != Method.ATTEST_JWT_CLIENT_AUTH) {
            throw new LumoAuthValidationException("attestation headers need attest_jwt_client_auth");
        }
        String attestation = assertion.get();
        if (attestation == null || attestation.isBlank()) {
            throw new LumoAuthValidationException("the attestation supplier returned no client attestation");
        }
        Map<String, String> out = new java.util.LinkedHashMap<>();
        out.put(ATTESTATION_HEADER, attestation);
        out.put(ATTESTATION_POP_HEADER, attestationPop(clientId, issuer, instanceKey, challenge, java.time.Clock.systemUTC()));
        return out;
    }

    /**
     * A client attestation PoP JWT: header {@code typ: oauth-client-attestation-pop+jwt} and the
     * instance key's {@code alg}; claims {@code iss} = the client ID, {@code aud} = the issuer, a new
     * {@code jti}, {@code iat}, {@code exp} ({@value #ATTESTATION_POP_LIFETIME_SECONDS} s later) and
     * {@code challenge} when given.
     */
    public static String attestationPop(String clientId, String issuer, SigningKey instanceKey, String challenge,
                                        java.time.Clock clock) {
        if (clientId == null || clientId.isBlank() || issuer == null || issuer.isBlank() || instanceKey == null) {
            throw new LumoAuthValidationException("a PoP needs the client ID, the issuer and the instance key");
        }
        long iat = clock.instant().getEpochSecond();
        Map<String, Object> header = new java.util.LinkedHashMap<>();
        header.put("typ", ATTESTATION_POP_TYP);
        Map<String, Object> claims = new java.util.LinkedHashMap<>();
        claims.put("iss", clientId);
        claims.put("aud", issuer);
        claims.put("jti", Jws.randomId(24));
        claims.put("iat", iat);
        claims.put("exp", iat + ATTESTATION_POP_LIFETIME_SECONDS);
        if (challenge != null && !challenge.isBlank()) {
            claims.put("challenge", challenge);
        }
        return instanceKey.sign(header, claims);
    }

    private static String requireIssuer(String issuer) {
        if (issuer == null || issuer.isBlank()) {
            throw new LumoAuthConfigException("the organization's issuer is needed to sign a client assertion or a PoP");
        }
        return issuer;
    }

    /** RFC 6749 §2.3.1: the ID and the secret are form-encoded before they are joined. */
    private static String formEncode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    /** Without the secret: it shows only as present or absent. */
    @Override
    public String toString() {
        // The key of an API-key agent is sent as the client id: it is a credential and is not shown.
        String shownId = clientId != null && clientId.startsWith("agk_") ? Models.secret(clientId) : clientId;
        return "ClientAuthentication[method=" + method + ", clientId=" + shownId + ", clientSecret=" + Models.secret(clientSecret)
            + "]";
    }
}
