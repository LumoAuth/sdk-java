package io.lumoauth.spring;

import io.lumoauth.LumoAuth;
import io.lumoauth.internal.HttpTransport;
import io.lumoauth.internal.Json;
import io.lumoauth.jose.ClientAssertionSigner;
import io.lumoauth.jose.SigningKey;
import io.lumoauth.model.AuthorizationUrlRequest;
import io.lumoauth.model.ClientAuthentication;
import io.lumoauth.model.PushedAuthorizationResponse;
import io.lumoauth.resources.AuthResource;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestCustomizers;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestRedirectFilter;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * Pushed authorization requests (RFC 9126) for Spring Security's OAuth 2.0 login, which has no PAR
 * support of its own in Spring Security 7.1. Spring Security still builds the request (state, nonce,
 * PKCE) and keeps it for the callback; this resolver pushes its parameters to LumoAuth's PAR endpoint
 * with the registration's client authentication, and sends the browser to the authorization endpoint
 * with only {@code client_id} and {@code request_uri}.
 *
 * <p>The starter's default filter chain uses it with {@code lumoauth.login.use-par=true}, which also
 * makes it a bean. An app with its own chain wires the bean in:
 *
 * <pre>{@code
 * http.oauth2Login(oauth2 -> oauth2.authorizationEndpoint(endpoint -> endpoint.authorizationRequestResolver(resolver)));
 * }</pre>
 *
 * Use it for an application with "Require PAR" or a FAPI profile. A failed push throws LumoAuth's
 * error. In the starter's filter chain the sign-in then ends on {@code /login?error} and the reason is
 * logged; in your own chain Spring Security answers 500 unless you give
 * {@code OAuth2AuthorizationRequestRedirectFilter} a failure handler ({@code withObjectPostProcessor}).
 *
 * <p>For FAPI 2 ({@link #forLogin}): the push authenticates with {@code private_key_jwt} when the
 * registration uses it, the parameters go as a request object signed with the application's key
 * ({@code lumoauth.login.sign-requests}), the request carries {@code response_mode}
 * ({@code lumoauth.login.response-mode}) and PKCE, and with a DPoP key the push carries a proof, so
 * the code is bound to the key. Without PAR a signed request goes by value ({@code client_id} and
 * {@code request}). RFC 9396 authorization details ({@code lumoauth.login.authorization-details}) go as
 * the {@code authorization_details} parameter (JSON), and as an array claim in a signed request.
 */
public final class LumoAuthPushedAuthorizationRequestResolver implements OAuth2AuthorizationRequestResolver {

    /** The parameters that Spring Security puts in the URL itself; everything else is pushed from the request. */
    private static final Set<String> STANDARD = Set.of(OAuth2ParameterNames.RESPONSE_TYPE, OAuth2ParameterNames.CLIENT_ID,
        OAuth2ParameterNames.REDIRECT_URI, OAuth2ParameterNames.SCOPE, OAuth2ParameterNames.STATE);

    private final OAuth2AuthorizationRequestResolver delegate;
    private final ClientRegistrationRepository registrations;
    private final LumoAuth lumo;
    private final boolean push;
    private final SigningKey requestKey;
    private final ClientAssertionSigner assertionSigner;

    /** Pushes the requests that {@code delegate} builds. */
    public LumoAuthPushedAuthorizationRequestResolver(OAuth2AuthorizationRequestResolver delegate,
                                                      ClientRegistrationRepository registrations, LumoAuth lumo) {
        this(delegate, registrations, lumo, true, null, null);
    }

    private LumoAuthPushedAuthorizationRequestResolver(OAuth2AuthorizationRequestResolver delegate,
                                                       ClientRegistrationRepository registrations, LumoAuth lumo, boolean push,
                                                       SigningKey requestKey, ClientAssertionSigner assertionSigner) {
        this.delegate = delegate;
        this.registrations = registrations;
        this.lumo = lumo;
        this.push = push;
        this.requestKey = requestKey;
        this.assertionSigner = assertionSigner;
    }

    /**
     * The resolver of the starter's sign-in, for {@code lumoauth.login.*}: Spring's default resolver with
     * PKCE and the response mode, pushed when {@code push}, signed with the application's key when
     * {@code keys.signRequests()}, and sent through a client that has the DPoP key.
     */
    public static LumoAuthPushedAuthorizationRequestResolver forLogin(ClientRegistrationRepository registrations, LumoAuth lumo,
                                                                     LumoAuthLoginKeys keys, boolean push) {
        DefaultOAuth2AuthorizationRequestResolver defaults = new DefaultOAuth2AuthorizationRequestResolver(registrations,
            OAuth2AuthorizationRequestRedirectFilter.DEFAULT_AUTHORIZATION_REQUEST_BASE_URI);
        String responseMode = keys.responseMode();
        // A JSON text, not the list: Spring Security would send each element of an Iterable as its own parameter.
        String details = keys.authorizationDetails().isEmpty() ? null : Json.encodeVerbatimToString(keys.authorizationDetails());
        defaults.setAuthorizationRequestCustomizer(OAuth2AuthorizationRequestCustomizers.withPkce().andThen(builder -> {
            if (responseMode != null) {
                builder.additionalParameters(params -> params.put("response_mode", responseMode));
            }
            if (details != null) {
                builder.additionalParameters(params -> params.put(AuthResource.AUTHORIZATION_DETAILS, details));
            }
        }));
        LumoAuth client = keys.dpop() == null ? lumo : LumoAuth.builder()
            .baseUrl(lumo.baseUrl())
            .customDomain(lumo.customDomain().orElse(null))
            .orgId(lumo.orgId().orElse(null))
            .apiKey(null)
            .withoutCredential()
            .httpClient(lumo.transport().httpClient())
            .timeout(lumo.transport().timeout())
            .dpop(keys.dpop())
            .build();
        return new LumoAuthPushedAuthorizationRequestResolver(defaults, registrations, client, push,
            keys.signRequests() ? keys.clientKey() : null, keys.assertionSigner());
    }

    /** Pushes the requests of Spring Security's default resolver at {@code /oauth2/authorization/{registrationId}}. */
    public LumoAuthPushedAuthorizationRequestResolver(ClientRegistrationRepository registrations, LumoAuth lumo) {
        this(new DefaultOAuth2AuthorizationRequestResolver(registrations,
            OAuth2AuthorizationRequestRedirectFilter.DEFAULT_AUTHORIZATION_REQUEST_BASE_URI), registrations, lumo);
    }

    @Override
    public OAuth2AuthorizationRequest resolve(HttpServletRequest request) {
        return push(delegate.resolve(request));
    }

    @Override
    public OAuth2AuthorizationRequest resolve(HttpServletRequest request, String clientRegistrationId) {
        return push(delegate.resolve(request, clientRegistrationId));
    }

    private OAuth2AuthorizationRequest push(OAuth2AuthorizationRequest request) {
        if (request == null) {
            return null;
        }
        String registrationId = request.getAttribute(OAuth2ParameterNames.REGISTRATION_ID);
        ClientRegistration registration = registrationId == null ? null : registrations.findByRegistrationId(registrationId);
        if (registration == null) {
            return request;
        }
        AuthorizationUrlRequest.Builder params = AuthorizationUrlRequest.builder(request.getClientId(), request.getRedirectUri())
            .responseType(request.getResponseType().getValue())
            .scope(String.join(" ", request.getScopes()))
            .state(request.getState());
        for (Map.Entry<String, Object> entry : request.getAdditionalParameters().entrySet()) {
            if (!STANDARD.contains(entry.getKey()) && entry.getValue() != null) {
                params.extra(entry.getKey(), String.valueOf(entry.getValue()));
            }
        }
        String address;
        if (!push && requestKey == null) {
            return request;
        }
        if (push) {
            ClientAuthentication client = clientAuthentication(registration, assertionSigner);
            PushedAuthorizationResponse pushed = requestKey != null
                ? lumo.auth().pushAuthorizationRequest(lumo.auth().createRequestObject(params.build(), requestKey), client)
                : lumo.auth().pushAuthorizationRequest(params.build(), client);
            address = lumo.auth().authorizationUrl(request.getClientId(), pushed.requestUri());
        } else {
            Map<String, String> query = new LinkedHashMap<>();
            query.put("client_id", request.getClientId());
            query.put("request", lumo.auth().createRequestObject(params.build(), requestKey));
            address = request.getAuthorizationUri() + "?" + HttpTransport.formEncode(query);
        }
        return OAuth2AuthorizationRequest.from(request).authorizationRequestUri(address).build();
    }

    /** The registration's client authentication, as LumoAuth's PAR endpoint expects it. */
    static ClientAuthentication clientAuthentication(ClientRegistration registration) {
        return clientAuthentication(registration, null);
    }

    static ClientAuthentication clientAuthentication(ClientRegistration registration, ClientAssertionSigner signer) {
        ClientAuthenticationMethod method = registration.getClientAuthenticationMethod();
        if (ClientAuthenticationMethod.PRIVATE_KEY_JWT.equals(method) && signer != null) {
            return ClientAuthentication.privateKeyJwt(registration.getClientId(), signer);
        }
        String secret = registration.getClientSecret();
        if (ClientAuthenticationMethod.CLIENT_SECRET_BASIC.equals(method) && secret != null && !secret.isBlank()) {
            return ClientAuthentication.secretBasic(registration.getClientId(), secret);
        }
        if (ClientAuthenticationMethod.CLIENT_SECRET_POST.equals(method) && secret != null && !secret.isBlank()) {
            return ClientAuthentication.secretPost(registration.getClientId(), secret);
        }
        if (ClientAuthenticationMethod.NONE.equals(method)) {
            return ClientAuthentication.none(registration.getClientId());
        }
        throw new IllegalStateException("LumoAuth PAR: client authentication method " + method.getValue()
            + " of registration " + registration.getRegistrationId() + " is not supported by the starter's resolver");
    }
}
