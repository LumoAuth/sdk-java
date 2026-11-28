package io.lumoauth.spring;

import io.lumoauth.jose.ClientAssertionSigner;
import io.lumoauth.jose.DpopProofSigner;
import org.springframework.http.HttpHeaders;
import org.springframework.http.converter.FormHttpMessageConverter;
import org.springframework.security.oauth2.client.endpoint.AbstractOAuth2AuthorizationGrantRequest;
import org.springframework.security.oauth2.client.endpoint.AbstractRestClientOAuth2AccessTokenResponseClient;
import org.springframework.security.oauth2.client.endpoint.OAuth2AccessTokenResponseClient;
import org.springframework.security.oauth2.client.endpoint.OAuth2AuthorizationCodeGrantRequest;
import org.springframework.security.oauth2.client.endpoint.OAuth2RefreshTokenGrantRequest;
import org.springframework.security.oauth2.client.endpoint.RestClientAuthorizationCodeTokenResponseClient;
import org.springframework.security.oauth2.client.endpoint.RestClientRefreshTokenTokenResponseClient;
import org.springframework.security.oauth2.client.http.OAuth2ErrorResponseErrorHandler;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AuthorizationException;
import org.springframework.security.oauth2.core.endpoint.OAuth2AccessTokenResponse;
import org.springframework.security.oauth2.core.http.converter.OAuth2AccessTokenResponseHttpMessageConverter;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;

/**
 * Spring Security's own token response clients ({@code RestClient...TokenResponseClient}) set up for a
 * FAPI 2 sign-in through their extension points: a parameters converter adds a {@code private_key_jwt}
 * client assertion for the organization's issuer, a headers converter adds a DPoP proof, an
 * interceptor stores the server's {@code DPoP-Nonce}, and a {@code use_dpop_nonce} answer is sent once
 * more, which signs a new assertion and a new proof (LumoAuth accepts each {@code jti} once).
 *
 * <p>Spring Security uses a bean of {@code OAuth2AccessTokenResponseClient<OAuth2AuthorizationCodeGrantRequest>}
 * for the login and one of {@code OAuth2AccessTokenResponseClient<OAuth2RefreshTokenGrantRequest>} for the
 * refresh of its {@code OAuth2AuthorizedClientManager}; the starter publishes both when
 * {@code lumoauth.login.private-key} or {@code lumoauth.login.dpop} is set.
 */
public final class LumoAuthTokenResponseClients {

    private LumoAuthTokenResponseClients() {
    }

    /** The client for the code exchange. */
    public static OAuth2AccessTokenResponseClient<OAuth2AuthorizationCodeGrantRequest> authorizationCode(String issuer,
                                                                                                        LumoAuthLoginKeys keys) {
        return configure(new RestClientAuthorizationCodeTokenResponseClient(), issuer, keys);
    }

    /** The client for the refresh. */
    public static OAuth2AccessTokenResponseClient<OAuth2RefreshTokenGrantRequest> refreshToken(String issuer, LumoAuthLoginKeys keys) {
        return configure(new RestClientRefreshTokenTokenResponseClient(), issuer, keys);
    }

    static <T extends AbstractOAuth2AuthorizationGrantRequest> OAuth2AccessTokenResponseClient<T> configure(
        AbstractRestClientOAuth2AccessTokenResponseClient<T> client, String issuer, LumoAuthLoginKeys keys) {
        DpopProofSigner dpop = keys.dpop();
        client.setRestClient(restClient(dpop));
        ClientAssertionSigner signer = keys.assertionSigner();
        if (signer != null) {
            client.addParametersConverter(request -> assertion(request, issuer, signer));
        }
        if (dpop == null) {
            return client;
        }
        client.addHeadersConverter(request -> {
            HttpHeaders headers = new HttpHeaders();
            headers.set("DPoP", dpop.createProof("POST", request.getClientRegistration().getProviderDetails().getTokenUri()));
            return headers;
        });
        return new NonceRetry<>(client);
    }

    /** {@code client_assertion_type} and a new {@code client_assertion}, for a {@code private_key_jwt} registration. */
    static MultiValueMap<String, String> assertion(AbstractOAuth2AuthorizationGrantRequest request, String issuer,
                                                   ClientAssertionSigner signer) {
        MultiValueMap<String, String> parameters = new LinkedMultiValueMap<>();
        if (ClientAuthenticationMethod.PRIVATE_KEY_JWT.equals(request.getClientRegistration().getClientAuthenticationMethod())) {
            parameters.set("client_assertion_type", ClientAssertionSigner.ASSERTION_TYPE);
            parameters.set("client_assertion", signer.create(request.getClientRegistration().getClientId(), issuer));
        }
        return parameters;
    }

    /** Spring's default rest client for token requests, plus the store of the server's DPoP nonce. */
    private static RestClient restClient(DpopProofSigner dpop) {
        RestClient.Builder builder = RestClient.builder()
            .messageConverters(converters -> {
                converters.clear();
                converters.add(new FormHttpMessageConverter());
                converters.add(new OAuth2AccessTokenResponseHttpMessageConverter());
            })
            .defaultStatusHandler(new OAuth2ErrorResponseErrorHandler());
        if (dpop != null) {
            builder.requestInterceptor((request, body, execution) -> {
                var response = execution.execute(request, body);
                String nonce = response.getHeaders().getFirst(DpopProofSigner.NONCE_HEADER);
                if (nonce != null && !nonce.isBlank()) {
                    dpop.setNonce(request.getURI().toString(), nonce);
                }
                return response;
            });
        }
        return builder.build();
    }

    /** Sends a token request once more after {@code use_dpop_nonce}: the converters then sign anew. */
    static final class NonceRetry<T extends AbstractOAuth2AuthorizationGrantRequest> implements OAuth2AccessTokenResponseClient<T> {
        private final OAuth2AccessTokenResponseClient<T> delegate;

        NonceRetry(OAuth2AccessTokenResponseClient<T> delegate) {
            this.delegate = delegate;
        }

        @Override
        public OAuth2AccessTokenResponse getTokenResponse(T request) {
            try {
                return delegate.getTokenResponse(request);
            } catch (OAuth2AuthorizationException e) {
                if (DpopProofSigner.USE_DPOP_NONCE.equals(e.getError().getErrorCode())) {
                    return delegate.getTokenResponse(request);
                }
                throw e;
            }
        }
    }
}
