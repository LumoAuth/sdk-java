package io.lumoauth.spring;

import io.lumoauth.jose.DpopProofSigner;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpRequest;
import org.springframework.http.client.ClientHttpRequestExecution;
import org.springframework.http.client.ClientHttpRequestInterceptor;
import org.springframework.http.client.ClientHttpResponse;

import java.io.IOException;
import java.util.Locale;

/**
 * DPoP for the app's own calls with the session's token ({@code lumoauth.login.dpop}): a
 * {@link ClientHttpRequestInterceptor} for {@code RestClient} / {@code RestTemplate} that turns
 * {@code Authorization: Bearer <token>} into {@code Authorization: DPoP <token>} with a proof for the
 * method and the URL ({@code ath} included), and sends the request once more after a 401
 * {@code use_dpop_nonce} challenge with the server's nonce. Add it after the interceptor that sets the
 * token, for example Spring Security's {@code OAuth2ClientHttpRequestInterceptor}:
 *
 * <pre>{@code
 * RestClient api = RestClient.builder()
 *     .requestInterceptor(new OAuth2ClientHttpRequestInterceptor(authorizedClientManager))
 *     .requestInterceptor(lumoAuthDpopRequestInterceptor)
 *     .build();
 * }</pre>
 *
 * The starter publishes it as the bean {@code lumoAuthDpopRequestInterceptor} with the sign-in's DPoP key.
 * Use it only for APIs that receive the session's tokens.
 */
public final class LumoAuthDpopRequestInterceptor implements ClientHttpRequestInterceptor {

    private final DpopProofSigner dpop;

    public LumoAuthDpopRequestInterceptor(DpopProofSigner dpop) {
        this.dpop = dpop;
    }

    @Override
    public ClientHttpResponse intercept(HttpRequest request, byte[] body, ClientHttpRequestExecution execution) throws IOException {
        String token = token(request.getHeaders().getFirst(HttpHeaders.AUTHORIZATION));
        if (token == null) {
            return execution.execute(request, body);
        }
        String url = request.getURI().toString();
        sign(request, token, url);
        ClientHttpResponse response = execution.execute(request, body);
        String nonce = response.getHeaders().getFirst(DpopProofSigner.NONCE_HEADER);
        if (nonce == null || nonce.isBlank()) {
            return response;
        }
        dpop.setNonce(url, nonce);
        String challenge = String.join(",", response.getHeaders().getOrEmpty(HttpHeaders.WWW_AUTHENTICATE)).toLowerCase(Locale.ROOT);
        if (response.getStatusCode().value() != 401 || !challenge.contains(DpopProofSigner.USE_DPOP_NONCE)) {
            return response;
        }
        response.close();
        sign(request, token, url);
        return execution.execute(request, body);
    }

    private void sign(HttpRequest request, String token, String url) {
        request.getHeaders().set(HttpHeaders.AUTHORIZATION, "DPoP " + token);
        request.getHeaders().set("DPoP", dpop.createProof(request.getMethod().name(), url, token, null));
    }

    private static String token(String authorization) {
        if (authorization == null) {
            return null;
        }
        String value = authorization.strip();
        for (String scheme : new String[] {"Bearer ", "DPoP "}) {
            if (value.regionMatches(true, 0, scheme, 0, scheme.length())) {
                String token = value.substring(scheme.length()).strip();
                return token.isEmpty() ? null : token;
            }
        }
        return null;
    }
}
