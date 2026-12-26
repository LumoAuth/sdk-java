package io.lumoauth.spring;

import io.lumoauth.LumoAuth;
import io.lumoauth.errors.LumoAuthException;
import io.lumoauth.model.AuthorizationResponse;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * JARM for Spring Security's OAuth 2.0 login: on the callback ({@code /login/oauth2/code/{registrationId}})
 * it verifies the signed {@code response} parameter (the organization's signature from its key set,
 * {@code iss}, {@code aud} = the registration's client ID, {@code exp}) before Spring Security sees the
 * code, and hands Spring Security the verified {@code code}, {@code state} and {@code iss} (or the
 * error). Spring Security then checks the state against the stored request as usual.
 *
 * <p>A refused response, a callback for an unknown registration, and a callback without {@code response} when the sign-in asked for a signed
 * one, reach Spring Security as {@code error=invalid_request}, so the sign-in fails and no code is used.
 * The starter's default filter chain adds it with {@code lumoauth.login.response-mode=jwt}. In your
 * own chain:
 *
 * <pre>{@code
 * http.addFilterBefore(new LumoAuthJarmCallbackFilter(lumo, registrations, true), OAuth2LoginAuthenticationFilter.class);
 * }</pre>
 */
public final class LumoAuthJarmCallbackFilter extends OncePerRequestFilter {

    private static final Log log = LogFactory.getLog(LumoAuthJarmCallbackFilter.class);
    /** The matcher that Spring Security uses for the callback, so both read an encoded path the same way. */
    private static final PathPatternRequestMatcher CALLBACK =
        PathPatternRequestMatcher.withDefaults().matcher("/login/oauth2/code/{registrationId}");

    private final LumoAuth lumo;
    private final ClientRegistrationRepository registrations;
    private final boolean requireSigned;

    /**
     * @param requireSigned refuse a callback that carries a code without a signed response (the sign-in
     *                      asked for one, so a plain code would be a downgrade)
     */
    public LumoAuthJarmCallbackFilter(LumoAuth lumo, ClientRegistrationRepository registrations, boolean requireSigned) {
        this.lumo = lumo;
        this.registrations = registrations;
        this.requireSigned = requireSigned;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !CALLBACK.matches(request);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
        throws ServletException, IOException {
        String registrationId = CALLBACK.matcher(request).getVariables().get("registrationId");
        ClientRegistration registration = registrations.findByRegistrationId(registrationId);
        String signed = request.getParameter("response");
        if (registration == null) {
            // Nothing can be verified for an unknown registration, and Spring Security reads the registration
            // from the stored request, not from the path.
            log.warn("The sign-in callback names no known registration; refused");
            chain.doFilter(new Parameters(request, refusal(request, "the callback names no known registration")), response);
            return;
        }
        if (signed == null || signed.isBlank()) {
            if (requireSigned && (request.getParameter("code") != null || request.getParameter("error") == null)) {
                log.warn("The sign-in callback carries no signed response although the sign-in asked for one; refused");
                chain.doFilter(new Parameters(request, refusal(request, "the authorization response is not signed")), response);
            } else {
                chain.doFilter(request, response);
            }
            return;
        }
        Map<String, String> params = new LinkedHashMap<>();
        try {
            AuthorizationResponse verified = lumo.auth().verifyAuthorizationResponse(signed, registration.getClientId());
            put(params, "code", verified.code());
            put(params, "state", verified.state());
            put(params, "iss", verified.iss());
            put(params, "error", verified.error());
            put(params, "error_description", verified.errorDescription());
        } catch (LumoAuthException e) {
            log.warn("The signed authorization response was refused: " + e.getMessage());
            params = refusal(request, "the signed authorization response was refused");
        }
        chain.doFilter(new Parameters(request, params), response);
    }

    private static Map<String, String> refusal(HttpServletRequest request, String description) {
        Map<String, String> params = new LinkedHashMap<>();
        params.put("error", "invalid_request");
        params.put("error_description", description);
        return params;
    }

    private static void put(Map<String, String> params, String name, String value) {
        if (value != null && !value.isEmpty()) {
            params.put(name, value);
        }
    }

    /** The callback request with only the given parameters. */
    private static final class Parameters extends HttpServletRequestWrapper {
        private final Map<String, String[]> values = new LinkedHashMap<>();

        Parameters(HttpServletRequest request, Map<String, String> params) {
            super(request);
            params.forEach((k, v) -> values.put(k, new String[] {v}));
        }

        @Override
        public String getParameter(String name) {
            String[] value = values.get(name);
            return value == null ? null : value[0];
        }

        @Override
        public Map<String, String[]> getParameterMap() {
            return Collections.unmodifiableMap(values);
        }

        @Override
        public Enumeration<String> getParameterNames() {
            return Collections.enumeration(values.keySet());
        }

        @Override
        public String[] getParameterValues(String name) {
            String[] value = values.get(name);
            return value == null ? null : value.clone();
        }

        @Override
        public String getQueryString() {
            return null;
        }
    }
}
