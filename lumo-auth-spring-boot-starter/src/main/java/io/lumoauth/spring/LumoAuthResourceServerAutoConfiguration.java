package io.lumoauth.spring;

import io.lumoauth.LumoAuth;
import io.lumoauth.errors.LumoAuthConfigException;
import io.lumoauth.verify.AccessTokenVerifier;
import io.lumoauth.verify.IssuerKeys;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionMessage;
import org.springframework.boot.autoconfigure.condition.ConditionOutcome;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.autoconfigure.condition.SpringBootCondition;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.context.annotation.Conditional;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.ConfigurationCondition;
import org.springframework.context.annotation.Lazy;
import org.springframework.core.env.Environment;
import org.springframework.core.type.AnnotatedTypeMetadata;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.server.resource.introspection.OpaqueTokenIntrospector;
import org.springframework.security.web.SecurityFilterChain;

import java.time.Duration;
import java.util.List;

/**
 * Lets the application accept LumoAuth access tokens on its own routes (a resource server).
 *
 * <p>It is active when {@code spring-security-oauth2-resource-server} is on the class path and one of
 * these holds:
 * <ul>
 *   <li>{@code lumoauth.audience} is set (also through {@code LUMOAUTH_AUDIENCE});</li>
 *   <li>{@code lumoauth.security.bearer-tokens} is {@code true};</li>
 *   <li>neither is set, and the application has no browser sign-in ({@code lumoauth.login.client-id}) and no
 *       resource-server set-up of its own (an {@code OpaqueTokenIntrospector} or {@code JwtDecoder} bean, or a
 *       {@code spring.security.oauth2.resourceserver.*} address).</li>
 * </ul>
 * {@code lumoauth.security.bearer-tokens=false} switches it off in every case.
 *
 * <p>It contributes the {@link AccessTokenVerifier} for the audience, the {@link LumoAuthAccessTokens} bean,
 * a {@link LumoAuthTokenIntrospector} for Spring Security's own resource-server support, and a default
 * {@link SecurityFilterChain} that requires an access token on every route. The chain backs off when the
 * application defines its own chain or signs people in with the starter, whose chain accepts the tokens too.
 *
 * <p>The audience is required as soon as one of these parts is used: the default chain, the
 * {@link LumoAuthAccessTokens} bean in a chain of the application, or the introspector in
 * {@code oauth2ResourceServer().opaqueToken()}. The application then does not start without
 * {@code lumoauth.audience}. There is no default audience and no setting that turns the audience check
 * off. The three beans are created only when something uses them, so an application whose own chain
 * accepts no LumoAuth access tokens starts without an audience.
 */
@AutoConfiguration(after = {LumoAuthSecurityAutoConfiguration.class, LumoAuthLoginAutoConfiguration.class},
    beforeName = {
        "org.springframework.boot.security.autoconfigure.SecurityAutoConfiguration",
        "org.springframework.boot.security.autoconfigure.UserDetailsServiceAutoConfiguration",
        "org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration",
        "org.springframework.boot.security.oauth2.server.resource.autoconfigure.OAuth2ResourceServerAutoConfiguration",
        "org.springframework.boot.security.oauth2.server.resource.autoconfigure.web.OAuth2ResourceServerWebSecurityAutoConfiguration"
    })
@ConditionalOnClass({OpaqueTokenIntrospector.class, org.springframework.security.core.context.SecurityContextHolder.class})
@Conditional(LumoAuthResourceServerAutoConfiguration.AcceptsAccessTokens.class)
public class LumoAuthResourceServerAutoConfiguration {

    /** The age that a DPoP proof may have on a request to this application. */
    static final Duration DPOP_PROOF_MAX_AGE = Duration.ofSeconds(60);

    /**
     * The verifier for this API. It fails the start of the application when no audience is set. An
     * application that defines its own {@link AccessTokenVerifier} bean replaces it.
     */
    @Bean
    @Lazy
    @ConditionalOnMissingBean
    public AccessTokenVerifier lumoAuthAccessTokenVerifier(LumoAuth lumo, LumoAuthProperties props) {
        String audience = props.getAudience();
        if (audience == null || audience.isBlank()) {
            throw new MissingAudienceException();
        }
        return AccessTokenVerifier.builder(audience.strip())
            .issuer(lumo.transport().issuer())
            .keys(IssuerKeys.forClient(lumo))
            .requireDpop(props.getSecurity().isRequireDpop())
            .dpopProofMaxAge(DPOP_PROOF_MAX_AGE)
            .build();
    }

    @Bean
    @Lazy
    @ConditionalOnMissingBean
    public LumoAuthAccessTokens lumoAuthAccessTokens(AccessTokenVerifier verifier, LumoAuthProperties props, ObjectProvider<LumoAuth> lumo) {
        String origin = props.getSecurity().getPublicOrigin();
        if (origin == null || origin.isBlank()) {
            origin = props.getPoppy().getPublicOrigin();
        }
        return new LumoAuthAccessTokens(verifier, props.getSecurity(), origin, lumo.getIfAvailable());
    }

    /** For an application that keeps {@code http.oauth2ResourceServer(o -> o.opaqueToken(...))} in its own chain. */
    @Bean
    @Lazy
    @ConditionalOnMissingBean(OpaqueTokenIntrospector.class)
    public LumoAuthTokenIntrospector lumoAuthTokenIntrospector(LumoAuthAccessTokens tokens, LumoAuthProperties props) {
        return new LumoAuthTokenIntrospector(tokens, props.getSecurity().getRequiredScopes());
    }

    /** The default chain of an API: every route needs an access token. */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass({SecurityFilterChain.class, HttpSecurity.class})
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
    static class DefaultFilterChain {

        @Bean
        @ConditionalOnMissingBean(SecurityFilterChain.class)
        SecurityFilterChain lumoAuthResourceServerFilterChain(HttpSecurity http, LumoAuthAccessTokens tokens) {
            http.authorizeHttpRequests(auth -> auth.anyRequest().authenticated());
            // This chain has no cookie and no session, so there is nothing for a CSRF check to protect.
            http.csrf(csrf -> csrf.disable());
            http.sessionManagement(sessions -> sessions.sessionCreationPolicy(SessionCreationPolicy.STATELESS));
            http.exceptionHandling(handling -> handling.authenticationEntryPoint(tokens.authenticationEntryPoint()));
            tokens.configure(http);
            return http.build();
        }
    }

    /** The application accepts LumoAuth access tokens, but no audience says which tokens are meant for it. */
    static final class MissingAudienceException extends LumoAuthConfigException {
        private static final long serialVersionUID = 1L;

        static final String ACTION = "Set lumoauth.audience (or the environment variable LUMOAUTH_AUDIENCE) to the Resource URI"
            + " of this API, for example https://api.acme.com. It is the value that a client sends as \"resource\" when it asks"
            + " for a token. If this application accepts no LumoAuth access tokens, set lumoauth.security.bearer-tokens=false.";

        MissingAudienceException() {
            super("This application accepts LumoAuth access tokens, but lumoauth.audience is not set. " + ACTION);
        }
    }

    /** Whether the application accepts LumoAuth access tokens; see the rule on {@link LumoAuthResourceServerAutoConfiguration}. */
    static final class AcceptsAccessTokens extends SpringBootCondition implements ConfigurationCondition {

        private static final List<String> OTHER_RESOURCE_SERVER_PROPERTIES = List.of(
            "spring.security.oauth2.resourceserver.jwt.issuer-uri",
            "spring.security.oauth2.resourceserver.jwt.jwk-set-uri",
            "spring.security.oauth2.resourceserver.jwt.public-key-location",
            "spring.security.oauth2.resourceserver.opaquetoken.introspection-uri");

        private static final List<String> OTHER_RESOURCE_SERVER_BEANS = List.of(
            "org.springframework.security.oauth2.server.resource.introspection.OpaqueTokenIntrospector",
            "org.springframework.security.oauth2.jwt.JwtDecoder");

        @Override
        public ConfigurationPhase getConfigurationPhase() {
            return ConfigurationPhase.REGISTER_BEAN;
        }

        @Override
        public ConditionOutcome getMatchOutcome(ConditionContext context, AnnotatedTypeMetadata metadata) {
            ConditionMessage.Builder message = ConditionMessage.forCondition("LumoAuth access tokens");
            Environment env = context.getEnvironment();
            String explicit = env.getProperty("lumoauth.security.bearer-tokens");
            if (explicit != null && !explicit.isBlank()) {
                return "true".equalsIgnoreCase(explicit.strip())
                    ? ConditionOutcome.match(message.because("lumoauth.security.bearer-tokens is true"))
                    : ConditionOutcome.noMatch(message.because("lumoauth.security.bearer-tokens is not true"));
            }
            if (hasText(env.getProperty("lumoauth.audience"))) {
                return ConditionOutcome.match(message.because("lumoauth.audience is set"));
            }
            if (hasText(env.getProperty("lumoauth.login.client-id"))) {
                return ConditionOutcome.noMatch(message.because("the application signs people in and sets no lumoauth.audience"));
            }
            for (String property : OTHER_RESOURCE_SERVER_PROPERTIES) {
                if (hasText(env.getProperty(property))) {
                    return ConditionOutcome.noMatch(message.because(property + " configures another resource server"));
                }
            }
            ConfigurableListableBeanFactory beans = context.getBeanFactory();
            ClassLoader loader = context.getClassLoader();
            if (beans != null) {
                for (String type : OTHER_RESOURCE_SERVER_BEANS) {
                    try {
                        if (beans.getBeanNamesForType(Class.forName(type, false, loader), true, false).length > 0) {
                            return ConditionOutcome.noMatch(message.because("the application defines a " + type + " bean"));
                        }
                    } catch (ClassNotFoundException | LinkageError e) {
                        // The type is not on the class path, so no bean of it exists.
                    }
                }
            }
            return ConditionOutcome.match(message.because("the resource-server module is on the class path and nothing else accepts tokens"));
        }

        private static boolean hasText(String value) {
            return value != null && !value.isBlank();
        }
    }
}
