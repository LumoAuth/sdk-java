package io.lumoauth.spring;

import io.lumoauth.LumoAuth;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.aop.Advisor;
import org.springframework.aop.support.ComposablePointcut;
import org.springframework.aop.support.DefaultPointcutAdvisor;
import org.springframework.aop.support.annotation.AnnotationMatchingPointcut;
import org.springframework.beans.factory.config.BeanDefinition;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Role;
import org.springframework.core.env.Environment;
import org.springframework.security.access.PermissionEvaluator;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository;

/**
 * Spring Security integration:
 * <ul>
 *   <li>access tokens on the application's own routes are the part of
 *       {@link LumoAuthResourceServerAutoConfiguration};</li>
 *   <li>the {@code lumo} SpEL bean ({@link LumoAuthorization}) and a
 *       {@link PermissionEvaluator} for {@code @PreAuthorize};</li>
 *   <li>with the OAuth2 client on the classpath, a {@link UserAccessTokenResolver} that reads an
 *       OIDC login's access token for ABAC checks;</li>
 *   <li>{@link RequirePermission} method guards;</li>
 *   <li>in a servlet application, the answer 503 or 502 for a guard that got no decision from LumoAuth
 *       ({@link LumoAuthNoDecisionHandler}).</li>
 * </ul>
 */
@AutoConfiguration(after = LumoAuthAutoConfiguration.class,
    beforeName = {
        "org.springframework.boot.security.oauth2.server.resource.autoconfigure.OAuth2ResourceServerAutoConfiguration",
        "org.springframework.boot.security.oauth2.server.resource.autoconfigure.web.OAuth2ResourceServerWebSecurityAutoConfiguration",
        "org.springframework.boot.security.autoconfigure.UserDetailsServiceAutoConfiguration"
    })
@ConditionalOnClass(SecurityContextHolder.class)
public class LumoAuthSecurityAutoConfiguration {

    @Bean("lumo")
    @ConditionalOnMissingBean
    public LumoAuthorization lumoAuthorization(LumoAuth lumo, ObjectProvider<UserAccessTokenResolver> userTokens,
                                               ObjectProvider<LumoAuthLoginKeys> loginKeys) {
        LumoAuthLoginKeys keys = loginKeys.getIfAvailable();
        return new LumoAuthorization(lumo, userTokens.getIfAvailable(() -> UserAccessTokenResolver.NONE),
            keys == null ? null : keys.dpop());
    }

    /** Finds the access token of an OIDC browser login, for ABAC checks. */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager")
    static class OAuth2ClientAccessTokens {
        @Bean
        @ConditionalOnMissingBean(UserAccessTokenResolver.class)
        OAuth2AuthorizedClientAccessTokenResolver lumoAuthUserAccessTokenResolver(
            ObjectProvider<OAuth2AuthorizedClientManager> managers,
            ObjectProvider<ClientRegistrationRepository> registrations,
            ObjectProvider<OAuth2AuthorizedClientRepository> repositories,
            ObjectProvider<OAuth2AuthorizedClientService> services,
            ObjectProvider<org.springframework.security.oauth2.client.endpoint.OAuth2AccessTokenResponseClient<
                org.springframework.security.oauth2.client.endpoint.OAuth2RefreshTokenGrantRequest>> refreshClients) {
            return new OAuth2AuthorizedClientAccessTokenResolver(managers, registrations, repositories, services, refreshClients);
        }
    }

    /**
     * The answer for a guard that got no decision from LumoAuth ({@link LumoAuthNoDecisionException}): 503 or
     * 502 instead of 401, 403 or 500. The filter answers what leaves the filter chains, and the resolver
     * answers inside Spring MVC before the application's own exception handlers.
     */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = {"jakarta.servlet.Filter", "org.springframework.web.filter.OncePerRequestFilter"})
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
    static class NoDecisionAnswers {

        /** The order of Spring Security's filter chain when {@code spring.security.filter.order} is not set. */
        private static final int SECURITY_FILTER_ORDER = -100;

        @Bean
        @ConditionalOnMissingBean
        LumoAuthNoDecisionHandler lumoAuthNoDecisionHandler() {
            return LumoAuthNoDecisionHandler.json();
        }

        @Bean
        @ConditionalOnMissingBean
        LumoAuthNoDecisionFilter lumoAuthNoDecisionFilter(LumoAuthNoDecisionHandler handler, Environment environment) {
            int security = environment.getProperty("spring.security.filter.order", Integer.class, SECURITY_FILTER_ORDER);
            return new LumoAuthNoDecisionFilter(handler, security == Integer.MIN_VALUE ? security : security - 1);
        }

        @Configuration(proxyBeanMethods = false)
        @ConditionalOnClass(name = "org.springframework.web.servlet.HandlerExceptionResolver")
        static class Mvc {
            @Bean
            @ConditionalOnMissingBean
            LumoAuthNoDecisionExceptionResolver lumoAuthNoDecisionExceptionResolver(LumoAuthNoDecisionHandler handler) {
                return new LumoAuthNoDecisionExceptionResolver(handler);
            }
        }
    }

    @Bean
    @ConditionalOnMissingBean(PermissionEvaluator.class)
    public LumoAuthPermissionEvaluator lumoAuthPermissionEvaluator(LumoAuthorization authorization) {
        return new LumoAuthPermissionEvaluator(authorization);
    }

    @Bean
    @Role(BeanDefinition.ROLE_INFRASTRUCTURE)
    @ConditionalOnClass(Advisor.class)
    public Advisor lumoAuthRequirePermissionAdvisor(LumoAuthorization authorization) {
        // Methods annotated directly, or any public method of an annotated class.
        ComposablePointcut pointcut = new ComposablePointcut(new AnnotationMatchingPointcut(null, RequirePermission.class, true))
            .union(AnnotationMatchingPointcut.forClassAnnotation(RequirePermission.class));
        return new DefaultPointcutAdvisor(pointcut, new RequirePermissionInterceptor(authorization));
    }
}
