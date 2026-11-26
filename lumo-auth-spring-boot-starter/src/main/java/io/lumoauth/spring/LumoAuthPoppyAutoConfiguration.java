package io.lumoauth.spring;

import io.lumoauth.LumoAuth;
import io.lumoauth.errors.LumoAuthConfigException;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.method.support.HandlerMethodArgumentResolver;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

import java.util.List;

/**
 * Personal Agent Protocol for Spring MVC: {@link RequirePoppySession} on controller methods.
 *
 * <p>With {@code lumoauth.poppy.public-origin} set, annotated handlers are verified through
 * {@code lumo.poppy().verifyRequest}, and a handler can take a
 * {@link io.lumoauth.model.PoppyVerification} parameter.
 *
 * <p>The application does not start when a handler carries the annotation and the public origin, or
 * the client ID and client secret of the {@link LumoAuth} bean, are missing. Without the property
 * the interceptor is still registered, and it throws for an annotated handler. A handler that is
 * registered after the start is therefore never left without the check.
 */
@AutoConfiguration(after = LumoAuthAutoConfiguration.class)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnClass({HandlerInterceptor.class, WebMvcConfigurer.class, RequestMappingHandlerMapping.class})
public class LumoAuthPoppyAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public RequirePoppySessionInterceptor lumoAuthRequirePoppySessionInterceptor(LumoAuth lumo, LumoAuthProperties props) {
        String publicOrigin = props.getPoppy().getPublicOrigin();
        return publicOrigin == null || publicOrigin.isBlank()
            ? RequirePoppySessionInterceptor.withoutPublicOrigin(lumo)
            : new RequirePoppySessionInterceptor(lumo, publicOrigin);
    }

    @Bean
    public WebMvcConfigurer lumoAuthPoppyWebMvcConfigurer(RequirePoppySessionInterceptor interceptor) {
        return new WebMvcConfigurer() {
            @Override
            public void addInterceptors(InterceptorRegistry registry) {
                registry.addInterceptor(interceptor);
            }

            @Override
            public void addArgumentResolvers(List<HandlerMethodArgumentResolver> resolvers) {
                resolvers.add(new PoppyVerificationArgumentResolver());
            }
        };
    }

    /** Fails the start when an annotated handler exists and its configuration is incomplete. */
    @Bean
    public SmartInitializingSingleton lumoAuthPoppyStartupCheck(LumoAuth lumo, RequirePoppySessionInterceptor interceptor,
                                                                ObjectProvider<RequestMappingHandlerMapping> mappings) {
        return () -> mappings.stream()
            .flatMap(mapping -> mapping.getHandlerMethods().values().stream())
            .filter(method -> RequirePoppySessionInterceptor.find(method) != null)
            .findFirst()
            .ifPresent(method -> check(lumo, interceptor, method));
    }

    private static void check(LumoAuth lumo, RequirePoppySessionInterceptor interceptor, HandlerMethod method) {
        String handler = RequirePoppySessionInterceptor.describe(method);
        if (interceptor.publicOrigin() == null) {
            throw new LumoAuthConfigException(RequirePoppySessionInterceptor.missingPublicOrigin(handler));
        }
        if (!lumo.poppy().hasCredentials()) {
            throw new LumoAuthConfigException("the handler " + handler + " has @RequirePoppySession, but the LumoAuth"
                + " client has no client ID and client secret. Set lumoauth.client-id and lumoauth.client-secret to"
                + " a confidential application whose allowed scopes include \"poppy:verify\"");
        }
    }
}
