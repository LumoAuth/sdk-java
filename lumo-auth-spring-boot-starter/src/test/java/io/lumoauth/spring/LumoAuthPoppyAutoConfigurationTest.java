package io.lumoauth.spring;

import io.lumoauth.LumoAuth;
import io.lumoauth.errors.LumoAuthConfigException;
import io.lumoauth.model.PoppyVerification;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** {@link LumoAuthPoppyAutoConfiguration}: what it registers, and when the application refuses to start. */
class LumoAuthPoppyAutoConfigurationTest {

    private final WebApplicationContextRunner runner = new WebApplicationContextRunner()
        .withConfiguration(AutoConfigurations.of(LumoAuthAutoConfiguration.class, LumoAuthPoppyAutoConfiguration.class))
        .withPropertyValues("lumoauth.url=https://lumo.test", "lumoauth.org-id=acme");

    private static final String[] COMPLETE = {
        "lumoauth.client-id=shop-api", "lumoauth.client-secret=shop-secret",
        "lumoauth.poppy.public-origin=https://shop.example.com/",
    };

    @Test
    void theClientGetsTheClientCredentialsFromProperties() {
        runner.withPropertyValues(COMPLETE).run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context.getBean(LumoAuth.class).poppy().hasCredentials()).isTrue();
            assertThat(context.getBean(LumoAuthProperties.class).getPoppy().getPublicOrigin()).isEqualTo("https://shop.example.com/");
        });
    }

    @Test
    void aCompleteConfigurationStartsWithAnnotatedHandlers() {
        runner.withUserConfiguration(MethodAnnotated.class).withPropertyValues(COMPLETE).run(context -> {
            assertThat(context).hasNotFailed().hasSingleBean(RequirePoppySessionInterceptor.class);
            assertThat(context.getBean(RequirePoppySessionInterceptor.class).publicOrigin()).isEqualTo("https://shop.example.com");
            assertThat(context.getBeansOfType(WebMvcConfigurer.class)).containsKey("lumoAuthPoppyWebMvcConfigurer");
        });
    }

    @Test
    void anApplicationWithoutAnnotatedHandlersNeedsNoConfiguration() {
        runner.withUserConfiguration(NotAnnotated.class).run(context -> {
            assertThat(context).hasNotFailed().hasSingleBean(RequirePoppySessionInterceptor.class);
            assertThat(context.getBean(RequirePoppySessionInterceptor.class).publicOrigin()).isNull();
        });
    }

    @Test
    void anAnnotatedMethodWithoutAPublicOriginStopsTheStart() {
        runner.withUserConfiguration(MethodAnnotated.class)
            .withPropertyValues("lumoauth.client-id=shop-api", "lumoauth.client-secret=shop-secret")
            .run(context -> {
                assertThat(context).hasFailed();
                assertThat(root(context.getStartupFailure())).isInstanceOf(LumoAuthConfigException.class)
                    .hasMessageContaining("lumoauth.poppy.public-origin").hasMessageContaining("OrdersApi#orders");
            });
    }

    @Test
    void anAnnotatedClassWithoutAPublicOriginStopsTheStart() {
        runner.withUserConfiguration(ClassAnnotated.class)
            .withPropertyValues("lumoauth.client-id=shop-api", "lumoauth.client-secret=shop-secret", "lumoauth.poppy.public-origin= ")
            .run(context -> {
                assertThat(context).hasFailed();
                assertThat(root(context.getStartupFailure())).isInstanceOf(LumoAuthConfigException.class)
                    .hasMessageContaining("lumoauth.poppy.public-origin").hasMessageContaining("CartApi#cart");
            });
    }

    @Test
    void anAnnotatedHandlerWithoutClientCredentialsStopsTheStart() {
        assumeTrue(System.getenv(LumoAuth.ENV_CLIENT_ID) == null && System.getenv(LumoAuth.ENV_CLIENT_SECRET) == null,
            "LUMOAUTH_CLIENT_ID or LUMOAUTH_CLIENT_SECRET is set in this environment");
        runner.withUserConfiguration(MethodAnnotated.class)
            .withPropertyValues("lumoauth.api-key=lmk_key", "lumoauth.poppy.public-origin=https://shop.example.com")
            .run(context -> {
                assertThat(context).hasFailed();
                assertThat(root(context.getStartupFailure())).isInstanceOf(LumoAuthConfigException.class)
                    .hasMessageContaining("lumoauth.client-id").hasMessageContaining("lumoauth.client-secret")
                    .hasMessageContaining("poppy:verify");
            });
    }

    @Test
    void aPublicOriginThatIsNotAnAddressStopsTheStart() {
        runner.withPropertyValues("lumoauth.client-id=shop-api", "lumoauth.client-secret=shop-secret",
                "lumoauth.poppy.public-origin=shop.example.com")
            .run(context -> {
                assertThat(context).hasFailed();
                assertThat(root(context.getStartupFailure())).isInstanceOf(LumoAuthConfigException.class)
                    .hasMessageContaining("publicOrigin");
            });
    }

    @Test
    void nothingIsRegisteredOutsideAServletApplication() {
        new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(LumoAuthAutoConfiguration.class, LumoAuthPoppyAutoConfiguration.class))
            .withPropertyValues(COMPLETE)
            .run(context -> assertThat(context).hasNotFailed().doesNotHaveBean(RequirePoppySessionInterceptor.class));
    }

    /** The exception that stopped the start, below the wrappers that Spring adds around it. */
    private static Throwable root(Throwable failure) {
        Throwable root = failure;
        while (root.getCause() != null && root.getCause() != root) {
            root = root.getCause();
        }
        return root;
    }

    @Configuration(proxyBeanMethods = false)
    @EnableWebMvc
    @Import(OrdersApi.class)
    static class MethodAnnotated {
    }

    @Configuration(proxyBeanMethods = false)
    @EnableWebMvc
    @Import(CartApi.class)
    static class ClassAnnotated {
    }

    @Configuration(proxyBeanMethods = false)
    @EnableWebMvc
    @Import(OpenApi.class)
    static class NotAnnotated {
    }

    @RestController
    static class OrdersApi {
        @GetMapping("/open")
        String open() {
            return "open";
        }

        @RequirePoppySession("orders:read")
        @GetMapping("/api/orders")
        String orders(PoppyVerification who) {
            return who.clientId();
        }
    }

    @RestController
    @RequirePoppySession
    static class CartApi {
        @GetMapping("/api/cart")
        String cart(PoppyVerification who) {
            return who.clientId();
        }
    }

    @RestController
    static class OpenApi {
        @GetMapping("/open")
        String open() {
            return "open";
        }
    }
}
