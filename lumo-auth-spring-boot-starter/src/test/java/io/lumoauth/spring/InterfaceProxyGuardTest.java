package io.lumoauth.spring;

import io.lumoauth.LumoAuth;
import io.lumoauth.spring.support.FakeServer;
import io.lumoauth.spring.support.FakeServer.Reply;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.aop.framework.ProxyFactory;
import org.springframework.aop.support.AopUtils;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.aop.AopAutoConfiguration;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.method.HandlerMethod;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The annotations also guard a bean that is reached through its interface. */
class InterfaceProxyGuardTest {

    interface Documents {
        String delete();

        String read();

        String open();
    }

    /** The method's own declaration is stricter than the one of the class. */
    @RequirePermission("doc.read")
    static class StoredDocuments implements Documents {
        @Override
        @RequirePermission("doc.delete")
        public String delete() {
            return "DELETED";
        }

        @Override
        public String read() {
            return "READ";
        }

        @Override
        public String open() {
            return "OPEN";
        }
    }

    static class MethodOnlyDocuments extends StoredDocuments {
        @Override
        @RequirePermission("doc.delete")
        public String delete() {
            return "DELETED";
        }
    }

    @Configuration
    @EnableMethodSecurity
    static class Beans {
        @Bean
        Documents stored() {
            return new StoredDocuments();
        }

        @Bean
        Documents methodOnly() {
            return new MethodOnlyDocuments();
        }
    }

    private final FakeServer server = new FakeServer();

    @AfterEach
    void stop() {
        server.close();
        SecurityContextHolder.clearContext();
    }

    private ApplicationContextRunner app(boolean aopAutoConfiguration, boolean proxyTargetClass) {
        return new ApplicationContextRunner().withConfiguration(aopAutoConfiguration
                ? AutoConfigurations.of(AopAutoConfiguration.class, LumoAuthAutoConfiguration.class, LumoAuthSecurityAutoConfiguration.class)
                : AutoConfigurations.of(LumoAuthAutoConfiguration.class, LumoAuthSecurityAutoConfiguration.class))
            .withUserConfiguration(Beans.class)
            .withPropertyValues("lumoauth.url=" + server.url(), "lumoauth.org-id=acme", "lumoauth.api-key=k",
                "spring.aop.proxy-target-class=" + proxyTargetClass);
    }

    @Test
    void requirePermissionIsReadFromTheTargetClass() {
        server.on("/api/v1/authz/check", req -> Reply.json(Map.of("allowed", "doc.read".equals(req.json().get("permission")))));
        for (boolean aop : List.of(true, false)) {
            for (boolean target : List.of(true, false)) {
                app(aop, target).run(context -> {
                    SecurityContextHolder.getContext().setAuthentication(new TestingAuthenticationToken("u1", null, "ROLE_USER"));
                    for (String name : List.of("stored", "methodOnly")) {
                        Documents documents = context.getBean(name, Documents.class);
                        assertThat(AopUtils.isJdkDynamicProxy(documents)).isEqualTo(!(aop && target));
                        assertThatThrownBy(documents::delete).as("aop %s, target class %s, %s", aop, target, name)
                            .isInstanceOf(AccessDeniedException.class).hasMessageContaining("doc.delete");
                    }
                    assertThat(context.getBean("stored", Documents.class).read()).isEqualTo("READ");
                    assertThat(server.last().json()).containsEntry("permission", "doc.read");
                });
            }
        }
    }

    @Test
    void aGuardWithoutAReadableDeclarationDenies() {
        ProxyFactory factory = new ProxyFactory(new Object() {
            @Override
            public String toString() {
                return "ran";
            }
        });
        factory.setProxyTargetClass(false);
        factory.setInterfaces(CharSupplier.class);
        factory.setTarget((CharSupplier) () -> "ran");
        factory.addAdvice(new RequirePermissionInterceptor(null));
        CharSupplier unguarded = (CharSupplier) factory.getProxy();
        assertThatThrownBy(unguarded::get).isInstanceOf(AccessDeniedException.class);
    }

    interface CharSupplier {
        String get();
    }

    interface Orders {
        void list();
    }

    static class OrdersController implements Orders {
        @Override
        @RequirePoppySession("orders.read")
        public void list() {
        }
    }

    @Test
    void requirePoppySessionIsReadFromTheTargetClass() throws Exception {
        ProxyFactory factory = new ProxyFactory(new OrdersController());
        factory.setProxyTargetClass(false);
        factory.setInterfaces(Orders.class);
        HandlerMethod handler = new HandlerMethod(factory.getProxy(), Orders.class.getMethod("list"));
        assertThat(RequirePoppySessionInterceptor.find(handler)).isNotNull();
        assertThat(RequirePoppySessionInterceptor.find(new HandlerMethod(new OrdersController(), "list"))).isNotNull();
        assertThat(RequirePoppySessionInterceptor.find(new HandlerMethod("text", "length"))).isNull();
    }

    @Test
    void aBlankTokenOfAResolverIsNoToken() {
        SecurityContextHolder.getContext().setAuthentication(new TestingAuthenticationToken("u1", null, "ROLE_USER"));
        LumoAuth lumo = LumoAuth.builder().baseUrl(server.url()).orgId("acme").apiKey("k").build();
        assertThat(new LumoAuthorization(lumo, authentication -> Optional.of(" ")).abac("doc", "read", "d1")).isFalse();
        assertThat(server.requests()).isEmpty();
    }

    @Test
    void aPrincipalWithoutANameIsNotTheApplication() {
        server.on("/api/v1/authz/check", Reply.json(Map.of("allowed", true)));
        app(true, true).run(context -> {
            SecurityContextHolder.getContext().setAuthentication(new TestingAuthenticationToken(" ", null, "ROLE_USER"));
            assertThatThrownBy(() -> context.getBean(LumoAuthorization.class).can("doc.read")).isInstanceOf(AuthenticationException.class);
        });
        assertThat(server.requests()).isEmpty();
    }
}
