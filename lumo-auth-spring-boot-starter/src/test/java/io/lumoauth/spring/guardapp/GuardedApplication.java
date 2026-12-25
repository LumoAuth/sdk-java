package io.lumoauth.spring.guardapp;

import io.lumoauth.spring.LumoAuthAccessTokens;
import io.lumoauth.spring.LumoAuthorization;
import io.lumoauth.spring.RequirePermission;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.core.annotation.Order;
import org.springframework.http.ResponseEntity;
import org.springframework.security.config.Customizer;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.access.PermissionEvaluator;
import org.springframework.security.access.expression.method.DefaultMethodSecurityExpressionHandler;
import org.springframework.security.access.expression.method.MethodSecurityExpressionHandler;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.io.Serializable;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * An API whose routes are guarded by a LumoAuth permission check in four ways: {@code @RequirePermission},
 * {@code @PreAuthorize("@lumo...")}, the permission evaluator, and a rule of the application's own filter
 * chain. It also has an exception handler for every exception, as many applications have.
 */
@SpringBootApplication
@EnableMethodSecurity
public class GuardedApplication {

    /** How often a handler method ran. */
    public static final AtomicInteger HANDLER_RUNS = new AtomicInteger();

    /** Spring Security's own resource-server support with the starter's introspector, for {@code /opaque/**}. */
    @Bean
    @Order(1)
    SecurityFilterChain opaque(HttpSecurity http) throws Exception {
        http.securityMatcher("/opaque/**");
        http.authorizeHttpRequests(auth -> auth.anyRequest().authenticated());
        http.csrf(csrf -> csrf.disable());
        http.oauth2ResourceServer(server -> server.opaqueToken(Customizer.withDefaults()));
        return http.build();
    }

    @Bean
    @Order(2)
    SecurityFilterChain api(HttpSecurity http, LumoAuthAccessTokens tokens, LumoAuthorization lumo) throws Exception {
        http.authorizeHttpRequests(auth -> auth
            .requestMatchers("/chain").access((authentication, context) -> new AuthorizationDecision(lumo.can("doc.edit")))
            .anyRequest().authenticated());
        http.csrf(csrf -> csrf.disable());
        tokens.configure(http);
        return http.build();
    }

    /**
     * Spring Security asks a {@link PermissionEvaluator} for {@code hasPermission(...)} only when the
     * application gives it to the expression handler of method security.
     */
    @Bean
    static MethodSecurityExpressionHandler methodSecurityExpressionHandler(ObjectProvider<PermissionEvaluator> evaluators) {
        DefaultMethodSecurityExpressionHandler handler = new DefaultMethodSecurityExpressionHandler();
        handler.setPermissionEvaluator(new PermissionEvaluator() {
            @Override
            public boolean hasPermission(Authentication authentication, Object target, Object permission) {
                return evaluators.getObject().hasPermission(authentication, target, permission);
            }

            @Override
            public boolean hasPermission(Authentication authentication, Serializable id, String type, Object permission) {
                return evaluators.getObject().hasPermission(authentication, id, type, permission);
            }
        });
        return handler;
    }

    @RestController
    public static class Documents {

        @GetMapping("/annotation")
        @RequirePermission("doc.edit")
        public String annotation() {
            return ran();
        }

        @GetMapping("/expression")
        @PreAuthorize("@lumo.can('doc.edit')")
        public String expression() {
            return ran();
        }

        @GetMapping("/evaluator")
        @PreAuthorize("hasPermission(null, 'doc.edit')")
        public String evaluator() {
            return ran();
        }

        @GetMapping("/chain")
        public String chain() {
            return ran();
        }

        @GetMapping("/opaque/ping")
        public String opaque() {
            return "open";
        }

        /** Needs a token, and no permission. */
        @GetMapping("/unguarded")
        public String unguarded() {
            return "open";
        }

        private static String ran() {
            HANDLER_RUNS.incrementAndGet();
            return "ran";
        }
    }

    /** The application's own answer for every exception that is not a decision of Spring Security. */
    @RestControllerAdvice
    public static class EveryException {

        @ExceptionHandler(Exception.class)
        public ResponseEntity<String> any(Exception e) throws Exception {
            if (e instanceof AccessDeniedException || e instanceof AuthenticationException) {
                throw e;
            }
            return ResponseEntity.status(500).body("the application's own error page");
        }
    }
}
