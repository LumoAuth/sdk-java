package io.lumoauth.spring.poppyapp;

import io.lumoauth.model.PoppyVerification;
import io.lumoauth.spring.RequirePoppySession;
import io.lumoauth.spring.RequirePoppySessionInterceptor;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * A shop whose API personal agents call: the end-to-end app of the {@code @RequirePoppySession}
 * tests. Spring Security lets every request through and adds no headers, so the tests see exactly
 * what the starter writes.
 */
@SpringBootApplication
public class PoppyDemoApplication {

    /** How many times a handler of this app ran. */
    public static final AtomicInteger HANDLED = new AtomicInteger();

    @Bean
    SecurityFilterChain everyRequestIsPermitted(HttpSecurity http) throws Exception {
        return http
            .authorizeHttpRequests(requests -> requests.anyRequest().permitAll())
            .csrf(AbstractHttpConfigurer::disable)
            .headers(AbstractHttpConfigurer::disable)
            .build();
    }

    static Map<String, Object> describe(String handler, PoppyVerification who, HttpServletRequest request) {
        HANDLED.incrementAndGet();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("handler", handler);
        out.put("personal_agent", who.clientId());
        out.put("user_id", who.userId());
        out.put("session_id", who.session().id());
        out.put("signed_in", who.signedIn());
        out.put("account", who.account() == null ? null : who.account().sub());
        out.put("same_as_attribute", request.getAttribute(RequirePoppySessionInterceptor.VERIFICATION_ATTRIBUTE) == who);
        return out;
    }

    @RestController
    static class ShopApi {

        @RequirePoppySession
        @GetMapping("/api/catalog")
        Map<String, Object> catalog(PoppyVerification who, HttpServletRequest request) {
            return describe("catalog", who, request);
        }

        @RequirePoppySession("orders:read")
        @GetMapping("/api/orders")
        Map<String, Object> orders(PoppyVerification who, HttpServletRequest request) {
            return describe("orders", who, request);
        }

        @RequirePoppySession(value = {"orders:read", "orders:write"}, resource = "https://shop.example.com", allowReplay = true)
        @PostMapping("/api/orders/{id}/return")
        Map<String, Object> returnOrder(@PathVariable String id, PoppyVerification who, HttpServletRequest request) {
            return describe("return " + id, who, request);
        }

        @GetMapping("/open")
        String open() {
            HANDLED.incrementAndGet();
            return "open";
        }
    }

    /** The class asks for cart:read. One method replaces that with its own annotation. */
    @RestController
    @RequirePoppySession("cart:read")
    static class CartApi {

        @GetMapping("/api/cart")
        Map<String, Object> cart(PoppyVerification who, HttpServletRequest request) {
            return describe("cart", who, request);
        }

        @RequirePoppySession
        @GetMapping("/api/cart/count")
        Map<String, Object> count(PoppyVerification who, HttpServletRequest request) {
            return describe("count", who, request);
        }
    }
}
