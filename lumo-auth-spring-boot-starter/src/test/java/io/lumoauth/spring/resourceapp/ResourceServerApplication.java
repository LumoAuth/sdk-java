package io.lumoauth.spring.resourceapp;

import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.stream.Collectors;

/** An API that accepts LumoAuth access tokens with the starter's defaults: it defines no filter chain. */
@SpringBootApplication
public class ResourceServerApplication {

    @RestController
    static class Orders {

        /** The name, the sorted authorities, whether the token is bound to a key, the client and whether the raw token is at hand. */
        @GetMapping("/orders")
        String orders(BearerTokenAuthentication authentication) {
            return describe(authentication);
        }

        @PostMapping("/orders")
        String create(BearerTokenAuthentication authentication) {
            return "created by " + authentication.getName();
        }

        static String describe(BearerTokenAuthentication authentication) {
            String authorities = authentication.getAuthorities().stream().map(GrantedAuthority::getAuthority)
                .sorted().collect(Collectors.joining(","));
            return authentication.getName() + "|" + authorities + "|"
                + (authentication.getTokenAttributes().get("cnf") == null ? "Bearer" : "DPoP")
                + "|" + authentication.getTokenAttributes().get("client_id")
                + "|" + (authentication.getToken().getTokenValue().isEmpty() ? "no-token" : "token");
        }
    }
}
