package io.lumoauth.spring;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.context.RequestAttributeSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * Authenticates a request that carries a LumoAuth access token ({@code Authorization: Bearer} or
 * {@code Authorization: DPoP}). {@link LumoAuthAccessTokens} verifies the token. A request with a token
 * that is not accepted is answered here and goes no further. A request without such a header passes
 * unchanged, so that the rules of the chain answer it.
 *
 * <p>The authentication is kept for the request only. No session is created for it.
 */
public class LumoAuthAccessTokenFilter extends OncePerRequestFilter {

    private final LumoAuthAccessTokens tokens;
    private final SecurityContextRepository contexts = new RequestAttributeSecurityContextRepository();

    public LumoAuthAccessTokenFilter(LumoAuthAccessTokens tokens) {
        this.tokens = tokens;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
        throws ServletException, IOException {
        if (LumoAuthAccessTokens.tokenHeader(request) == null) {
            chain.doFilter(request, response);
            return;
        }
        Authentication authentication;
        try {
            authentication = tokens.authenticate(request);
        } catch (LumoAuthAccessTokens.Refusal refusal) {
            SecurityContextHolder.clearContext();
            refusal.write(response);
            return;
        }
        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(authentication);
        SecurityContextHolder.setContext(context);
        contexts.saveContext(context, request, response);
        chain.doFilter(request, response);
    }
}
