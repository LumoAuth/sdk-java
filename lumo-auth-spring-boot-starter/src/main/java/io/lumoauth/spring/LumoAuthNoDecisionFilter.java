package io.lumoauth.spring;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.core.Ordered;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * Answers a {@link LumoAuthNoDecisionException} that leaves the filter chain with the
 * {@link LumoAuthNoDecisionHandler}: 503 or 502, never 401, 403 or 500. It runs before Spring Security's
 * filter chain, so it also answers a check that a rule of the chain itself makes.
 */
public class LumoAuthNoDecisionFilter extends OncePerRequestFilter implements Ordered {

    private final LumoAuthNoDecisionHandler handler;
    private final int order;

    /** @param order the order of the filter; it must be lower than the order of Spring Security's filter chain */
    public LumoAuthNoDecisionFilter(LumoAuthNoDecisionHandler handler, int order) {
        this.handler = handler;
        this.order = order;
    }

    @Override
    public int getOrder() {
        return order;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
        throws ServletException, IOException {
        try {
            chain.doFilter(request, response);
        } catch (IOException | ServletException | RuntimeException e) {
            LumoAuthNoDecisionException failure = LumoAuthNoDecisionException.find(e);
            if (failure == null || response.isCommitted()) {
                throw e;
            }
            handler.handle(request, response, failure);
        }
    }
}
