package io.lumoauth.spring;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.springframework.core.Ordered;
import org.springframework.web.servlet.HandlerExceptionResolver;
import org.springframework.web.servlet.ModelAndView;

import java.io.IOException;

/**
 * Answers a {@link LumoAuthNoDecisionException} inside Spring MVC with the {@link LumoAuthNoDecisionHandler}.
 * It runs before the application's own exception handlers, so a handler for every exception does not
 * turn the answer into a 500.
 */
public class LumoAuthNoDecisionExceptionResolver implements HandlerExceptionResolver, Ordered {

    private static final Log log = LogFactory.getLog(LumoAuthNoDecisionExceptionResolver.class);

    private final LumoAuthNoDecisionHandler handler;

    public LumoAuthNoDecisionExceptionResolver(LumoAuthNoDecisionHandler handler) {
        this.handler = handler;
    }

    @Override
    public int getOrder() {
        return Ordered.HIGHEST_PRECEDENCE;
    }

    @Override
    public ModelAndView resolveException(HttpServletRequest request, HttpServletResponse response, Object handlerMethod, Exception ex) {
        LumoAuthNoDecisionException failure = LumoAuthNoDecisionException.find(ex);
        if (failure == null || response.isCommitted()) {
            return null;
        }
        try {
            handler.handle(request, response, failure);
        } catch (IOException | RuntimeException e) {
            // The exception stays unresolved, and the starter's filter answers it.
            log.debug("The answer for a check without a decision could not be written here: " + e.getClass().getSimpleName());
            return null;
        }
        return new ModelAndView();
    }
}
