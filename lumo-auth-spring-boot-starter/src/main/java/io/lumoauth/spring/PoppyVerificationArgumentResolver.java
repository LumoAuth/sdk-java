package io.lumoauth.spring;

import io.lumoauth.model.PoppyVerification;
import org.springframework.core.MethodParameter;
import org.springframework.web.bind.support.WebDataBinderFactory;
import org.springframework.web.context.request.NativeWebRequest;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.method.support.HandlerMethodArgumentResolver;
import org.springframework.web.method.support.ModelAndViewContainer;

/**
 * Lets a handler with {@link RequirePoppySession} take the result as a parameter:
 *
 * <pre>{@code
 * @RequirePoppySession("orders:read")
 * @GetMapping("/api/orders")
 * List<Order> orders(PoppyVerification who) { ... }
 * }</pre>
 *
 * The value is the one that {@link RequirePoppySessionInterceptor} stored for the request. A
 * handler without the annotation has no such value, and the parameter is then an error.
 */
public class PoppyVerificationArgumentResolver implements HandlerMethodArgumentResolver {

    @Override
    public boolean supportsParameter(MethodParameter parameter) {
        return PoppyVerification.class.equals(parameter.getParameterType());
    }

    @Override
    public Object resolveArgument(MethodParameter parameter, ModelAndViewContainer mavContainer,
                                  NativeWebRequest webRequest, WebDataBinderFactory binderFactory) {
        Object value = webRequest.getAttribute(RequirePoppySessionInterceptor.VERIFICATION_ATTRIBUTE,
            RequestAttributes.SCOPE_REQUEST);
        if (value instanceof PoppyVerification verification && verification.active()) {
            return verification;
        }
        throw new IllegalStateException("no verified Personal Agent Protocol request: a handler that takes a"
            + " PoppyVerification parameter needs @RequirePoppySession on the method or on its class");
    }
}
