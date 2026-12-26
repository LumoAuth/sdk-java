package io.lumoauth.spring;

import io.lumoauth.LumoAuth;
import io.lumoauth.errors.LumoAuthConfigException;
import io.lumoauth.model.PoppyVerification;
import io.lumoauth.model.PoppyVerifyOptions;
import io.lumoauth.resources.PoppyResource;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.aop.support.AopUtils;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerInterceptor;

import java.util.Arrays;

/**
 * Enforces {@link RequirePoppySession} on Spring MVC handler methods.
 *
 * <p>For an annotated handler the interceptor asks LumoAuth to verify the request
 * ({@code lumo.poppy().verifyRequest}). It builds the address from the configured public origin and
 * {@link HttpServletRequest#getRequestURI()}: the raw path with the context path, as the client
 * sent it. It never reads the {@code Host} or {@code X-Forwarded-*} headers, and it does not read
 * the request body.
 *
 * <ul>
 *   <li>Verified: the {@link PoppyVerification} becomes the request attribute
 *       {@link #VERIFICATION_ATTRIBUTE} and the handler runs.</li>
 *   <li>Refused: {@link PoppyRelay#relay} writes LumoAuth's response and the handler does not run.</li>
 *   <li>The call failed: the SDK exception is thrown on, so that Spring answers with a 500. Nothing
 *       of LumoAuth's answer is passed on to the personal agent.</li>
 * </ul>
 *
 * The starter registers this interceptor by itself. To register it by hand, add it in a
 * {@code WebMvcConfigurer} together with {@link PoppyVerificationArgumentResolver}.
 */
public class RequirePoppySessionInterceptor implements HandlerInterceptor {

    /** The request attribute that holds the {@link PoppyVerification} of a verified request. */
    public static final String VERIFICATION_ATTRIBUTE = "io.lumoauth.spring.poppyVerification";

    private final LumoAuth lumo;
    private final String publicOrigin;

    /**
     * @param lumo         a client with a client ID and a client secret
     * @param publicOrigin the address that personal agents call, such as {@code https://shop.example.com}
     * @throws LumoAuthConfigException when the public origin is missing or is not an http(s) address
     */
    public RequirePoppySessionInterceptor(LumoAuth lumo, String publicOrigin) {
        this.lumo = lumo;
        this.publicOrigin = PoppyResource.requirePublicOrigin(publicOrigin);
    }

    private RequirePoppySessionInterceptor(LumoAuth lumo) {
        this.lumo = lumo;
        this.publicOrigin = null;
    }

    /**
     * An interceptor for an application without {@code lumoauth.poppy.public-origin}. It lets every
     * handler without the annotation through. For an annotated handler it throws, so such a handler
     * never runs without the check.
     */
    static RequirePoppySessionInterceptor withoutPublicOrigin(LumoAuth lumo) {
        return new RequirePoppySessionInterceptor(lumo);
    }

    /** The configured public origin without trailing slashes, or null when none is configured. */
    public String publicOrigin() {
        return publicOrigin;
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws Exception {
        if (!(handler instanceof HandlerMethod method)) {
            return true;
        }
        RequirePoppySession required = find(method);
        if (required == null) {
            return true;
        }
        // An asynchronous handler is dispatched a second time for its result. The request was
        // verified on the first dispatch, and a Session JWT is good for one verification.
        if (request.getDispatcherType() == DispatcherType.ASYNC
            && request.getAttribute(VERIFICATION_ATTRIBUTE) instanceof PoppyVerification verified && verified.active()) {
            return true;
        }
        request.removeAttribute(VERIFICATION_ATTRIBUTE);
        if (publicOrigin == null) {
            throw new LumoAuthConfigException(missingPublicOrigin(describe(method)));
        }
        PoppyVerification who = lumo.poppy().verifyRequest(
            ServletRequests.toPoppyRequest(publicOrigin, request), options(required));
        if (!who.active()) {
            PoppyRelay.relay(who, response);
            return false;
        }
        request.setAttribute(VERIFICATION_ATTRIBUTE, who);
        return true;
    }

    /**
     * The annotation of a handler: on the method first, then on the controller class. A controller behind an
     * interface proxy is read through the class that it proxies.
     */
    static RequirePoppySession find(HandlerMethod method) {
        RequirePoppySession onMethod = method.getMethodAnnotation(RequirePoppySession.class);
        if (onMethod != null) {
            return onMethod;
        }
        if (!(method.getBean() instanceof String)) {
            Class<?> type = AopUtils.getTargetClass(method.getBean());
            RequirePoppySession onTarget = AnnotatedElementUtils.findMergedAnnotation(
                AopUtils.getMostSpecificMethod(method.getMethod(), type), RequirePoppySession.class);
            if (onTarget == null) {
                onTarget = AnnotatedElementUtils.findMergedAnnotation(type, RequirePoppySession.class);
            }
            if (onTarget != null) {
                return onTarget;
            }
        }
        return AnnotatedElementUtils.findMergedAnnotation(method.getBeanType(), RequirePoppySession.class);
    }

    static PoppyVerifyOptions options(RequirePoppySession required) {
        return new PoppyVerifyOptions(Arrays.asList(required.value()), required.resource(), required.allowReplay());
    }

    static String describe(HandlerMethod method) {
        return method.getBeanType().getSimpleName() + "#" + method.getMethod().getName();
    }

    static String missingPublicOrigin(String handler) {
        return "the handler " + handler + " has @RequirePoppySession, but lumoauth.poppy.public-origin is not set."
            + " Set it to the address that personal agents call, for example https://shop.example.com";
    }
}
