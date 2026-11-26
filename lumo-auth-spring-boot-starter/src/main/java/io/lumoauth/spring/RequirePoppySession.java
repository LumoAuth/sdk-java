package io.lumoauth.spring;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Protects a controller method, or every method of a controller class, that personal agents call
 * (Personal Agent Protocol). LumoAuth verifies the {@code Poppy-Session} header of each request
 * before the method runs:
 *
 * <pre>{@code
 * @RequirePoppySession                      // a signed-out request is enough
 * @GetMapping("/api/catalog")
 * List<Item> catalog(PoppyVerification who) { ... who.session().id() ... }
 *
 * @RequirePoppySession("orders:read")       // the user's account with this scope
 * @GetMapping("/api/orders")
 * List<Order> orders(PoppyVerification who) { ... who.account().sub() ... }
 * }</pre>
 *
 * <p>A verified request reaches the method. The method can take a
 * {@link io.lumoauth.model.PoppyVerification} parameter, and the same object is the request
 * attribute {@link RequirePoppySessionInterceptor#VERIFICATION_ATTRIBUTE}. A refused request gets
 * the response that LumoAuth worded, unchanged, and the method does not run. When the call to
 * LumoAuth fails, the exception goes to Spring's error handling: the personal agent gets a 500
 * and the method does not run.
 *
 * <p>Set {@code lumoauth.poppy.public-origin}, {@code lumoauth.client-id} and
 * {@code lumoauth.client-secret}. The application starts only when all three are set, as soon as
 * one handler carries this annotation. An annotation on the method replaces one on the class.
 */
@Documented
@Retention(RetentionPolicy.RUNTIME)
@Target({ElementType.METHOD, ElementType.TYPE})
public @interface RequirePoppySession {

    /** The scopes that the operation needs. Empty when a signed-out request is enough. */
    String[] value() default {};

    /** The resource identifier of this service, when it takes only tokens issued for it. */
    String resource() default "";

    /**
     * True accepts a Session JWT that was verified before. Use it only when your service checks one
     * request in several places.
     */
    boolean allowReplay() default false;
}
