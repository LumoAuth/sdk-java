package io.lumoauth.spring;

import org.aopalliance.intercept.MethodInterceptor;
import org.aopalliance.intercept.MethodInvocation;
import org.springframework.aop.support.AopUtils;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.security.access.AccessDeniedException;

import java.lang.reflect.AnnotatedElement;
import java.lang.reflect.Method;
import java.util.Arrays;

/** Enforces {@link RequirePermission} on proxied bean methods. */
public class RequirePermissionInterceptor implements MethodInterceptor {

    private final LumoAuthorization authorization;

    public RequirePermissionInterceptor(LumoAuthorization authorization) {
        this.authorization = authorization;
    }

    @Override
    public Object invoke(MethodInvocation invocation) throws Throwable {
        RequirePermission required = find(invocation.getMethod(), invocation.getThis());
        if (required == null) {
            // The advice runs only for a guarded bean. A guard that cannot be read never lets a call pass.
            throw new AccessDeniedException("The @RequirePermission declaration of " + invocation.getMethod().getName() + " was not found");
        }
        if (!authorization.satisfies(Arrays.asList(required.value()), required.mode())) {
            throw new AccessDeniedException("Missing permission: " + String.join(", ", required.value()));
        }
        return invocation.proceed();
    }

    /**
     * The declaration for a call. Behind an interface proxy {@code method} is the interface's method, so the
     * method of the target class is read first, then the method that was called, then the classes.
     */
    static RequirePermission find(Method method, Object target) {
        Class<?> type = target != null ? AopUtils.getTargetClass(target) : method.getDeclaringClass();
        for (AnnotatedElement element : new AnnotatedElement[] {
            AopUtils.getMostSpecificMethod(method, type), method, type, method.getDeclaringClass()}) {
            RequirePermission found = AnnotatedElementUtils.findMergedAnnotation(element, RequirePermission.class);
            if (found != null) {
                return found;
            }
        }
        return null;
    }
}
