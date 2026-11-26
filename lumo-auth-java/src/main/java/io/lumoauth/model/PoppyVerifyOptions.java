package io.lumoauth.model;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * What one operation asks of a request from a personal agent.
 *
 * <pre>{@code
 * PoppyVerifyOptions.NONE                                   // a signed-out request is enough
 * PoppyVerifyOptions.of("orders:read")                      // the user's account with this scope
 * PoppyVerifyOptions.of("orders:read", "orders:write")
 *     .resource("https://mcp.shop.example.com/mcp")         // only tokens issued for this service
 * }</pre>
 *
 * @param requiredScope the scopes that the operation needs. Empty when a signed-out request is enough.
 * @param resource      the resource identifier of your service, when it takes only tokens issued for it
 * @param allowReplay   true accepts a Session JWT that was verified before. Use it only when your
 *                      service checks one request in several places.
 */
public record PoppyVerifyOptions(List<String> requiredScope, String resource, boolean allowReplay) {

    /** No scope, no resource, no replay. */
    public static final PoppyVerifyOptions NONE = new PoppyVerifyOptions(null, null, false);

    public PoppyVerifyOptions {
        List<String> scopes = new ArrayList<>();
        if (requiredScope != null) {
            for (String scope : requiredScope) {
                if (scope != null && !scope.isBlank()) {
                    scopes.addAll(Models.splitScopes(scope));
                }
            }
        }
        requiredScope = List.copyOf(scopes);
        resource = Models.blankToNull(resource);
    }

    /** Options that need these scopes. A space-separated string counts as several scopes. */
    public static PoppyVerifyOptions of(String... requiredScope) {
        return new PoppyVerifyOptions(requiredScope == null ? null : Arrays.asList(requiredScope), null, false);
    }

    /** A copy that needs these scopes. */
    public PoppyVerifyOptions requiredScope(List<String> newRequiredScope) {
        return new PoppyVerifyOptions(newRequiredScope, resource, allowReplay);
    }

    /** A copy for a service that takes only tokens issued for this resource identifier. */
    public PoppyVerifyOptions resource(String newResource) {
        return new PoppyVerifyOptions(requiredScope, newResource, allowReplay);
    }

    /** A copy that accepts, or does not accept, a Session JWT that was verified before. */
    public PoppyVerifyOptions allowReplay(boolean newAllowReplay) {
        return new PoppyVerifyOptions(requiredScope, resource, newAllowReplay);
    }
}
