package io.lumoauth.model;

import io.lumoauth.errors.LumoAuthValidationException;

import java.util.Arrays;
import java.util.List;
import java.util.Map;

/**
 * An RFC 8628 device authorization request: the start of the device flow for a CLI, a TV or an agent
 * on a host without a browser.
 *
 * <pre>{@code
 * DeviceAuthorizationRequest.publicClient("lumo_cli_app").scopes("openid", "profile", "offline_access")
 * DeviceAuthorizationRequest.of(ClientAuthentication.secretBasic(clientId, clientSecret)).scopes("openid")
 * }</pre>
 *
 * @param client   how the client authenticates: {@link ClientAuthentication#none} for a public client
 *                 ({@code client_id} only), else as at the token endpoint
 * @param scopes   the scopes to ask for; empty means {@code openid profile email} as far as the client may have them
 * @param resource an RFC 8707 resource indicator for the issued token, or null
 * @param authorizationDetails RFC 9396 authorization details (objects with a {@code type}); empty for none
 */
public record DeviceAuthorizationRequest(ClientAuthentication client, List<String> scopes, String resource,
                                         List<Map<String, Object>> authorizationDetails) {

    public DeviceAuthorizationRequest {
        if (client == null) {
            throw new LumoAuthValidationException("client authentication is required (ClientAuthentication.none(clientId) for a public client)");
        }
        scopes = Models.list(scopes);
        authorizationDetails = Models.authorizationDetails(authorizationDetails);
    }

    /** A request without authorization details. */
    public DeviceAuthorizationRequest(ClientAuthentication client, List<String> scopes, String resource) {
        this(client, scopes, resource, null);
    }

    /** A request of a public client, which sends its {@code client_id} only. */
    public static DeviceAuthorizationRequest publicClient(String clientId) {
        return new DeviceAuthorizationRequest(ClientAuthentication.none(clientId), null, null);
    }

    /** A request of a client that authenticates. */
    public static DeviceAuthorizationRequest of(ClientAuthentication client) {
        return new DeviceAuthorizationRequest(client, null, null);
    }

    public DeviceAuthorizationRequest scopes(String... value) {
        return new DeviceAuthorizationRequest(client, value == null ? null : Arrays.asList(value), resource, authorizationDetails);
    }

    public DeviceAuthorizationRequest scopes(List<String> value) {
        return new DeviceAuthorizationRequest(client, value, resource, authorizationDetails);
    }

    public DeviceAuthorizationRequest resource(String value) {
        return new DeviceAuthorizationRequest(client, scopes, value, authorizationDetails);
    }

    /** RFC 9396 authorization details: what the person is asked to allow beyond the scopes. */
    public DeviceAuthorizationRequest authorizationDetails(List<? extends Map<String, ?>> value) {
        return new DeviceAuthorizationRequest(client, scopes, resource, Models.authorizationDetails(value));
    }
}
