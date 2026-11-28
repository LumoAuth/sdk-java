package io.lumoauth.model;

import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.List;
import java.util.Map;

/**
 * A dynamically registered client (RFC 7591 §3.2.1, RFC 7592 §3): the answer to a registration, and the
 * stored metadata that the client configuration endpoint returns. The registration answer is the only
 * place where {@link #clientSecret()} and {@link #registrationAccessToken()} appear: store both in a
 * secret store. Every member that LumoAuth sends is in {@link #raw()}.
 *
 * @param clientId                the new client's ID
 * @param clientSecret            the secret of a confidential client, shown once; null for a public client
 * @param clientSecretExpiresAt   when the secret expires, seconds since the epoch; 0 = never
 * @param clientIdIssuedAt        when the client was registered, seconds since the epoch
 * @param registrationAccessToken the token that reads the configuration later, shown once; null when none was issued
 * @param registrationClientUri   the configuration endpoint of this client
 * @param clientName              the client's name
 * @param redirectUris            the registered redirect URIs
 * @param grantTypes              the registered grant types
 * @param responseTypes           the registered response types
 * @param tokenEndpointAuthMethod how the client authenticates: {@code client_secret_basic}, {@code none}, ...
 * @param scope                   the registered scopes, space-separated
 * @param raw                     the whole answer
 */
public record ClientRegistration(
    @JsonProperty("client_id") String clientId,
    @JsonProperty("client_secret") String clientSecret,
    @JsonProperty("client_secret_expires_at") long clientSecretExpiresAt,
    @JsonProperty("client_id_issued_at") long clientIdIssuedAt,
    @JsonProperty("registration_access_token") String registrationAccessToken,
    @JsonProperty("registration_client_uri") String registrationClientUri,
    @JsonProperty("client_name") String clientName,
    @JsonProperty("redirect_uris") List<String> redirectUris,
    @JsonProperty("grant_types") List<String> grantTypes,
    @JsonProperty("response_types") List<String> responseTypes,
    @JsonProperty("token_endpoint_auth_method") String tokenEndpointAuthMethod,
    @JsonProperty("scope") String scope,
    Map<String, Object> raw
) implements RawPayload<ClientRegistration> {

    public ClientRegistration {
        redirectUris = Models.list(redirectUris);
        grantTypes = Models.list(grantTypes);
        responseTypes = Models.list(responseTypes);
        raw = Models.map(raw);
    }

    @Override
    public ClientRegistration withRaw(Map<String, Object> value) {
        return new ClientRegistration(clientId, clientSecret, clientSecretExpiresAt, clientIdIssuedAt, registrationAccessToken,
            registrationClientUri, clientName, redirectUris, grantTypes, responseTypes, tokenEndpointAuthMethod, scope, value);
    }

    /** The record without its secrets: each one shows only as present or absent, and {@code raw} by its member names. */
    @Override
    public String toString() {
        return "ClientRegistration[clientId=" + clientId + ", clientSecret=" + Models.secret(clientSecret)
            + ", registrationAccessToken=" + Models.secret(registrationAccessToken) + ", registrationClientUri="
            + registrationClientUri + ", clientName=" + clientName + ", redirectUris=" + redirectUris + ", grantTypes="
            + grantTypes + ", tokenEndpointAuthMethod=" + tokenEndpointAuthMethod + ", raw=" + Models.names(raw) + "]";
    }
}
