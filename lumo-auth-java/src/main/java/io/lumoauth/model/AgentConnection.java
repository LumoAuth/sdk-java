package io.lumoauth.model;

import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.List;
import java.util.Map;

/**
 * A Token Vault connection that the calling agent may use: an outside API (Google, GitHub, Slack, ...)
 * whose tokens LumoAuth keeps. No secret is in it.
 *
 * @param connectionId       the ID to ask for a token with ({@code conn_...})
 * @param name               the connection's name
 * @param provider           the provider key, for example {@code google}
 * @param providerLabel      the provider's name for people
 * @param grantMode          how the connection gets its tokens
 * @param scopes             the provider scopes of the connection
 * @param userDelegated      whether each user links their own account (then ask with a user ID)
 * @param machineGrantStatus the state of the machine grant ({@code not_established} when none); null for user-delegated connections
 * @param linkedUsers        how many users linked an account; null for machine connections
 * @param raw                the whole entry
 */
public record AgentConnection(
    @JsonProperty("connection_id") String connectionId,
    @JsonProperty("name") String name,
    @JsonProperty("provider") String provider,
    @JsonProperty("provider_label") String providerLabel,
    @JsonProperty("grant_mode") String grantMode,
    @JsonProperty("scopes") List<String> scopes,
    @JsonProperty("user_delegated") boolean userDelegated,
    @JsonProperty("machine_grant_status") String machineGrantStatus,
    @JsonProperty("linked_users") Integer linkedUsers,
    Map<String, Object> raw
) implements RawPayload<AgentConnection> {

    public AgentConnection {
        scopes = Models.list(scopes);
        raw = Models.map(raw);
    }

    @Override
    public AgentConnection withRaw(Map<String, Object> value) {
        return new AgentConnection(connectionId, name, provider, providerLabel, grantMode, scopes, userDelegated,
            machineGrantStatus, linkedUsers, value);
    }
}
