package io.lumoauth.model;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.List;

/**
 * The result of an approved agent enrollment. LumoAuth delivers it once. It holds public values
 * only: the agent's credential is the private key that stays on the machine.
 *
 * @param agentId               the agent's id
 * @param clientId              the client id that the agent sends to the token endpoint (the agent's id)
 * @param issuer                the issuer of the organization: the audience of the agent's client assertions
 * @param tokenEndpoint         the token endpoint
 * @param keyId                 the {@code kid} of the registered key
 * @param capabilities          the capabilities that the approver granted
 * @param canActOnBehalfOfUsers whether the approver allowed delegation
 * @param ownerUserId           the person who approved
 * @param agentUrl              the agent's page in the portal
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record AgentEnrollment(
    @JsonProperty("agent_id") String agentId,
    @JsonProperty("client_id") String clientId,
    @JsonProperty("issuer") String issuer,
    @JsonProperty("token_endpoint") String tokenEndpoint,
    @JsonProperty("key_id") String keyId,
    @JsonProperty("capabilities") List<String> capabilities,
    @JsonProperty("can_act_on_behalf_of_users") boolean canActOnBehalfOfUsers,
    @JsonProperty("owner_user_id") String ownerUserId,
    @JsonProperty("agent_url") String agentUrl
) {

    public AgentEnrollment {
        capabilities = Models.list(capabilities);
    }
}
