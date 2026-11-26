package io.lumoauth.model;

import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.Map;

/** The response to registering an agent. */
public record AgentRegistration(
    @JsonProperty("agent_id") String agentId,
    @JsonProperty("client_id") String clientId,
    @JsonProperty("name") String name,
    @JsonProperty("status") String status,
    @JsonProperty("workload_identity") String workloadIdentity,
    Map<String, Object> raw
) implements RawPayload<AgentRegistration> {

    public AgentRegistration {
        raw = Models.map(raw);
    }

    @Override
    public AgentRegistration withRaw(Map<String, Object> newRaw) {
        return new AgentRegistration(agentId, clientId, name, status, workloadIdentity, newRaw);
    }

    /**
     * The typed fields and the member names of the raw answer. The raw values are never printed:
     * a registration answer can carry a secret that LumoAuth shows once.
     */
    @Override
    public String toString() {
        return "AgentRegistration[agentId=" + agentId + ", clientId=" + clientId + ", name=" + name + ", status=" + status
            + ", workloadIdentity=" + workloadIdentity + ", raw=" + Models.names(raw) + "]";
    }
}
