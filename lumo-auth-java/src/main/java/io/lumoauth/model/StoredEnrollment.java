package io.lumoauth.model;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.List;

/**
 * The JSON file of a stored agent enrollment ({@code <profile>.json}). It holds public values only:
 * the private key is in the key file beside it. The members {@code capabilities},
 * {@code canActOnBehalfOfUsers}, {@code ownerUserId} and {@code agentUrl} say what the approver
 * granted at that time. They are for display; {@code agent.getCapabilities()} reads the present ones.
 *
 * @param version               the version of the file format; this SDK reads version 1
 * @param baseUrl               the LumoAuth URL, without a trailing slash
 * @param orgId                 the organization; null with a custom domain
 * @param customDomain          the custom domain; null without one
 * @param profile               the profile name
 * @param agentId               the agent's id: its client id at the token endpoint
 * @param clientId              the same value as {@code agentId}
 * @param issuer                the issuer of the organization: the audience of the agent's client assertions
 * @param tokenEndpoint         the token endpoint that the enrollment answer named
 * @param keyId                 the {@code kid} of the registered key: the RFC 7638 thumbprint
 * @param keyAlg                the algorithm of the key, {@code ES256}
 * @param keyFile               the name of the key file in the same directory
 * @param capabilities          the capabilities that the approver granted
 * @param canActOnBehalfOfUsers whether the approver allowed delegation
 * @param ownerUserId           the person who approved
 * @param agentUrl              the agent's page in the portal
 * @param enrolledAt            when the enrollment was stored, as an ISO 8601 time
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record StoredEnrollment(
    @JsonProperty("version") int version,
    @JsonProperty("base_url") String baseUrl,
    @JsonProperty("org_id") String orgId,
    @JsonProperty("custom_domain") String customDomain,
    @JsonProperty("profile") String profile,
    @JsonProperty("agent_id") String agentId,
    @JsonProperty("client_id") String clientId,
    @JsonProperty("issuer") String issuer,
    @JsonProperty("token_endpoint") String tokenEndpoint,
    @JsonProperty("key_id") String keyId,
    @JsonProperty("key_alg") String keyAlg,
    @JsonProperty("key_file") String keyFile,
    @JsonProperty("capabilities") List<String> capabilities,
    @JsonProperty("can_act_on_behalf_of_users") boolean canActOnBehalfOfUsers,
    @JsonProperty("owner_user_id") String ownerUserId,
    @JsonProperty("agent_url") String agentUrl,
    @JsonProperty("enrolled_at") String enrolledAt
) {

    /** The version of the file format that this SDK reads and writes. */
    public static final int VERSION = 1;

    public StoredEnrollment {
        capabilities = Models.list(capabilities);
    }
}
