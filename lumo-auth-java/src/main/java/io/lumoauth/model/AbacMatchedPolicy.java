package io.lumoauth.model;

import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * A policy that contributed to an ABAC decision. {@code effect} is "allow" or "deny".
 *
 * <p>Callers without the {@code policies.view} permission receive only {@code id} and {@code name}: for them
 * {@code effect} is null and {@code priority} is 0. The full policy is in the decision's {@code raw()}.
 *
 * @param id the policy's ID as text; the server sends a number, such as {@code 81}, which reads as {@code "81"}
 */
public record AbacMatchedPolicy(
    @JsonProperty("id") String id,
    @JsonProperty("name") String name,
    @JsonProperty("effect") String effect,
    @JsonProperty("priority") int priority
) {
}
