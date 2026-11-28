package io.lumoauth.model;

import com.fasterxml.jackson.annotation.JsonProperty;

import java.time.Instant;
import java.util.Map;
import java.util.Optional;

/**
 * An attribute the organization has defined, or a built-in one that LumoAuth provides.
 *
 * @param id            the definition's ID as text; the server sends a number, such as {@code 7}, which reads as {@code "7"}
 * @param attributeType user | resource | environment
 * @param dataType      string | number | boolean | array | date
 * @param active        always false: LumoAuth does not send {@code isActive} for attribute definitions
 * @param defaultValue  the value that the attribute has when none is stored; null when there is none
 * @param required      whether a value is required
 * @param system        whether LumoAuth manages the definition
 * @param builtIn       true for a definition that LumoAuth provides to every organization: it can be read, but not
 *                      changed or deleted
 * @param createdAt     when the definition was created (ISO 8601)
 * @param updatedAt     when the definition was last changed (ISO 8601); null when never
 */
public record AbacAttributeDefinition(
    @JsonProperty("id") String id,
    @JsonProperty("name") String name,
    @JsonProperty("slug") String slug,
    @JsonProperty("description") String description,
    @JsonProperty("attributeType") String attributeType,
    @JsonProperty("dataType") String dataType,
    @JsonProperty("validationRules") Map<String, Object> validationRules,
    @JsonProperty("isActive") boolean active,
    @JsonProperty("defaultValue") Object defaultValue,
    @JsonProperty("isRequired") boolean required,
    @JsonProperty("isSystem") boolean system,
    @JsonProperty("builtIn") boolean builtIn,
    @JsonProperty("createdAt") String createdAt,
    @JsonProperty("updatedAt") String updatedAt
) {
    public AbacAttributeDefinition {
        validationRules = Models.map(validationRules);
    }

    /** The definition as the SDK modelled it before it read every field that the server sends. */
    public AbacAttributeDefinition(String id, String name, String slug, String description, String attributeType,
                                   String dataType, Map<String, Object> validationRules, boolean active) {
        this(id, name, slug, description, attributeType, dataType, validationRules, active, null, false, false, false,
            null, null);
    }

    /**
     * Always false: LumoAuth does not send {@code isActive} for attribute definitions.
     *
     * @deprecated every definition that LumoAuth lists can be used; there is no active flag.
     */
    @Deprecated
    @Override
    public boolean active() {
        return active;
    }

    /** {@link #createdAt()} as an instant, when it parses. */
    public Optional<Instant> createdAtInstant() {
        return Models.parseInstant(createdAt);
    }

    /** {@link #updatedAt()} as an instant, when it is set and parses. */
    public Optional<Instant> updatedAtInstant() {
        return Models.parseInstant(updatedAt);
    }
}
