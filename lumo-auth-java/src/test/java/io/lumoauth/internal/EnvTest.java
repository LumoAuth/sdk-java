package io.lumoauth.internal;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.fasterxml.jackson.databind.JsonNode;
import io.lumoauth.LumoAgent;
import io.lumoauth.LumoAuth;
import io.lumoauth.support.ContractFiles;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/** The environment names of the SDK, against {@code sdk-contract/env.json}. */
class EnvTest {

    @AfterEach
    void restore() {
        Env.readFrom(null);
    }

    private static void environment(Map<String, String> values) {
        Env.readFrom(values::get);
    }

    @Test
    void theStandardNameWinsAndAnEarlierNameIsReadOnlyWithoutIt() {
        environment(Map.of("LUMOAUTH_AGENT_CLIENT_ID", "standard", "AGENT_CLIENT_ID", "earlier"));
        assertThat(Env.get(Env.AGENT_CLIENT_ID)).isEqualTo("standard");

        environment(Map.of("AGENT_CLIENT_ID", "earlier"));
        assertThat(Env.get(Env.AGENT_CLIENT_ID)).isEqualTo("earlier");

        // An empty standard name counts as unset.
        environment(Map.of("LUMOAUTH_AGENT_CLIENT_ID", "", "AGENT_CLIENT_ID", "earlier"));
        assertThat(Env.get(Env.AGENT_CLIENT_ID)).isEqualTo("earlier");

        // A retired name and a generic name are never read as a credential.
        environment(Map.of("LUMOAUTH_SECRET_KEY", "retired", "APP_PRIVATE_KEY", "generic", "SESSION_SECRET", "generic"));
        assertThat(Env.get(Env.CLIENT_SECRET)).isNull();
        assertThat(Env.get(Env.API_KEY)).isNull();
        environment(Map.of("LUMO_CLIENT_SECRET", "earlier", "LUMOAUTH_SECRET_KEY", "retired"));
        assertThat(Env.get(Env.CLIENT_SECRET)).isEqualTo("earlier");

        environment(Map.of());
        assertThat(Env.get(Env.AGENT_CLIENT_ID)).isNull();
        assertThat(Env.get(Env.URL)).isNull();
    }

    @Test
    void twoDifferentValuesGiveOneWarningWithoutTheValues() {
        List<java.util.logging.LogRecord> records = new ArrayList<>();
        java.util.logging.Handler handler = new java.util.logging.Handler() {
            @Override
            public void publish(java.util.logging.LogRecord record) {
                records.add(record);
            }

            @Override
            public void flush() {
            }

            @Override
            public void close() {
            }
        };
        java.util.logging.Logger logger = java.util.logging.Logger.getLogger("io.lumoauth.env");
        logger.addHandler(handler);
        try {
            environment(Map.of("LUMOAUTH_AGENT_CLIENT_SECRET", "same-value", "AGENT_CLIENT_SECRET", "same-value"));
            Env.get(Env.AGENT_CLIENT_SECRET);
            assertThat(records).isEmpty();
            environment(Map.of("LUMOAUTH_AGENT_CLIENT_SECRET", "new-value", "AGENT_CLIENT_SECRET", "old-value"));
            assertThat(Env.get(Env.AGENT_CLIENT_SECRET)).isEqualTo("new-value");
            Env.get(Env.AGENT_CLIENT_SECRET);
        } finally {
            logger.removeHandler(handler);
        }
        assertThat(records).hasSize(1);
        assertThat(records.get(0).getLevel()).isEqualTo(java.util.logging.Level.WARNING);
        assertThat(records.get(0).getMessage()).isEqualTo("LUMOAUTH_AGENT_CLIENT_SECRET and AGENT_CLIENT_SECRET are both set, "
            + "with different values. LUMOAUTH_AGENT_CLIENT_SECRET is used: remove AGENT_CLIENT_SECRET.");
    }

    @Test
    void theClientsReadTheStandardNamesFirst() {
        Map<String, String> values = new HashMap<>();
        values.put("LUMOAUTH_URL", "https://lumo.test");
        values.put("LUMO_ORG_ID", "earlier-org");
        values.put("AGENT_CLIENT_ID", "agt_earlier");
        values.put("AGENT_CLIENT_SECRET", "earlier-secret");
        environment(values);
        LumoAgent earlier = LumoAgent.fromEnvironment();
        assertThat(earlier.clientId()).isEqualTo("agt_earlier");
        assertThat(earlier.clientSecret()).isEqualTo("earlier-secret");
        assertThat(earlier.orgId()).isEqualTo("earlier-org");

        values.put("LUMOAUTH_ORG_ID", "acme");
        values.put("LUMOAUTH_AGENT_CLIENT_ID", "agt_standard");
        values.put("LUMOAUTH_AGENT_CLIENT_SECRET", "standard-secret");
        LumoAgent standard = LumoAgent.fromEnvironment();
        assertThat(standard.clientId()).isEqualTo("agt_standard");
        assertThat(standard.clientSecret()).isEqualTo("standard-secret");
        assertThat(standard.orgId()).isEqualTo("acme");
        assertThat(standard.baseUrl()).isEqualTo("https://lumo.test");

        // An option in code wins over the environment.
        assertThat(LumoAgent.builder().clientId("agt_code").clientSecret("code-secret").build().clientId()).isEqualTo("agt_code");

        values.put("LUMOAUTH_API_KEY", "lmk_1");
        values.put("LUMO_CLIENT_ID", "app_earlier");
        values.put("LUMO_CLIENT_SECRET", "app-secret");
        LumoAuth lumo = LumoAuth.fromEnvironment();
        assertThat(lumo.baseUrl()).isEqualTo("https://lumo.test");
        assertThat(lumo.issuer()).isEqualTo("https://lumo.test/orgs/acme/api/v1");
    }

    @Test
    void aSwitchIsOnOnlyForOneOrTrue() {
        for (String on : List.of("1", "true", "TRUE", "True", " true ")) {
            environment(Map.of("LUMOAUTH_REPORT_USAGE", on));
            assertThat(Env.isOn(Env.REPORT_USAGE)).as(on).isTrue();
        }
        for (String off : List.of("", "0", "false", "no", "yes", "on", "2")) {
            environment(Map.of("LUMOAUTH_REPORT_USAGE", off));
            assertThat(Env.isOn(Env.REPORT_USAGE)).as(off).isFalse();
        }
        environment(Map.of());
        assertThat(Env.isOn(Env.REPORT_USAGE)).isFalse();
    }

    @Test
    void theNamesAndTheirEarlierNamesAreThoseOfTheContract() throws Exception {
        assumeTrue(ContractFiles.dir().isPresent(), "sdk-contract is not checked out");
        Set<String> read = new TreeSet<>();
        for (Field field : Env.class.getDeclaredFields()) {
            if (Modifier.isPublic(field.getModifiers()) && field.getType() == String.class) {
                read.add((String) field.get(null));
            }
        }
        Set<String> contract = new TreeSet<>();
        for (JsonNode entry : ContractFiles.load("env.json").get("names")) {
            String name = entry.get("name").asText();
            boolean forJava = false;
            for (JsonNode sdk : entry.get("read_by")) {
                forJava |= sdk.asText().equals("java");
            }
            // The contract lists, for each name, the SDKs that read it: this SDK reads exactly its own names.
            if (!forJava) {
                assertThat(read).as(name).doesNotContain(name);
                continue;
            }
            contract.add(name);
            List<String> earlier = new ArrayList<>();
            entry.get("legacy").forEach(legacy -> earlier.add(legacy.asText()));
            assertThat(Env.earlierNames(name)).as(name).isEqualTo(earlier);
            assertThat(name).startsWith("LUMOAUTH_");
        }
        assertThat(read).isEqualTo(contract);
    }
}
