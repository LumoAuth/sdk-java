package io.lumoauth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.fasterxml.jackson.databind.JsonNode;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.internal.Json;
import io.lumoauth.support.ContractFiles;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

/** Runs every case of {@code sdk-contract/vectors/call-digest.json} through {@link CallDigest}. */
class CallDigestVectorTest {

    @TestFactory
    Stream<DynamicTest> everyCaseGivesTheCanonicalTextAndTheDigest() throws Exception {
        assumeTrue(ContractFiles.dir().isPresent(), "sdk-contract is not checked out");
        JsonNode cases = ContractFiles.load("vectors/call-digest.json").get("cases");
        assertThat(cases).hasSize(27);
        List<DynamicTest> tests = new ArrayList<>();
        for (JsonNode c : cases) {
            String name = c.get("name").asText();
            JsonNode text = c.get("arguments_json");
            tests.add(DynamicTest.dynamicTest(c.get("description").asText(), () -> {
                JsonNode tree = text == null || text.isNull() ? null : Json.mapper().readTree(text.asText());
                // The arguments as a JSON tree, as the parser gives them.
                assertThat(CallDigest.canonical(name, tree)).isEqualTo(c.get("canonical").asText());
                assertThat(CallDigest.of(name, tree)).isEqualTo(c.get("call_sha256").asText());
                // The same arguments as a plain Map of Java values.
                Map<String, Object> map = tree == null ? null : Json.mapper().convertValue(tree, LinkedHashMap.class);
                assertThat(CallDigest.canonical(name, map)).isEqualTo(c.get("canonical").asText());
                assertThat(CallDigest.of(name, map)).isEqualTo(c.get("call_sha256").asText());
            }));
        }
        return tests.stream();
    }

    @Test
    void aCallWithoutArgumentsUsesTheEmptyObject() {
        assertThat(CallDigest.of("ping", null)).isEqualTo(CallDigest.of("ping", Map.of()));
        assertThat(CallDigest.canonical("ping", null)).isEqualTo("{\"arguments\":{},\"name\":\"ping\"}");
        assertThat(CallDigest.isDigest(CallDigest.of("ping", null))).isTrue();
        assertThat(CallDigest.isDigest(CallDigest.of("ping", null).toUpperCase(java.util.Locale.ROOT))).isFalse();
        assertThat(CallDigest.isDigest(null)).isFalse();
    }

    @Test
    void theNameIsUsedExactlyAsGiven() {
        assertThat(CallDigest.of("Send_Email", Map.of())).isNotEqualTo(CallDigest.of("send_email", Map.of()));
        assertThat(CallDigest.of(" send_email", Map.of())).isNotEqualTo(CallDigest.of("send_email", Map.of()));
    }

    @Test
    void theOrderOfTheMembersDoesNotChangeTheDigest() {
        Map<String, Object> first = new LinkedHashMap<>();
        first.put("to", "cfo@example.com");
        first.put("subject", "Q4");
        Map<String, Object> second = new LinkedHashMap<>();
        second.put("subject", "Q4");
        second.put("to", "cfo@example.com");
        assertThat(CallDigest.of("send_email", first)).isEqualTo(CallDigest.of("send_email", second))
            .isEqualTo("508c30d8b2802807a0dd2a6b372b8ed7b57b62639e2da54827fffc388e1bfe1f");
    }

    @Test
    void aValueWithoutOneJsonFormIsRefused() {
        assertThatThrownBy(() -> CallDigest.of(null, Map.of())).isInstanceOf(LumoAuthValidationException.class);
        assertThatThrownBy(() -> CallDigest.of("t", "text")).isInstanceOf(LumoAuthValidationException.class);
        assertThatThrownBy(() -> CallDigest.of("t", List.of(1, 2))).isInstanceOf(LumoAuthValidationException.class);
        assertThatThrownBy(() -> CallDigest.of("t", 7)).isInstanceOf(LumoAuthValidationException.class);
        assertThatThrownBy(() -> CallDigest.of("t", Map.of("x", Double.NaN))).isInstanceOf(LumoAuthValidationException.class);
        assertThatThrownBy(() -> CallDigest.of("t", Map.of("x", Double.POSITIVE_INFINITY)))
            .isInstanceOf(LumoAuthValidationException.class);
        assertThatThrownBy(() -> CallDigest.of("t", Map.of("x", Float.NEGATIVE_INFINITY)))
            .isInstanceOf(LumoAuthValidationException.class);
        assertThatThrownBy(() -> CallDigest.of("t", Map.of("x", new Object()))).isInstanceOf(LumoAuthValidationException.class);
        assertThatThrownBy(() -> CallDigest.of("t", Map.of("x", "half \ud83d pair"))).isInstanceOf(LumoAuthValidationException.class);
        Map<Object, Object> numberKey = new HashMap<>();
        numberKey.put(1, "x");
        assertThatThrownBy(() -> CallDigest.of("t", numberKey)).isInstanceOf(LumoAuthValidationException.class);
        Map<String, Object> cycle = new HashMap<>();
        cycle.put("self", cycle);
        assertThatThrownBy(() -> CallDigest.of("t", cycle)).isInstanceOf(LumoAuthValidationException.class);
    }

    @Test
    void anErrorNeverShowsTheArguments() {
        Map<String, Object> arguments = new HashMap<>();
        arguments.put("password", "hunter2-do-not-print");
        arguments.put("bad", Double.NaN);
        assertThatThrownBy(() -> CallDigest.of("login", arguments))
            .isInstanceOf(LumoAuthValidationException.class)
            .satisfies(e -> assertThat(e.getMessage()).doesNotContain("hunter2"));
    }

    record Refund(String orderId, String amount) {
    }

    @Test
    void aRecordIsWrittenAsItsJsonObject() {
        assertThat(CallDigest.canonical("create_refund", new Refund("order_8841", "50.00")))
            .isEqualTo("{\"arguments\":{\"amount\":\"50.00\",\"orderId\":\"order_8841\"},\"name\":\"create_refund\"}");
    }
}
