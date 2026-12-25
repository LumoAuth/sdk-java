package io.lumoauth.internal;

import static org.assertj.core.api.Assertions.assertThat;

import java.math.BigDecimal;
import java.util.List;
import java.util.Map;
import java.util.Random;
import org.junit.jupiter.api.Test;

/**
 * The number form of the canonical JSON: the shortest decimal text that reads back as the same double,
 * written as ECMAScript writes a number. The same result is required on every Java version.
 */
class CanonicalJsonNumberTest {

    @Test
    void theShortestDigitsReadBackAsTheSameDouble() {
        Random random = new Random(20261224L);
        for (int i = 0; i < 50_000; i++) {
            double d = Double.longBitsToDouble(random.nextLong());
            if (Double.isNaN(d) || Double.isInfinite(d) || d == 0) {
                continue;
            }
            BigDecimal shortest = CanonicalJson.shortest(Math.abs(d));
            assertThat(shortest.doubleValue()).as("%s", d).isEqualTo(Math.abs(d));
            // No shorter text reads back as the same value.
            int digits = shortest.unscaledValue().abs().toString().replaceAll("0+$", "").length();
            if (digits > 1) {
                BigDecimal exact = new BigDecimal(Math.abs(d));
                for (java.math.RoundingMode mode : List.of(java.math.RoundingMode.DOWN, java.math.RoundingMode.UP)) {
                    BigDecimal shorter = exact.round(new java.math.MathContext(digits - 1, mode));
                    assertThat(shorter.doubleValue()).as("%s with %s digits", d, digits - 1).isNotEqualTo(Math.abs(d));
                }
            }
        }
    }

    @Test
    void theDigitsAgreeWithTheJdkOnAVersionThatWritesTheShortestForm() {
        // Double.toString gives the shortest digits since Java 19; before that it gave more for some values.
        org.junit.jupiter.api.Assumptions.assumeTrue(Runtime.version().feature() >= 19);
        Random random = new Random(8785L);
        for (int i = 0; i < 50_000; i++) {
            double d = Math.abs(Double.longBitsToDouble(random.nextLong()));
            if (Double.isNaN(d) || Double.isInfinite(d) || d == 0) {
                continue;
            }
            assertThat(CanonicalJson.shortest(d).compareTo(new BigDecimal(Double.toString(d)))).as("%s", d).isZero();
        }
    }

    @Test
    void numbersAreWrittenAsEcmaScriptWritesThem() {
        assertThat(CanonicalJson.of(Map.of("n", 1.0))).isEqualTo("{\"n\":1}");
        assertThat(CanonicalJson.of(Map.of("n", -0.0))).isEqualTo("{\"n\":0}");
        assertThat(CanonicalJson.of(Map.of("n", 1e21))).isEqualTo("{\"n\":1e+21}");
        assertThat(CanonicalJson.of(Map.of("n", 1e-7))).isEqualTo("{\"n\":1e-7}");
        assertThat(CanonicalJson.of(Map.of("n", 123456789012345680000.0))).isEqualTo("{\"n\":123456789012345680000}");
        assertThat(CanonicalJson.of(Map.of("n", 0.000001))).isEqualTo("{\"n\":0.000001}");
        assertThat(CanonicalJson.of(Map.of("n", 2e-3))).isEqualTo("{\"n\":0.002}");
        assertThat(CanonicalJson.of(Map.of("n", 5e-324))).isEqualTo("{\"n\":5e-324}");
        assertThat(CanonicalJson.of(Map.of("n", 1.7976931348623157e308))).isEqualTo("{\"n\":1.7976931348623157e+308}");
        assertThat(CanonicalJson.of(Map.of("n", 2.0E-3f))).isEqualTo("{\"n\":0.002}");
        assertThat(CanonicalJson.of(Map.of("n", 9007199254740993L))).isEqualTo("{\"n\":9007199254740992}");
        assertThat(CanonicalJson.of(Map.of("n", Long.MIN_VALUE))).isEqualTo("{\"n\":-9223372036854776000}");
        assertThat(CanonicalJson.of(Map.of("n", new BigDecimal("50.00")))).isEqualTo("{\"n\":50}");
    }
}
