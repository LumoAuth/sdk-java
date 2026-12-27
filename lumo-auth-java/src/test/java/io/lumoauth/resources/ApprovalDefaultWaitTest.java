package io.lumoauth.resources;

import org.junit.jupiter.api.Test;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;

/** The wait lasts longer than the request stays open, so an answer in the last second is read. */
class ApprovalDefaultWaitTest {

    @Test
    void theDefaultWaitOutlastsTheRequest() {
        assertThat(ApprovalsResource.defaultWait(null).timeout()).isEqualTo(Duration.ofSeconds(125));
        assertThat(ApprovalsResource.defaultWait(300).timeout()).isEqualTo(Duration.ofSeconds(305));
        // LumoAuth raises a value below 60 to 60.
        assertThat(ApprovalsResource.defaultWait(30).timeout()).isEqualTo(Duration.ofSeconds(65));
    }
}
