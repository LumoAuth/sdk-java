package io.lumoauth;

import io.lumoauth.errors.LumoAuthApiException;
import io.lumoauth.errors.LumoAuthAuthenticationException;
import io.lumoauth.errors.LumoAuthPermissionDeniedException;
import io.lumoauth.support.FakeServer;
import io.lumoauth.support.FakeServer.Reply;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * OAuth endpoint errors map by their {@code error} code whatever the status ({@code body_code_map} of
 * the contract), so a caller's catch does not change when LumoAuth moves a status: {@code invalid_client}
 * is an authentication error (401, earlier 400), {@code unauthorized_client} and {@code access_denied}
 * permission errors (400, earlier 403).
 */
class OAuthErrorMappingTest {

    @Test
    void invalidClientIsAnAuthenticationErrorOnEveryStatus() {
        for (int status : new int[] {400, 401, 403}) {
            LumoAuthApiException e = LumoAuthApiException.of(status, "invalid_client", "Client authentication failed",
                Map.of("error", "invalid_client"), null);
            assertThat(e).as("status %s", status).isInstanceOf(LumoAuthAuthenticationException.class);
            assertThat(e.statusCode()).isEqualTo(status);
            assertThat(e.code()).isEqualTo("invalid_client");
        }
    }

    @Test
    void unauthorizedClientAndAccessDeniedArePermissionErrorsOnEveryStatus() {
        for (String code : new String[] {"unauthorized_client", "access_denied"}) {
            for (int status : new int[] {400, 401, 403}) {
                LumoAuthApiException e = LumoAuthApiException.of(status, code, "not allowed", Map.of("error", code), null);
                assertThat(e).as("%s on %s", code, status).isExactlyInstanceOf(LumoAuthPermissionDeniedException.class);
                assertThat(e.code()).isEqualTo(code);
                assertThat(e.statusCode()).isEqualTo(status);
            }
        }
        // Other 400 answers stay plain API errors.
        assertThat(LumoAuthApiException.of(400, "invalid_grant", "m", Map.of("error", "invalid_grant"), null))
            .isExactlyInstanceOf(LumoAuthApiException.class);
    }

    @Test
    void aRefusedClientAtTheTokenEndpointIsAnAuthenticationError() {
        try (FakeServer server = new FakeServer()) {
            // The 400 form that the server sent before fix-srvE: the same class.
            server.on("/orgs/acme/api/v1/oauth/token", Reply.json(400, Map.of("error", "invalid_client",
                "error_description", "Client authentication failed")));
            LumoAuth lumo = LumoAuth.builder().baseUrl(server.url()).orgId("acme").withoutCredential().build();
            assertThatThrownBy(() -> lumo.auth().clientCredentials("app", "wrong"))
                .isInstanceOf(LumoAuthAuthenticationException.class)
                .hasMessageContaining("Client authentication failed");
        }
    }
}
