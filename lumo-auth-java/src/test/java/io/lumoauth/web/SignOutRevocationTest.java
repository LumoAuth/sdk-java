package io.lumoauth.web;

import io.lumoauth.LumoAuth;
import io.lumoauth.model.ClientAuthentication;
import io.lumoauth.model.TokenResponse;
import io.lumoauth.support.FakeServer;
import io.lumoauth.support.FakeServer.Reply;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import static org.assertj.core.api.Assertions.assertThat;

class SignOutRevocationTest {

    private final FakeServer server = new FakeServer();
    private final LumoAuth lumo = LumoAuth.builder().baseUrl(server.url()).orgId("acme").apiKey(null).withoutCredential().build();
    private final AuthorizationCodeFlow.SignedIn session = new AuthorizationCodeFlow.SignedIn(null,
        new TokenResponse("A", "REFRESH", null, "Bearer", 60, null, null, null), null);

    @AfterEach
    void stop() {
        server.close();
    }

    @Test
    void theFlowsClientAuthenticationSignsTheRevocation() {
        server.on("/orgs/acme/api/v1/oauth/revoke", Reply.empty(200));
        AuthorizationCodeFlow.builder(lumo, "cid", "https://app/cb")
            .clientAuthentication(ClientAuthentication.privateKeyJwt("cid", () -> "ASSERTION")).build().revoke(session);
        assertThat(server.only().form()).isEqualTo(Map.of("token", "REFRESH", "token_type_hint", "refresh_token", "client_id", "cid",
            "client_assertion", "ASSERTION", "client_assertion_type", ClientAuthentication.ASSERTION_TYPE_JWT_BEARER));
        AuthorizationCodeFlow.builder(lumo, "cid", "https://app/cb").clientSecret("sec").build().revoke(session);
        assertThat(server.last().form()).containsEntry("client_id", "cid").containsEntry("client_secret", "sec");
    }

    @Test
    void aFailedRevocationIsLoggedAndNotThrown() {
        server.on("/orgs/acme/api/v1/oauth/revoke", Reply.json(401, Map.of("error", "invalid_client")));
        List<LogRecord> records = new ArrayList<>();
        Handler handler = new Handler() {
            @Override
            public void publish(LogRecord record) {
                records.add(record);
            }

            @Override
            public void flush() {
            }

            @Override
            public void close() {
            }
        };
        Logger logger = Logger.getLogger("io.lumoauth.web");
        logger.addHandler(handler);
        try {
            AuthorizationCodeFlow.builder(lumo, "cid", "https://app/cb").clientSecret("sec").build().revoke(session);
        } finally {
            logger.removeHandler(handler);
        }
        assertThat(records).hasSize(1);
        assertThat(records.get(0).getLevel()).isEqualTo(Level.WARNING);
        assertThat(records.get(0).getMessage()).contains("could not revoke").doesNotContain("REFRESH");
    }
}
