package io.lumoauth;

import io.lumoauth.errors.LumoAuthConfigException;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.internal.Env;
import io.lumoauth.model.CheckOptions;
import io.lumoauth.support.FakeServer;
import io.lumoauth.support.FakeServer.Reply;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** An empty user, agent, token or key is an error. It never falls back to the application's own identity. */
class EmptyIdentityTest {

    private final FakeServer server = new FakeServer();
    private final LumoAuth lumo = LumoAuth.builder().baseUrl(server.url()).orgId("acme").apiKey("lmk_key").build();

    @AfterEach
    void stop() {
        server.close();
        Env.readFrom(null);
    }

    @Test
    void aCheckForAnEmptySubjectIsRefused() {
        server.on("/api/v1/authz/check", Reply.json(Map.of("allowed", true)));
        for (String id : new String[] {null, "", " ", "\t"}) {
            assertThatThrownBy(() -> lumo.permissions().check("p", CheckOptions.forUser(id))).isInstanceOf(LumoAuthValidationException.class);
            assertThatThrownBy(() -> CheckOptions.forAgent(id)).isInstanceOf(LumoAuthValidationException.class);
            assertThatThrownBy(() -> CheckOptions.NONE.user(id)).isInstanceOf(LumoAuthValidationException.class);
            assertThatThrownBy(() -> CheckOptions.NONE.agent(id)).isInstanceOf(LumoAuthValidationException.class);
            assertThatThrownBy(() -> new CheckOptions(Map.of(), id)).isInstanceOf(LumoAuthValidationException.class);
        }
        assertThatThrownBy(() -> new CheckOptions(null, "", null)).isInstanceOf(LumoAuthValidationException.class);
        assertThatThrownBy(() -> new CheckOptions(null, null, " ")).isInstanceOf(LumoAuthValidationException.class);
        assertThat(server.requests()).isEmpty();
        // Left out: the check is about the caller, as before.
        assertThat(lumo.permissions().check("p", CheckOptions.withContext(Map.of("ip", "::1")))).isTrue();
        assertThat(server.only().json()).doesNotContainKey("subject");
    }

    @Test
    void userinfoForAnEmptyTokenIsRefused() {
        server.on("/orgs/acme/api/v1/oauth/userinfo", Reply.json(Map.of("sub", "service")));
        for (String token : new String[] {null, "", " "}) {
            assertThatThrownBy(() -> lumo.auth().userinfo(token)).isInstanceOf(LumoAuthValidationException.class);
        }
        assertThat(server.requests()).isEmpty();
        assertThat(lumo.auth().userinfo().sub()).isEqualTo("service");
    }

    @Test
    void anEmptyCredentialIsAnErrorAndNotTheEnvironments() {
        Env.readFrom(name -> switch (name) {
            case "LUMOAUTH_API_KEY" -> "lmk_environment";
            case "LUMOAUTH_AGENT_API_KEY" -> "agk_environment";
            default -> null;
        });
        for (String value : new String[] {"", "  "}) {
            assertThatThrownBy(() -> LumoAuth.builder().apiKey(value)).isInstanceOf(LumoAuthConfigException.class);
            assertThatThrownBy(() -> LumoAuth.builder().accessToken(value).build()).isInstanceOf(LumoAuthConfigException.class);
            assertThatThrownBy(() -> TokenProvider.fixed(value)).isInstanceOf(LumoAuthConfigException.class);
            assertThatThrownBy(() -> LumoAgent.builder().baseUrl(server.url()).orgId("acme").apiKey(value).build())
                .isInstanceOf(LumoAuthConfigException.class).hasMessageContaining("empty");
            assertThatThrownBy(() -> new JitContext(source(), value)).isInstanceOf(LumoAuthConfigException.class);
        }
        assertThatThrownBy(() -> LumoAuth.builder().accessToken(null).build()).isInstanceOf(LumoAuthConfigException.class);
        // Null for a key means "not given": the environment's key for an agent, no key for the general client.
        assertThat(LumoAgent.builder().baseUrl(server.url()).orgId("acme").apiKey(null).build().usesApiKey()).isTrue();
        assertThat(LumoAuth.builder().apiKey(null).withoutCredential().build().transport().apiKey()).isEmpty();
    }

    @Test
    void aBlankTokenOfAProviderFailsAndNullUsesTheApiKey() {
        server.on("/api/v1/authz/check", Reply.json(Map.of("allowed", true)));
        String[] token = new String[1];
        LumoAuth provided = LumoAuth.builder().baseUrl(server.url()).orgId("acme").apiKey("lmk_key").tokenProvider(() -> token[0]).build();
        for (String blank : new String[] {"", " ", "\n"}) {
            token[0] = blank;
            assertThatThrownBy(() -> provided.permissions().check("p")).isInstanceOf(LumoAuthConfigException.class)
                .hasMessageContaining("token provider");
        }
        assertThat(server.requests()).isEmpty();
        token[0] = null;
        assertThat(provided.permissions().check("p")).isTrue();
        assertThat(server.only().header("X-API-Key")).isEqualTo("lmk_key");
        assertThat(server.only().header("Authorization")).isNull();
    }

    private TokenSource source() {
        return new TokenSource() {
            public String baseUrl() { return server.url(); }
            public String orgId() { return "acme"; }
            public String accessToken() { return "AGENT"; }
        };
    }
}
