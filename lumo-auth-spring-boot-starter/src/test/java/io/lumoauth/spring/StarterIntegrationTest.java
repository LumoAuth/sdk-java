package io.lumoauth.spring;

import io.lumoauth.spring.app.DemoApplication;
import io.lumoauth.spring.support.FakeServer;
import io.lumoauth.spring.support.FakeServer.Reply;
import io.lumoauth.spring.support.TestIssuer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * The starter end to end: properties alone produce an app where unauthenticated
 * browser requests are sent to the LumoAuth login, access tokens for the app's
 * audience are verified in the app, and {@link RequirePermission} enforces RBAC server-side.
 */
@SpringBootTest(classes = DemoApplication.class, properties = {
    "lumoauth.org-id=acme",
    "lumoauth.api-key=test-key",
    "lumoauth.login.client-id=web-client",
    "lumoauth.login.client-secret=web-secret",
    "lumoauth.audience=" + StarterIntegrationTest.AUDIENCE,
})
@AutoConfigureMockMvc
class StarterIntegrationTest {

    static final String AUDIENCE = "https://api.acme.test";
    static final FakeServer SERVER = new FakeServer();
    static final TestIssuer ISSUER = TestIssuer.platform(SERVER, "acme");

    @DynamicPropertySource
    static void lumoUrl(DynamicPropertyRegistry registry) {
        registry.add("lumoauth.url", SERVER::url);
    }

    @AfterAll
    static void stop() {
        SERVER.close();
    }

    @Autowired
    MockMvc mvc;

    @Test
    void publicPagesArePermitted() throws Exception {
        mvc.perform(get("/")).andExpect(status().isOk()).andExpect(content().string("home"));
    }

    @Test
    void browsersAreSentToLumoAuthLogin() throws Exception {
        mvc.perform(get("/api/me").accept("text/html"))
            .andExpect(status().is3xxRedirection())
            .andExpect(redirectedUrl("/oauth2/authorization/lumoauth"));
    }

    @Test
    void accessTokensForThisApiAreVerifiedInTheApplication() throws Exception {
        String good = ISSUER.token(AUDIENCE, "ada", "documents:read");
        mvc.perform(get("/api/me").header("Authorization", "Bearer " + good))
            .andExpect(status().isOk()).andExpect(content().string("hello ada"));
        // A token that LumoAuth signed for its own API, or for another API, is refused: the audience decides.
        for (String other : List.of(ISSUER.token(ISSUER.issuer, "ada", "documents:read"),
            ISSUER.token("https://billing.acme.test", "ada", "documents:read"), "BAD")) {
            mvc.perform(get("/api/me").header("Authorization", "Bearer " + other))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string("WWW-Authenticate", "Bearer error=\"invalid_token\""));
        }
        assertThat(SERVER.requests()).extracting(FakeServer.Recorded::path).noneMatch(path -> path.contains("userinfo"));
    }

    @Test
    void aPostWithATokenNeedsNoCsrfTokenAndCreatesNoSession() throws Exception {
        String good = ISSUER.token(AUDIENCE, "ada", "documents:read");
        mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post("/api/me")
                .header("Authorization", "Bearer " + good))
            .andExpect(status().isMethodNotAllowed())
            .andExpect(request -> assertThat(request.getRequest().getSession(false)).isNull());
        // Without a token the CSRF check of the browser sign-in still applies.
        mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post("/api/me"))
            .andExpect(status().isForbidden());
    }

    @Test
    void requirePermissionIsEnforced() throws Exception {
        // The token is for this API, so the check runs with the application's API key and names the caller.
        SERVER.on("/api/v1/authz/check", req -> Reply.json(Map.of("allowed", "test-key".equals(req.header("X-API-Key"))
            && Map.of("type", "user", "id", "editor-id").equals(req.json().get("subject")))));
        mvc.perform(get("/api/documents/1/edit").header("Authorization", "Bearer " + ISSUER.token(AUDIENCE, "editor-id", "documents:write")))
            .andExpect(status().isOk()).andExpect(content().string("edited 1"));
        mvc.perform(get("/api/documents/1/edit").header("Authorization", "Bearer " + ISSUER.token(AUDIENCE, "viewer-id", "documents:read")))
            .andExpect(status().isForbidden())
            .andExpect(header().string("WWW-Authenticate", "Bearer error=\"insufficient_scope\""));
    }

    @Test
    void aRefusedCheckGetsTheStatusOfThePartyAtFault() throws Exception {
        // A token that also names LumoAuth's own API: the check runs under the caller's token. LumoAuth
        // refuses that token for the check, so the answer is 401 with a Bearer challenge.
        String both = ISSUER.token(List.of(AUDIENCE, ISSUER.issuer), "ada", "documents:read");
        SERVER.on("/api/v1/authz/check", Reply.json(401, Map.of("error", "invalid_token", "error_description", "The token is not valid here")));
        mvc.perform(get("/api/documents/1/edit").header("Authorization", "Bearer " + both))
            .andExpect(status().isUnauthorized())
            .andExpect(header().string("WWW-Authenticate", org.hamcrest.Matchers.startsWith("Bearer")));
        // LumoAuth refuses the check itself (a missing scope or permission): denied, 403.
        SERVER.on("/api/v1/authz/check", Reply.json(403, Map.of("error", "forbidden", "message", "Insufficient scope")));
        mvc.perform(get("/api/documents/1/edit").header("Authorization", "Bearer " + both)).andExpect(status().isForbidden());
        // LumoAuth refuses the application's API key. The caller is not at fault: 502, never 401, 403 or 500,
        // and nothing of LumoAuth's answer is in the answer to the caller.
        SERVER.on("/api/v1/authz/check", Reply.json(401, Map.of("error", "invalid_api_key", "message", "words of LumoAuth")));
        mvc.perform(get("/api/documents/1/edit").header("Authorization", "Bearer " + ISSUER.token(AUDIENCE, "ada", "documents:read")))
            .andExpect(status().isBadGateway())
            .andExpect(header().string("Cache-Control", "no-store"))
            .andExpect(header().doesNotExist("WWW-Authenticate"))
            .andExpect(content().json("{\"error\":\"server_error\"}", org.springframework.test.json.JsonCompareMode.STRICT));
        // LumoAuth cannot answer: 503 with LumoAuth's Retry-After, and the guarded method does not run.
        SERVER.on("/api/v1/authz/check", Reply.json(429, Map.of("error", "rate_limited", "message", "words of LumoAuth"))
            .header("Retry-After", "7"));
        mvc.perform(get("/api/documents/1/edit").header("Authorization", "Bearer " + ISSUER.token(AUDIENCE, "ada", "documents:read")))
            .andExpect(status().isServiceUnavailable())
            .andExpect(header().string("Retry-After", "7"))
            .andExpect(header().string("Cache-Control", "no-store"))
            .andExpect(content().json("{\"error\":\"temporarily_unavailable\"}", org.springframework.test.json.JsonCompareMode.STRICT));
    }
}
