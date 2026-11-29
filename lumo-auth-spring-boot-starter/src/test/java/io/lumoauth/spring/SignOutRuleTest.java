package io.lumoauth.spring;

import io.lumoauth.spring.app.DemoApplication;
import io.lumoauth.spring.support.FakeServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.time.Instant;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * The starter's sign-out against the shared "sign-out rule for app routes": GET never signs out without
 * a confirmation (Spring Security shows a page with a POST form), the page is not cached, a POST needs
 * Spring Security's CSRF token (so a cross-site POST is refused), and the POST that the page sends ends
 * the LumoAuth session too, with {@code id_token_hint}.
 */
@SpringBootTest(classes = DemoApplication.class, properties = {
    "lumoauth.org-id=acme",
    "lumoauth.api-key=test-key",
    "lumoauth.login.client-id=web-client",
    "lumoauth.login.client-secret=web-secret",
})
@AutoConfigureMockMvc
class SignOutRuleTest {

    static final FakeServer SERVER = new FakeServer();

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

    private static MockHttpSession signedIn() {
        OidcIdToken idToken = new OidcIdToken("ID-TOKEN", Instant.now(), Instant.now().plusSeconds(300), Map.of("sub", "u1"));
        DefaultOidcUser user = new DefaultOidcUser(AuthorityUtils.createAuthorityList("OIDC_USER"), idToken);
        SecurityContext context = new SecurityContextImpl(new OAuth2AuthenticationToken(user, user.getAuthorities(), "lumoauth"));
        MockHttpSession session = new MockHttpSession();
        session.setAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY, context);
        return session;
    }

    private static boolean stillSignedIn(MockHttpSession session) {
        return !session.isInvalid() && session.getAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY) != null;
    }

    @Test
    void aGetNeverSignsOutAndShowsAConfirmationPageThatIsNotCached() throws Exception {
        for (String site : new String[] {"same-origin", "none", "cross-site", "same-site", null}) {
            MockHttpSession session = signedIn();
            var request = get("/logout").session(session).accept("text/html");
            if (site != null) {
                request.header("Sec-Fetch-Site", site);
            }
            MvcResult result = mvc.perform(request).andExpect(status().isOk()).andReturn();
            String page = result.getResponse().getContentAsString();
            assertThat(page).as("Sec-Fetch-Site %s", site).contains("<form", "method=\"post\"", "action=\"/logout\"", "name=\"_csrf\"");
            assertThat(result.getResponse().getRedirectedUrl()).isNull();
            assertThat(result.getResponse().getHeader("Cache-Control")).contains("no-store");
            // A CSP form-action would make Chromium block the redirect to LumoAuth's end-session endpoint
            // after the POST (form-action is checked on every redirect of a form submission).
            String csp = String.valueOf(result.getResponse().getHeader("Content-Security-Policy"))
                + String.valueOf(result.getResponse().getHeader("Content-Security-Policy-Report-Only"));
            assertThat(csp).doesNotContain("form-action");
            assertThat(stillSignedIn(session)).as("no state change for %s", site).isTrue();
        }
    }

    @Test
    void aPostWithoutTheCsrfTokenIsRefusedAlsoFromAnotherSite() throws Exception {
        MockHttpSession session = signedIn();
        mvc.perform(post("/logout").session(session).header("Origin", "https://evil.example").header("Sec-Fetch-Site", "cross-site"))
            .andExpect(status().isForbidden());
        mvc.perform(post("/logout").session(session).header("Sec-Fetch-Site", "same-origin")).andExpect(status().isForbidden());
        assertThat(stillSignedIn(session)).isTrue();
    }

    @Test
    void thePostOfTheConfirmationPageSignsOutAndEndsTheLumoAuthSession() throws Exception {
        MockHttpSession session = signedIn();
        String page = mvc.perform(get("/logout").session(session).accept("text/html")).andReturn().getResponse().getContentAsString();
        Matcher token = Pattern.compile("name=\"_csrf\"[^>]*value=\"([^\"]+)\"|value=\"([^\"]+)\"[^>]*name=\"_csrf\"").matcher(page);
        assertThat(token.find()).isTrue();
        String csrf = token.group(1) != null ? token.group(1) : token.group(2);
        MvcResult result = mvc.perform(post("/logout").session(session).param("_csrf", csrf)
                .header("Origin", "http://localhost").header("Sec-Fetch-Site", "same-origin"))
            .andExpect(status().is3xxRedirection()).andReturn();
        assertThat(result.getResponse().getRedirectedUrl())
            .startsWith(SERVER.url() + "/orgs/acme/api/v1/oauth/logout?id_token_hint=ID-TOKEN");
        assertThat(String.valueOf(result.getResponse().getHeader("Content-Security-Policy"))).doesNotContain("form-action");
        assertThat(stillSignedIn(session)).isFalse();
    }

    @Test
    void theTokenNotTheOriginDecidesSoAnOriginOfNullStillSignsOut() throws Exception {
        // Chromium sends "Origin: null" on a form POST from a page with Referrer-Policy: no-referrer. The
        // starter protects the POST with Spring Security's CSRF token, which such a POST still carries.
        MockHttpSession session = signedIn();
        MvcResult page = mvc.perform(get("/logout").session(session).accept("text/html")).andReturn();
        assertThat(page.getResponse().getHeader("Referrer-Policy")).isNull();
        Matcher token = Pattern.compile("name=\"_csrf\"[^>]*value=\"([^\"]+)\"|value=\"([^\"]+)\"[^>]*name=\"_csrf\"")
            .matcher(page.getResponse().getContentAsString());
        assertThat(token.find()).isTrue();
        String csrf = token.group(1) != null ? token.group(1) : token.group(2);
        mvc.perform(post("/logout").session(session).param("_csrf", csrf).header("Origin", "null"))
            .andExpect(status().is3xxRedirection());
        assertThat(stillSignedIn(session)).isFalse();
    }
}
