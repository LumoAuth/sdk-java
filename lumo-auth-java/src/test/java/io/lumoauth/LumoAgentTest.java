package io.lumoauth;

import io.lumoauth.errors.LumoAuthBudgetExceededException;
import io.lumoauth.errors.LumoAuthConfigException;
import io.lumoauth.errors.LumoAuthPermissionDeniedException;
import io.lumoauth.model.AgentBudget;
import io.lumoauth.model.RegisterAgentRequest;
import io.lumoauth.support.FakeServer;
import io.lumoauth.support.FakeServer.Reply;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class LumoAgentTest {

    private final FakeServer server = new FakeServer();
    private final LumoAgent agent = LumoAgent.builder().baseUrl(server.url() + "/").orgId("acme")
        .clientId("cid").clientSecret("sec").scopes("a", "b").build();

    @AfterEach
    void stop() {
        server.close();
    }

    @Test
    void requiresCredentials() {
        // A secret without a client id cannot work: the builder says so at once.
        assertThatThrownBy(() -> LumoAgent.builder().baseUrl(server.url()).orgId("acme").clientSecret("sec").build())
            .isInstanceOf(LumoAuthConfigException.class)
            .hasMessageContaining("LUMOAUTH_AGENT_CLIENT_ID");
        // No credential and no stored enrollment: the first call that needs a token says what was looked for.
        java.nio.file.Path home = java.nio.file.Path.of(System.getProperty("java.io.tmpdir"), "lumoauth-none-" + System.nanoTime());
        LumoAgent bare = LumoAgent.builder().baseUrl(server.url()).orgId("acme").clientId("x").home(home).build();
        assertThatThrownBy(bare::accessToken)
            .isInstanceOf(LumoAuthConfigException.class)
            .hasMessageContaining("LUMOAUTH_AGENT_CLIENT_SECRET")
            .hasMessageContaining("LumoAgent.enroll");
        assertThat(server.requests()).isEmpty();
        assertThat(agent.baseUrl()).isEqualTo(server.url());
        assertThat(agent.clientId()).isEqualTo("cid");
        assertThat(agent.orgId()).isEqualTo("acme");
    }

    @Test
    void authenticatesLazilyCachesAndRefreshesNearExpiry() throws Exception {
        server.queue("/orgs/acme/api/v1/oauth/token", Reply.json(Map.of("access_token", "T1", "expires_in", 3600, "scope", "a b")),
            Reply.json(Map.of("access_token", "T2", "expires_in", 30)),
            Reply.json(Map.of("access_token", "T3", "expires_in", 3600)));
        server.on("/orgs/acme/api/v1/agents/ask", Reply.json(Map.of("allowed", true)));

        assertThat(agent.isAllowed("x", Map.of("id", 1))).isTrue();
        assertThat(server.requests().get(0).path()).endsWith("/oauth/token");
        assertThat(server.requests().get(0).form()).containsEntry("grant_type", "client_credentials").containsEntry("scope", "a b")
            .containsEntry("client_id", "cid").containsEntry("client_secret", "sec");
        assertThat(server.requests().get(1).header("Authorization")).isEqualTo("Bearer T1");
        assertThat(agent.tokenScopes()).containsExactly("a", "b");

        // Cached: no second token request.
        agent.ask("y");
        assertThat(server.requests()).hasSize(3);
        assertThat(server.last().header("Authorization")).isEqualTo("Bearer T1");

        // Concurrent callers after an explicit re-authentication share the cache.
        ExecutorService pool = Executors.newFixedThreadPool(8);
        List<Future<String>> futures = new java.util.ArrayList<>();
        for (int i = 0; i < 16; i++) {
            futures.add(pool.submit(agent::accessToken));
        }
        for (Future<String> f : futures) {
            assertThat(f.get(5, TimeUnit.SECONDS)).isEqualTo("T1");
        }
        pool.shutdown();

        // A token within the refresh buffer of expiry is refreshed on the next call.
        assertThat(agent.authenticate("c")).isEqualTo("T2");
        assertThat(server.last().form()).containsEntry("scope", "c");
        assertThat(agent.accessToken()).isEqualTo("T3"); // 30s - 60s buffer => already stale
    }

    @Test
    void capabilityGuardsMatchLikeTheServer() {
        server.on("/orgs/acme/api/v1/oauth/token", Reply.json(Map.of("access_token", "T", "expires_in", 3600)));
        // The server returns capabilities in their stored form.
        server.on("/orgs/acme/api/v1/oauth/userinfo", Reply.json(Map.of("sub", "ag", "capabilities", List.of("web:search", "invoices:*"))));
        assertThat(agent.hasCapability("web:search")).isTrue();        // stored form
        assertThat(agent.hasCapability("web.search")).isTrue();        // '.' is folded into ':'
        assertThat(agent.hasCapability("invoices:approve")).isTrue();  // through invoices:*
        assertThat(agent.hasCapability("Invoices.Read.Draft")).isTrue();
        assertThat(agent.hasCapability("invoices")).isFalse();         // a wildcard never covers its prefix
        assertThat(agent.hasCapability("web-search")).isFalse();       // '-' is part of a name
        agent.requireCapability("web:search");
        assertThatThrownBy(() -> agent.requireCapability("email:send"))
            .isInstanceOf(LumoAuthPermissionDeniedException.class);
    }

    @Test
    void reportUsagePostsAndRefreshesTheCachedBudget() {
        server.on("/orgs/acme/api/v1/oauth/token", Reply.json(Map.of("access_token", "T", "expires_in", 3600)));
        server.on("/orgs/acme/api/v1/oauth/userinfo", Reply.json(Map.of("sub", "ag", "budget_policy", Map.of(
            "max_tokens_per_day", 1000, "tokens_used_today", 0, "exhausted", false))));
        server.on("/orgs/acme/api/v1/agents/me/usage", Reply.json(Map.of(
            "recorded", Map.of("tokens", 1000, "cost_usd", 0.02),
            "budget", Map.of("max_tokens_per_day", 1000, "tokens_used_today", 1000, "exhausted", true))));
        agent.checkBudget();

        var result = agent.reportUsage(1000, 0.02);

        var request = server.last();
        assertThat(request.method()).isEqualTo("POST");
        assertThat(request.path()).isEqualTo("/orgs/acme/api/v1/agents/me/usage");
        assertThat(request.json()).containsEntry("tokens", 1000).containsEntry("cost_usd", 0.02);
        assertThat(result.recorded().tokens()).isEqualTo(1000);
        assertThat(result.budget().exhausted()).isTrue();
        long userinfoCalls = server.requests().stream().filter(r -> r.path().endsWith("/userinfo")).count();
        assertThatThrownBy(agent::checkBudget).isInstanceOf(LumoAuthBudgetExceededException.class);
        assertThat(server.requests().stream().filter(r -> r.path().endsWith("/userinfo")).count()).isEqualTo(userinfoCalls);

        assertThatThrownBy(() -> agent.reportUsage(-1, 0)).isInstanceOf(io.lumoauth.errors.LumoAuthValidationException.class);
        assertThatThrownBy(() -> agent.reportUsage(0, 0)).isInstanceOf(io.lumoauth.errors.LumoAuthValidationException.class);
    }

    @Test
    void budgetGuardUsesTheServersVerdict() {
        server.on("/orgs/acme/api/v1/oauth/token", Reply.json(Map.of("access_token", "T", "expires_in", 3600)));
        // Any limit counts on the server (here calls per hour), not only the daily token cap.
        server.on("/orgs/acme/api/v1/oauth/userinfo", Reply.json(Map.of("sub", "ag", "budget_policy", Map.of(
            "max_api_calls_per_hour", 10, "api_calls_this_hour", 10, "max_tokens_per_day", 1000, "tokens_used_today", 0, "exhausted", true))));
        assertThat(agent.budget().reportedExhausted()).isTrue();
        assertThatThrownBy(agent::checkBudget).isInstanceOf(LumoAuthBudgetExceededException.class);

        server.on("/orgs/acme/api/v1/oauth/userinfo", Reply.json(Map.of("sub", "ag", "budget_policy", Map.of(
            "max_tokens_per_day", 100, "tokens_used_today", 150, "exhausted", false))));
        agent.info(true);
        assertThat(agent.budget().exhausted()).isFalse();
        assertThat(new AgentBudget(100, 100, null).exhausted()).isTrue();
    }

    @Test
    void aSpentBudgetOnTheServerRaisesTheBudgetErrorWhichIsStillARateLimit() {
        server.on("/orgs/acme/api/v1/oauth/token", Reply.json(Map.of("access_token", "T", "expires_in", 3600)));
        server.on("/orgs/acme/api/v1/agents/ask", Reply.json(429, Map.of("error", "budget_exceeded",
            "error_description", "The agent's budget is used up.")).header("Retry-After", "1800"));
        assertThatThrownBy(() -> agent.ask("invoices:read"))
            .isInstanceOf(LumoAuthBudgetExceededException.class)
            .isInstanceOf(io.lumoauth.errors.LumoAuthRateLimitException.class)
            .satisfies(e -> {
                LumoAuthBudgetExceededException budget = (LumoAuthBudgetExceededException) e;
                assertThat(budget.statusCode()).isEqualTo(429);
                assertThat(budget.code()).isEqualTo("budget_exceeded");
                assertThat(budget.retryAfter()).contains(java.time.Duration.ofSeconds(1800));
                assertThat(budget.bodyField("error")).contains("budget_exceeded");
                assertThat(budget.budget()).isNull();
            });

        // Any other 429 stays a plain rate-limit error.
        server.on("/orgs/acme/api/v1/agents/ask", Reply.json(429, Map.of("error", "rate_limited")));
        assertThatThrownBy(() -> agent.ask("invoices:read"))
            .isInstanceOf(io.lumoauth.errors.LumoAuthRateLimitException.class)
            .isNotInstanceOf(LumoAuthBudgetExceededException.class);

        // The local check raises the same class, without a status.
        LumoAuthBudgetExceededException local = new LumoAuthBudgetExceededException(new AgentBudget(10, 10, null));
        assertThat(local).isInstanceOf(io.lumoauth.errors.LumoAuthRateLimitException.class);
        assertThat(local.statusCode()).isZero();
        assertThat(local.code()).isEqualTo(io.lumoauth.errors.ErrorCodes.BUDGET_EXCEEDED);
        assertThat(local.retryAfter()).isEmpty();
    }

    @Test
    void askResultAndBudgetHaveEveryFieldThatTheServerSends() {
        server.on("/orgs/acme/api/v1/oauth/token", Reply.json(Map.of("access_token", "T", "expires_in", 3600)));
        server.on("/orgs/acme/api/v1/agents/ask", Reply.json(Map.of("allowed", false, "action", "invoices:refund",
            "context", Map.of(), "reason", "Capability not granted", "decided_by", "capability", "audit_id", "au1")));
        assertThat(agent.ask("invoices:refund").decidedBy()).isEqualTo("capability");

        // UserInfo budget_policy as AgentUsageService::describeBudget() builds it.
        server.on("/orgs/acme/api/v1/oauth/userinfo", Reply.json("""
            {"sub":"agent_ag","agent_id":"ag","budget_policy":{
              "max_steps":25,"timeout_seconds":"120",
              "max_api_calls_per_hour":500,"max_api_calls_per_day":5000,"max_tokens_per_hour":20000,"max_tokens_per_day":5000000000,
              "max_cost_per_day_usd":5.5,"max_cost_per_month_usd":50,"hard_limit":4,
              "api_calls_this_hour":12,"api_calls_today":40,"tokens_used_this_hour":20000,"tokens_used_today":3000000000,
              "cost_today_usd":1.25,"cost_this_month_usd":10.5}}
            """));
        AgentBudget budget = agent.budget();
        assertThat(budget.maxApiCallsPerHour()).isEqualTo(500L);
        assertThat(budget.maxApiCallsPerDay()).isEqualTo(5000L);
        assertThat(budget.maxTokensPerHour()).isEqualTo(20000L);
        // A value beyond the int range does not break the decoding: it reads as Integer.MAX_VALUE, and
        // raw() keeps the exact number.
        assertThat(budget.maxTokensPerDay()).isEqualTo(Integer.MAX_VALUE);
        assertThat(budget.raw()).containsEntry("max_tokens_per_day", 5_000_000_000L);
        assertThat(budget.maxCostPerDayUsd()).isEqualTo(5.5);
        assertThat(budget.maxCostPerMonthUsd()).isEqualTo(50.0);
        assertThat(budget.hardLimitUsd()).isEqualTo(4.0);
        assertThat(budget.apiCallsThisHour()).isEqualTo(12);
        assertThat(budget.apiCallsToday()).isEqualTo(40);
        assertThat(budget.tokensUsedThisHour()).isEqualTo(20000);
        assertThat(budget.tokensUsedToday()).isEqualTo(Integer.MAX_VALUE);
        assertThat(budget.costTodayUsd()).isEqualTo(1.25);
        assertThat(budget.costThisMonthUsd()).isEqualTo(10.5);
        assertThat(budget.maxSteps()).isEqualTo(25);
        assertThat(budget.timeoutSeconds()).isEqualTo(120);
        assertThat(budget.reportedExhausted()).isNull();
        // Without the server's verdict every limit counts: the hourly token limit is reached here.
        assertThat(budget.exhausted()).isTrue();
        assertThat(budget.raw()).containsEntry("max_steps", 25);
        assertThatThrownBy(agent::checkBudget).isInstanceOf(LumoAuthBudgetExceededException.class);

        server.on("/orgs/acme/api/v1/oauth/userinfo", Reply.json(Map.of("sub", "agent_ag", "budget_policy", Map.of(
            "max_cost_per_month_usd", 50, "cost_this_month_usd", 49.99, "api_calls_today", 3))));
        AgentBudget roomy = agent.info(true).budgetPolicy();
        assertThat(roomy.maxApiCallsPerHour()).isNull();
        assertThat(roomy.maxTokensPerDay()).isZero();
        assertThat(roomy.maxSteps()).isNull();
        assertThat(roomy.exhausted()).isFalse();
    }

    @Test
    void capabilityAndBudgetGuards() {
        server.on("/orgs/acme/api/v1/oauth/token", Reply.json(Map.of("access_token", "T", "expires_in", 3600)));
        server.on("/orgs/acme/api/v1/oauth/userinfo", Reply.json(Map.of("sub", "ag", "agent_id", "ag", "capabilities", List.of("web:search"),
            "budget_policy", Map.of("max_tokens_per_day", 100, "tokens_used_today", 100))));
        agent.requireCapability("web:search");
        assertThat(agent.hasCapability("email:send")).isFalse();
        assertThatThrownBy(() -> agent.requireCapability("email:send"))
            .isInstanceOf(LumoAuthPermissionDeniedException.class)
            .satisfies(e -> assertThat(((LumoAuthPermissionDeniedException) e).statusCode()).isZero())
            .hasMessageContaining("email:send");
        assertThatThrownBy(agent::checkBudget).isInstanceOf(LumoAuthBudgetExceededException.class)
            .satisfies(e -> assertThat(((LumoAuthBudgetExceededException) e).budget().maxTokensPerDay()).isEqualTo(100));
        // Info is cached: one userinfo call so far.
        assertThat(server.requests().stream().filter(r -> r.path().endsWith("/userinfo")).count()).isEqualTo(1);
        server.on("/orgs/acme/api/v1/oauth/userinfo", Reply.json(Map.of("sub", "ag", "capabilities", List.of())));
        assertThat(agent.info(true).capabilities()).isEmpty();
        agent.checkBudget(); // no policy => never exhausted

        server.on("/orgs/acme/api/v1/agents/me", Reply.json(Map.of("identity", Map.of("id", "ag"))));
        assertThat(agent.identity().id()).contains("ag");
        server.on("/orgs/acme/api/v1/agents/register", Reply.json(Map.of("agent_id", "ag")));
        agent.register(RegisterAgentRequest.builder("Agent", null).build());
        assertThat(server.last().json()).containsEntry("client_id", "cid");
        assertThat(agent.client().permissions()).isSameAs(agent.permissions());
    }
}
