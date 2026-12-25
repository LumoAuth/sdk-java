package io.lumoauth.spring;

import io.lumoauth.LumoAgent;
import io.lumoauth.LumoAuth;
import io.lumoauth.TokenProvider;
import io.lumoauth.aauth.AAuthClient;
import io.lumoauth.aauth.AAuthKeys;
import io.lumoauth.errors.LumoAuthConfigException;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class LumoAuthAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
        .withConfiguration(AutoConfigurations.of(LumoAuthAutoConfiguration.class));

    @Test
    void createsAClientFromProperties() {
        runner.withPropertyValues("lumoauth.url=https://lumo.test/", "lumoauth.org-id=acme", "lumoauth.api-key=k", "lumoauth.timeout=5s")
            .run(context -> {
                assertThat(context).hasSingleBean(LumoAuth.class).doesNotHaveBean(LumoAgent.class).doesNotHaveBean(AAuthClient.class);
                LumoAuth lumo = context.getBean(LumoAuth.class);
                assertThat(lumo.baseUrl()).isEqualTo("https://lumo.test");
                assertThat(lumo.orgId()).contains("acme");
                assertThat(lumo.apiClientConfig().defaultHeaders()).containsKey("X-API-Key");
                assertThat(lumo.transport().timeout().toSeconds()).isEqualTo(5);
                assertThat(context.getBean(LumoAuthProperties.class).issuer()).isEqualTo("https://lumo.test/orgs/acme/api/v1");
            });
    }

    @Test
    void clientWithoutCredentialStillExists() {
        runner.run(context -> {
            assertThat(context).hasSingleBean(LumoAuth.class);
            LumoAuth lumo = context.getBean(LumoAuth.class);
            assertThat(lumo.baseUrl()).isEqualTo(LumoAuth.DEFAULT_BASE_URL);
            assertThatThrownBy(lumo::apiClientConfig).isInstanceOf(LumoAuthConfigException.class);
        });
    }

    @Test
    void tokenProviderBeanBecomesTheCredential() {
        runner.withUserConfiguration(ProviderConfig.class).run(context ->
            assertThat(context.getBean(LumoAuth.class).apiClientConfig().defaultHeaders()).containsEntry("Authorization", "Bearer from-bean"));
    }

    @Test
    void createsAgentAndAAuthClientsWhenConfigured() {
        String pem = AAuthKeys.generateKeypair().privateKeyPem();
        runner.withPropertyValues("lumoauth.url=https://lumo.test", "lumoauth.org-id=acme",
                "lumoauth.agent.client-id=cid", "lumoauth.agent.client-secret=sec", "lumoauth.agent.scopes=a,b",
                "lumoauth.aauth.agent-identifier=https://agent.test", "lumoauth.aauth.private-key-pem=" + pem.replace("\n", "\\n"), "lumoauth.aauth.kid=k9")
            .run(context -> {
                assertThat(context).hasSingleBean(LumoAgent.class).hasSingleBean(AAuthClient.class);
                assertThat(context.getBean(LumoAgent.class).clientId()).isEqualTo("cid");
                assertThat(context.getBean(AAuthClient.class).publicJwk().kid()).isEqualTo("k9");
                assertThat(context.getBean(AAuthClient.class).issuer()).isEqualTo("https://lumo.test/orgs/acme/api/v1");
            });
    }

    @Test
    void everyStandardEnvironmentNameBindsToItsProperty() {
        // Spring Boot's relaxed binding: LUMOAUTH_AGENT_CLIENT_ID is lumoauth.agent.client-id, and so on.
        java.util.Map<String, Object> environment = new java.util.LinkedHashMap<>();
        environment.put("LUMOAUTH_URL", "https://lumo.test");
        environment.put("LUMOAUTH_ORG_ID", "acme");
        environment.put("LUMOAUTH_API_KEY", "lmk_env");
        environment.put("LUMOAUTH_CLIENT_ID", "app_env");
        environment.put("LUMOAUTH_CLIENT_SECRET", "app-secret");
        environment.put("LUMOAUTH_AUDIENCE", "https://api.acme.test");
        environment.put("LUMOAUTH_AGENT_CLIENT_ID", "agt_env");
        environment.put("LUMOAUTH_AGENT_CLIENT_SECRET", "agent-secret");
        environment.put("LUMOAUTH_AGENT_KEY_ID", "agent-2026-11");
        environment.put("LUMOAUTH_AGENT_PROFILE", "billing");
        environment.put("LUMOAUTH_AGENT_REPORT_USAGE", "true");
        runner.withInitializer(context -> context.getEnvironment().getPropertySources().replace(
                org.springframework.core.env.StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME,
                new org.springframework.core.env.SystemEnvironmentPropertySource(
                    org.springframework.core.env.StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME, environment)))
            .run(context -> {
                LumoAuthProperties props = context.getBean(LumoAuthProperties.class);
                assertThat(props.getUrl()).isEqualTo("https://lumo.test");
                assertThat(props.getOrgId()).isEqualTo("acme");
                assertThat(props.getApiKey()).isEqualTo("lmk_env");
                assertThat(props.getClientId()).isEqualTo("app_env");
                assertThat(props.getClientSecret()).isEqualTo("app-secret");
                assertThat(props.getAudience()).isEqualTo("https://api.acme.test");
                assertThat(props.getAgent().getClientId()).isEqualTo("agt_env");
                assertThat(props.getAgent().getClientSecret()).isEqualTo("agent-secret");
                assertThat(props.getAgent().getKeyId()).isEqualTo("agent-2026-11");
                assertThat(props.getAgent().getProfile()).isEqualTo("billing");
                assertThat(props.getAgent().getReportUsage()).isTrue();
                assertThat(context).hasSingleBean(LumoAgent.class);
                assertThat(context.getBean(LumoAgent.class).clientId()).isEqualTo("agt_env");
                assertThat(context.getBean(LumoAgent.class).reportsUsage()).isTrue();
            });
    }

    @Test
    void anAgentWithAKeyAndAnEnrolledAgentGetABean(@org.junit.jupiter.api.io.TempDir java.nio.file.Path home) {
        String pem = io.lumoauth.jose.SigningKey.generate("ES256").privateKeyPem();
        runner.withPropertyValues("lumoauth.url=https://lumo.test", "lumoauth.org-id=acme", "lumoauth.agent.client-id=agt_key",
                "lumoauth.agent.private-key=" + pem.replace("\n", "\\n"), "lumoauth.agent.key-id=agent-2026-11")
            .run(context -> {
                LumoAgent agent = context.getBean(LumoAgent.class);
                assertThat(agent.clientSecret()).isNull();
                assertThat(io.lumoauth.jose.Jws.decode(agent.createClientAssertion()).header()).containsEntry("kid", "agent-2026-11");
                assertThat(agent.reportsUsage()).isFalse();
            });
        // A profile alone asks for the stored enrollment. With none on this machine the bean exists, and
        // the first call that needs a token says what to do.
        io.lumoauth.internal.Env.readFrom(java.util.Map.of("LUMOAUTH_HOME", home.toString())::get);
        try {
            runner.withPropertyValues("lumoauth.url=https://lumo.test", "lumoauth.org-id=acme", "lumoauth.agent.profile=default")
                .run(context -> {
                    assertThat(context).hasSingleBean(LumoAgent.class);
                    assertThatThrownBy(() -> context.getBean(LumoAgent.class).accessToken())
                        .isInstanceOf(LumoAuthConfigException.class).hasMessageContaining("LumoAgent.enroll");
                });
        } finally {
            io.lumoauth.internal.Env.readFrom(null);
        }
        runner.withPropertyValues("lumoauth.org-id=acme").run(context -> assertThat(context).doesNotHaveBean(LumoAgent.class));
    }

    @Test
    void userDefinedBeansWin() {
        runner.withUserConfiguration(CustomClient.class).withPropertyValues("lumoauth.api-key=k").run(context -> {
            assertThat(context).hasSingleBean(LumoAuth.class);
            assertThat(context.getBean(LumoAuth.class).baseUrl()).isEqualTo("https://custom.test");
        });
    }

    @Configuration(proxyBeanMethods = false)
    static class ProviderConfig {
        @Bean
        TokenProvider tokenProvider() {
            return () -> "from-bean";
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class CustomClient {
        @Bean
        LumoAuth lumoAuth() {
            return LumoAuth.builder().baseUrl("https://custom.test").apiKey("x").build();
        }
    }
}
