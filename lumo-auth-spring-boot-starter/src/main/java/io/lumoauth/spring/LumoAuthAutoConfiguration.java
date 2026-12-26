package io.lumoauth.spring;

import io.lumoauth.LumoAgent;
import io.lumoauth.LumoAuth;
import io.lumoauth.TokenProvider;
import io.lumoauth.aauth.AAuthClient;
import io.lumoauth.internal.Env;
import org.springframework.boot.autoconfigure.condition.AnyNestedCondition;
import org.springframework.context.annotation.Conditional;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;

import java.net.http.HttpClient;

/**
 * Creates the SDK entry points from {@code lumoauth.*} properties:
 * <ul>
 *   <li>a {@link LumoAuth} client, always (without a credential when no API key
 *       and no {@link TokenProvider} bean is configured, so unauthenticated
 *       endpoints and bearer-token introspection still work). With
 *       {@code lumoauth.client-id} and {@code lumoauth.client-secret} it can make the
 *       Personal Agent Protocol calls ({@code lumo.poppy()});</li>
 *   <li>a {@link LumoAgent} when {@code lumoauth.agent.client-id} is set;</li>
 *   <li>an {@link AAuthClient} when {@code lumoauth.aauth.agent-identifier} is set.</li>
 * </ul>
 * Each backs off when the application defines its own bean of that type. A
 * {@link HttpClient} bean, if present, is used for every request.
 */
@AutoConfiguration
@EnableConfigurationProperties(LumoAuthProperties.class)
public class LumoAuthAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public LumoAuth lumoAuth(LumoAuthProperties props, ObjectProvider<TokenProvider> tokenProvider,
                             ObjectProvider<HttpClient> httpClient) {
        LumoAuth.Builder builder = LumoAuth.builder()
            .baseUrl(firstNonBlank(props.getUrl(), Env.get(Env.URL)))
            .customDomain(firstNonBlank(props.getCustomDomain(), Env.get(Env.CUSTOM_DOMAIN)))
            .orgId(firstNonBlank(props.getOrgId(), Env.get(Env.ORG_ID)))
            .apiKey(firstNonBlank(props.getApiKey(), Env.get(Env.API_KEY)))
            .clientId(firstNonBlank(props.getClientId(), Env.get(Env.CLIENT_ID)))
            .clientSecret(firstNonBlank(props.getClientSecret(), Env.get(Env.CLIENT_SECRET)))
            .timeout(props.getTimeout())
            .skipCertValidation(props.isSkipCertValidation())
            .userAgent(userAgent());
        TokenProvider provider = tokenProvider.getIfAvailable();
        if (provider != null) {
            builder.tokenProvider(provider);
        }
        HttpClient client = httpClient.getIfAvailable();
        if (client != null) {
            builder.httpClient(client);
        }
        return builder.withoutCredential().build();
    }

    @Bean
    @ConditionalOnMissingBean
    @Conditional(AgentConfigured.class)
    public LumoAgent lumoAgent(LumoAuthProperties props, ObjectProvider<HttpClient> httpClient) {
        LumoAgent.Builder builder = LumoAgent.builder()
            .baseUrl(props.getUrl())
            .customDomain(props.getCustomDomain())
            .orgId(props.getOrgId())
            .clientId(props.getAgent().getClientId())
            .clientSecret(props.getAgent().getClientSecret())
            .apiKey(firstNonBlank(props.getAgent().getApiKey(), null))
            .privateKeyPem(props.getAgent().getPrivateKey())
            .keyId(props.getAgent().getKeyId())
            .profile(props.getAgent().getProfile())
            .scopes(props.getAgent().getScopes())
            .redirectUri(props.getAgent().getRedirectUri())
            .timeout(props.getTimeout())
            .skipCertValidation(props.isSkipCertValidation())
            .userAgent(userAgent());
        if (props.getAgent().getReportUsage() != null) {
            builder.reportUsage(props.getAgent().getReportUsage());
        }
        HttpClient client = httpClient.getIfAvailable();
        if (client != null) {
            builder.httpClient(client);
        }
        return builder.build();
    }

    /**
     * The application configured an agent: {@code lumoauth.agent.client-id} for an agent with a secret
     * or a private key, {@code lumoauth.agent.api-key} for an agent with an API key, or
     * {@code lumoauth.agent.profile} for an agent that loads its stored enrollment.
     */
    static final class AgentConfigured extends AnyNestedCondition {

        AgentConfigured() {
            super(ConfigurationPhase.REGISTER_BEAN);
        }

        @ConditionalOnProperty(prefix = "lumoauth.agent", name = "client-id")
        static final class ClientId {
        }

        @ConditionalOnProperty(prefix = "lumoauth.agent", name = "profile")
        static final class Profile {
        }

        @ConditionalOnProperty(prefix = "lumoauth.agent", name = "api-key")
        static final class ApiKey {
        }
    }

    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnProperty(prefix = "lumoauth.aauth", name = "agent-identifier")
    public AAuthClient aauthClient(LumoAuthProperties props, ObjectProvider<HttpClient> httpClient) {
        AAuthClient.Builder builder = AAuthClient.builder()
            .agentIdentifier(props.getAauth().getAgentIdentifier())
            .privateKeyPem(props.getAauth().getPrivateKeyPem())
            .kid(props.getAauth().getKid())
            .issuer(props.getAauth().getIssuer())
            .baseUrl(props.getUrl())
            .customDomain(props.getCustomDomain())
            .orgId(props.getOrgId())
            .timeout(props.getTimeout())
            .skipCertValidation(props.isSkipCertValidation());
        HttpClient client = httpClient.getIfAvailable();
        if (client != null) {
            builder.httpClient(client);
        }
        return builder.build();
    }

    static String userAgent() {
        return io.lumoauth.Version.userAgent() + " spring-boot-starter";
    }

    static String firstNonBlank(String... values) {
        for (String value : values) {
            if (value != null && !value.isBlank()) {
                return value;
            }
        }
        return null;
    }
}
