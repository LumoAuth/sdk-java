package io.lumoauth.spring;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * {@link LumoAuthProperties} and its nested groups hold the API key, client secrets and a private
 * key. None of them may show in {@code toString()}, so that a log line with the properties object
 * gives nothing away.
 */
class PropertiesNeverPrintSecretsTest {

    private static final String S = "SECRET-";

    @Test
    void noGroupPrintsACredential() {
        LumoAuthProperties props = new LumoAuthProperties();
        props.setApiKey(S + "api-key");
        props.setClientSecret(S + "client");
        props.getAgent().setClientSecret(S + "agent");
        props.getAgent().setApiKey(S + "agent-key");
        props.getAgent().setPrivateKey(S + "agent-pem");
        props.getLogin().setClientSecret(S + "login");
        props.getLogin().setPrivateKey(S + "login-key");
        props.getLogin().setDpopPrivateKey(S + "dpop-key");
        props.getAauth().setPrivateKeyPem(S + "pem");

        for (Object group : new Object[] {props, props.getAgent(), props.getLogin(), props.getAauth(), props.getSecurity(), props.getPoppy()}) {
            assertThat(group.toString()).as(group.getClass().getSimpleName()).doesNotContain(S);
        }
    }
}
