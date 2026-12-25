package io.lumoauth.spring;

import io.lumoauth.errors.LumoAuthConfigException;
import org.springframework.boot.diagnostics.AbstractFailureAnalyzer;
import org.springframework.boot.diagnostics.FailureAnalysis;

/**
 * Turns a {@link LumoAuthConfigException} at the start of the application into Spring Boot's short
 * failure report: what is missing, and what to set.
 */
public class LumoAuthConfigFailureAnalyzer extends AbstractFailureAnalyzer<LumoAuthConfigException> {

    @Override
    protected FailureAnalysis analyze(Throwable rootFailure, LumoAuthConfigException cause) {
        if (cause instanceof LumoAuthResourceServerAutoConfiguration.MissingAudienceException) {
            return new FailureAnalysis(
                "This application accepts LumoAuth access tokens, but lumoauth.audience is not set. Without an audience"
                    + " the application could not tell a token for this API from a token for another API, so it does not start.",
                LumoAuthResourceServerAutoConfiguration.MissingAudienceException.ACTION, cause);
        }
        return new FailureAnalysis("The LumoAuth configuration is not complete: " + cause.getMessage(),
            "Set the lumoauth.* property or the LUMOAUTH_* environment variable that the message names.", cause);
    }
}
