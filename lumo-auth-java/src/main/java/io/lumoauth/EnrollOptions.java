package io.lumoauth;

import io.lumoauth.model.EnrollmentCapability;
import io.lumoauth.model.EnrollmentCode;
import io.lumoauth.model.TokenPollOptions;

import java.io.PrintStream;
import java.net.http.HttpClient;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;
import java.util.function.Supplier;

/**
 * The options of {@link LumoAgent#enroll(EnrollOptions)}.
 *
 * <pre>{@code
 * LumoAgent agent = LumoAgent.enroll(EnrollOptions.capabilities("invoices:read", "invoices:send")
 *     .orgId("acme-corp"));
 * }</pre>
 *
 * Every option has a default. The LumoAuth URL, the organization and the custom domain come from
 * {@code LUMOAUTH_URL}, {@code LUMOAUTH_ORG_ID} and {@code LUMOAUTH_CUSTOM_DOMAIN} when they are not set here.
 */
public final class EnrollOptions {

    String baseUrl;
    String customDomain;
    String orgId;
    String profile;
    Path home;
    String name;
    String host;
    String hostLabel;
    final List<EnrollmentCapability> capabilities = new ArrayList<>();
    boolean delegation;
    boolean replace;
    Consumer<EnrollmentCode> onCode;
    Duration timeout;
    HttpClient httpClient;
    boolean skipCertValidation;
    Supplier<String> traceparentProvider;
    List<String> scopes;
    Clock clock = Clock.systemUTC();
    TokenPollOptions.Sleeper sleeper;
    PrintStream output;

    private EnrollOptions() {
    }

    /** Options with the capabilities that the agent asks for, each written {@code <resource>:<action>}. */
    public static EnrollOptions capabilities(String... scopes) {
        EnrollOptions options = new EnrollOptions();
        for (String scope : scopes == null ? new String[0] : scopes) {
            options.capabilities.add(EnrollmentCapability.of(scope));
        }
        return options;
    }

    /** Adds a capability with its own risk level, label and tick. */
    public EnrollOptions capability(EnrollmentCapability capability) {
        capabilities.add(capability);
        return this;
    }

    /** The LumoAuth URL. Defaults to {@code $LUMOAUTH_URL}, then the cloud instance. */
    public EnrollOptions baseUrl(String value) {
        this.baseUrl = value;
        return this;
    }

    /** The organization's custom domain. Defaults to {@code $LUMOAUTH_CUSTOM_DOMAIN}. */
    public EnrollOptions customDomain(String value) {
        this.customDomain = value;
        return this;
    }

    /** The organization. Defaults to {@code $LUMOAUTH_ORG_ID}. */
    public EnrollOptions orgId(String value) {
        this.orgId = value;
        return this;
    }

    /**
     * The name of the stored enrollment, for a machine that runs more than one agent of an
     * organization. Defaults to {@code $LUMOAUTH_AGENT_PROFILE}, then {@code default}.
     */
    public EnrollOptions profile(String value) {
        this.profile = value;
        return this;
    }

    /** The directory of LumoAuth's files. Defaults to {@code $LUMOAUTH_HOME}, then {@code .lumoauth} in the user's home directory. */
    public EnrollOptions home(Path value) {
        this.home = value;
        return this;
    }

    /** The agent's name on the approval page. Defaults to the program's name and the machine's name. */
    public EnrollOptions name(String value) {
        this.name = value;
        return this;
    }

    /** {@code other} (the default), or {@code openclaw} or {@code hermes} for those agent hosts. */
    public EnrollOptions host(String value) {
        this.host = value;
        return this;
    }

    /** The machine's name on the approval page. Defaults to the name that the machine reports. */
    public EnrollOptions hostLabel(String value) {
        this.hostLabel = value;
        return this;
    }

    /** Asks to act on behalf of the person who approves. Default: false. */
    public EnrollOptions delegation(boolean value) {
        this.delegation = value;
        return this;
    }

    /**
     * Enrolls again and replaces the stored enrollment. Without it, {@code enroll} loads a stored
     * enrollment and makes no request.
     */
    public EnrollOptions replace(boolean value) {
        this.replace = value;
        return this;
    }

    /**
     * A function that shows the link, the code and the key fingerprint to the person. Without it,
     * {@code enroll} writes them to standard error.
     */
    public EnrollOptions onCode(Consumer<EnrollmentCode> value) {
        this.onCode = value;
        return this;
    }

    /** The per-request timeout. Default: 30 seconds. */
    public EnrollOptions timeout(Duration value) {
        this.timeout = value;
        return this;
    }

    public EnrollOptions httpClient(HttpClient value) {
        this.httpClient = value;
        return this;
    }

    /** Local development only. */
    public EnrollOptions skipCertValidation(boolean value) {
        this.skipCertValidation = value;
        return this;
    }

    /** See {@link LumoAgent.Builder#traceparentProvider}. */
    public EnrollOptions traceparentProvider(Supplier<String> value) {
        this.traceparentProvider = value;
        return this;
    }

    /** Scopes that the returned agent requests at authentication. Leave empty for the agent's defaults. */
    public EnrollOptions scopes(List<String> value) {
        this.scopes = value;
        return this;
    }

    /** The clock of the wait, for tests. */
    EnrollOptions clock(Clock value) {
        this.clock = value;
        return this;
    }

    /** The pause between two polls, for tests. */
    EnrollOptions sleeper(TokenPollOptions.Sleeper value) {
        this.sleeper = value;
        return this;
    }

    /** Where the code is written when there is no {@link #onCode} function, for tests. */
    EnrollOptions output(PrintStream value) {
        this.output = value;
        return this;
    }
}
