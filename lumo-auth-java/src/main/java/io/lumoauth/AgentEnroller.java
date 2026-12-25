package io.lumoauth;

import io.lumoauth.errors.LumoAuthApprovalTimeoutException;
import io.lumoauth.errors.LumoAuthConfigException;
import io.lumoauth.errors.LumoAuthNetworkException;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.internal.EnrollmentStore;
import io.lumoauth.internal.Env;
import io.lumoauth.jose.SigningKey;
import io.lumoauth.model.AgentEnrollment;
import io.lumoauth.model.EnrollmentCode;
import io.lumoauth.model.EnrollmentPoll;
import io.lumoauth.model.EnrollmentRequest;
import io.lumoauth.model.EnrollmentStart;
import io.lumoauth.model.StoredEnrollment;
import io.lumoauth.model.TokenPollOptions;

import java.io.PrintStream;
import java.net.InetAddress;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.Map;

/** The enrollment flow behind {@link LumoAgent#enroll}: create the key, start, show the code, poll, store. */
final class AgentEnroller {

    static final Duration DEFAULT_INTERVAL = Duration.ofSeconds(5);
    static final Duration DEFAULT_LIFETIME = Duration.ofSeconds(900);
    private static final int TEXT_LIMIT = 100;

    private AgentEnroller() {
    }

    static LumoAgent enroll(EnrollOptions options) {
        if (options == null) {
            throw new LumoAuthValidationException("enrollment options are required: EnrollOptions.capabilities(\"invoices:read\")");
        }
        String url = LumoAgent.firstNonBlank(options.baseUrl, Env.get(Env.URL), LumoAuth.DEFAULT_BASE_URL);
        String domain = LumoAgent.firstNonBlank(options.customDomain, Env.get(Env.CUSTOM_DOMAIN), null);
        String orgId = LumoAgent.firstNonBlank(options.orgId, Env.get(Env.ORG_ID), null);
        if (domain == null && orgId == null) {
            throw new LumoAuthConfigException("an organization is required to enroll an agent: set LUMOAUTH_ORG_ID or "
                + "pass orgId (with a custom domain, set LUMOAUTH_CUSTOM_DOMAIN or pass customDomain)");
        }
        Path home = EnrollmentStore.home(options.home);
        String profile = EnrollmentStore.profile(options.profile);

        LumoAuth.Builder builder = LumoAuth.builder()
            .baseUrl(url)
            .customDomain(domain)
            .orgId(orgId)
            .apiKey(null)
            .withoutCredential()
            .timeout(options.timeout)
            .httpClient(options.httpClient)
            .skipCertValidation(options.skipCertValidation)
            .traceparentProvider(options.traceparentProvider);
        LumoAuth client = builder.build();
        String storedDomain = client.customDomain().orElse(null);
        EnrollmentStore.Location location = EnrollmentStore.locate(home, client.baseUrl(), orgId, storedDomain, profile);

        if (!options.replace && EnrollmentStore.load(location) != null) {
            // Stored already: the agent loads it, and no request is made.
            return agent(options, client.baseUrl(), storedDomain, orgId, profile, home);
        }

        String machine = machineName();
        String name = cut(isBlank(options.name) ? programName() + " on " + machine : options.name, isBlank(options.name));
        String hostLabel = isBlank(options.hostLabel) ? cut(machine, true) : options.hostLabel;

        SigningKey generated = SigningKey.generate("ES256");
        String thumbprint = generated.thumbprint();
        SigningKey key = generated.withKeyId(thumbprint);
        EnrollmentRequest request = new EnrollmentRequest(name, options.host, hostLabel, key.publicJwk(),
            options.capabilities, options.delegation);

        try (TraceContext.Scope trace = TraceContext.Scope.open()) {
            EnrollmentStart start = client.agents().startEnrollment(request);
            String fingerprint = EnrollmentStore.fingerprint(thumbprint);
            if (!fingerprint.equals(start.keyFingerprint())) {
                throw new LumoAuthValidationException("the enrollment was stopped: LumoAuth did not register the key that "
                    + "this machine created. The fingerprint of this machine's key is " + fingerprint
                    + ". Nothing was stored. Run the enrollment again");
            }
            show(options, start.code());
            AgentEnrollment result = waitForApproval(client, start, options);
            if (!isBlank(result.keyId()) && !result.keyId().equals(thumbprint)) {
                throw new LumoAuthValidationException("the enrollment answer names a key that this machine did not create: "
                    + "nothing was stored. Run the enrollment again");
            }
            EnrollmentStore.write(location, key.privateKeyPem(),
                stored(result, client.baseUrl(), storedDomain, orgId, profile, thumbprint, location, options), options.replace);
        }
        return agent(options, client.baseUrl(), storedDomain, orgId, profile, home);
    }

    private static AgentEnrollment waitForApproval(LumoAuth client, EnrollmentStart start, EnrollOptions options) {
        Duration interval = start.interval() > 0 ? Duration.ofSeconds(start.interval()) : DEFAULT_INTERVAL;
        Duration lifetime = start.expiresIn() > 0 ? Duration.ofSeconds(start.expiresIn()) : DEFAULT_LIFETIME;
        Instant deadline = options.clock.instant().plus(lifetime);
        TokenPollOptions.Sleeper sleeper = options.sleeper != null ? options.sleeper
            : duration -> Thread.sleep(duration.toMillis());
        while (true) {
            try {
                sleeper.sleep(interval);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new LumoAuthApprovalTimeoutException("the wait for the approval of the agent enrollment was interrupted", e);
            }
            if (!options.clock.instant().isBefore(deadline)) {
                throw new LumoAuthApprovalTimeoutException(
                    "nobody approved the agent enrollment before it expired. Run the enrollment again", null);
            }
            EnrollmentPoll poll;
            try {
                poll = client.agents().pollEnrollment(start.enrollmentCode());
            } catch (LumoAuthNetworkException e) {
                // A request that did not arrive changed nothing at LumoAuth: the next poll asks again.
                continue;
            }
            if (poll.approved()) {
                return poll.result();
            }
            if (poll.status() == EnrollmentPoll.Status.SLOW_DOWN) {
                interval = interval.plus(TokenPollOptions.SLOW_DOWN_STEP);
            }
        }
    }

    /** Gives the public values to the caller's function, or writes three lines to standard error. */
    private static void show(EnrollOptions options, EnrollmentCode code) {
        if (options.onCode != null) {
            options.onCode.accept(code);
            return;
        }
        PrintStream out = options.output != null ? options.output : System.err;
        String link = isBlank(code.verificationUriComplete()) ? code.verificationUri() : code.verificationUriComplete();
        out.println("To approve this agent, open " + link);
        out.println("Code: " + code.userCode());
        out.println("Key fingerprint: " + code.keyFingerprint()
            + ". Approve only when the page shows the same fingerprint.");
        out.flush();
    }

    private static Map<String, Object> stored(AgentEnrollment result, String baseUrl, String customDomain, String orgId,
                                              String profile, String thumbprint, EnrollmentStore.Location location,
                                              EnrollOptions options) {
        Map<String, Object> json = new LinkedHashMap<>();
        json.put("version", StoredEnrollment.VERSION);
        json.put("base_url", baseUrl);
        json.put("org_id", customDomain == null ? orgId : null);
        json.put("custom_domain", customDomain);
        json.put("profile", profile);
        json.put("agent_id", result.agentId());
        json.put("client_id", isBlank(result.clientId()) ? result.agentId() : result.clientId());
        json.put("issuer", result.issuer());
        json.put("token_endpoint", result.tokenEndpoint());
        json.put("key_id", thumbprint);
        json.put("key_alg", "ES256");
        json.put("key_file", location.key().getFileName().toString());
        json.put("capabilities", result.capabilities());
        json.put("can_act_on_behalf_of_users", result.canActOnBehalfOfUsers());
        json.put("owner_user_id", result.ownerUserId());
        json.put("agent_url", result.agentUrl());
        json.put("enrolled_at", options.clock.instant().truncatedTo(ChronoUnit.SECONDS).toString());
        return json;
    }

    private static LumoAgent agent(EnrollOptions options, String baseUrl, String customDomain, String orgId, String profile,
                                   Path home) {
        LumoAgent.Builder builder = LumoAgent.builder()
            .baseUrl(baseUrl)
            .customDomain(customDomain)
            .orgId(orgId)
            .profile(profile)
            .home(home)
            .timeout(options.timeout)
            .httpClient(options.httpClient)
            .skipCertValidation(options.skipCertValidation)
            .traceparentProvider(options.traceparentProvider)
            .scopes(options.scopes);
        return builder.storedEnrollmentOnly().build();
    }

    /** The name that the machine reports, for the approval page. */
    static String machineName() {
        try {
            String name = InetAddress.getLocalHost().getHostName();
            return isBlank(name) ? "this machine" : name;
        } catch (Exception e) {
            return "this machine";
        }
    }

    /** The name of the program: the main class or the jar of the Java command line, without its package or path. */
    static String programName() {
        String command = System.getProperty("sun.java.command");
        if (isBlank(command)) {
            return "java";
        }
        String first = command.strip().split("\\s+", 2)[0];
        int slash = Math.max(first.lastIndexOf('/'), first.lastIndexOf('\\'));
        if (slash >= 0) {
            first = first.substring(slash + 1);
        }
        if (first.endsWith(".jar")) {
            first = first.substring(0, first.length() - 4);
        } else if (first.contains(".")) {
            first = first.substring(first.lastIndexOf('.') + 1);
        }
        return isBlank(first) ? "java" : first;
    }

    private static String cut(String value, boolean isDefault) {
        return isDefault && value.length() > TEXT_LIMIT ? value.substring(0, TEXT_LIMIT) : value;
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }
}
