package io.lumoauth.internal;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.UnaryOperator;

/**
 * The environment values that the SDK reads, each under one standard name that starts with
 * {@code LUMOAUTH_}. A name that an earlier release read stays readable: {@link #get} reads the
 * standard name first, and each earlier name only when the standard name is unset or empty.
 * The list follows {@code sdk-contract/env.json}. The SDK never writes an environment value.
 */
public final class Env {

    public static final String URL = "LUMOAUTH_URL";
    public static final String ORG_ID = "LUMOAUTH_ORG_ID";
    public static final String CUSTOM_DOMAIN = "LUMOAUTH_CUSTOM_DOMAIN";
    public static final String API_KEY = "LUMOAUTH_API_KEY";
    public static final String CLIENT_ID = "LUMOAUTH_CLIENT_ID";
    public static final String CLIENT_SECRET = "LUMOAUTH_CLIENT_SECRET";
    public static final String AGENT_CLIENT_ID = "LUMOAUTH_AGENT_CLIENT_ID";
    public static final String AGENT_CLIENT_SECRET = "LUMOAUTH_AGENT_CLIENT_SECRET";
    public static final String AGENT_PRIVATE_KEY = "LUMOAUTH_AGENT_PRIVATE_KEY";
    public static final String AGENT_KEY_ID = "LUMOAUTH_AGENT_KEY_ID";
    public static final String AGENT_API_KEY = "LUMOAUTH_AGENT_API_KEY";
    public static final String AGENT_PROFILE = "LUMOAUTH_AGENT_PROFILE";
    public static final String HOME = "LUMOAUTH_HOME";
    public static final String AUDIENCE = "LUMOAUTH_AUDIENCE";
    public static final String REPORT_USAGE = "LUMOAUTH_REPORT_USAGE";

    /** The earlier names of a standard name, in the order in which they are read. */
    private static final Map<String, List<String>> EARLIER_NAMES = Map.of(
        ORG_ID, List.of("LUMO_ORG_ID"),
        CLIENT_ID, List.of("LUMO_CLIENT_ID"),
        CLIENT_SECRET, List.of("LUMO_CLIENT_SECRET"),
        AGENT_CLIENT_ID, List.of("AGENT_CLIENT_ID"),
        AGENT_CLIENT_SECRET, List.of("AGENT_CLIENT_SECRET"),
        AGENT_PRIVATE_KEY, List.of("AGENT_PRIVATE_KEY"),
        AGENT_KEY_ID, List.of("AGENT_KEY_ID"));

    private static final System.Logger LOG = System.getLogger("io.lumoauth.env");
    /** The pairs of names that this process has warned about. */
    private static final Set<String> CONFLICTS_LOGGED = ConcurrentHashMap.newKeySet();

    private static volatile UnaryOperator<String> reader = System::getenv;

    private Env() {
    }

    /**
     * The value of a standard name: the standard name when it is set and not empty, else the first
     * earlier name that is set and not empty, else null. When both are set with different values, one
     * warning for each process names the two variables. A value is never logged.
     */
    public static String get(String name) {
        String value = read(name);
        for (String earlier : EARLIER_NAMES.getOrDefault(name, List.of())) {
            String old = read(earlier);
            if (old == null) {
                continue;
            }
            if (value == null) {
                return old;
            }
            if (!old.equals(value) && CONFLICTS_LOGGED.add(name + " " + earlier)) {
                LOG.log(System.Logger.Level.WARNING, name + " and " + earlier
                    + " are both set, with different values. " + name + " is used: remove " + earlier + ".");
            }
        }
        return value;
    }

    /** Whether a switch is on: the value is {@code 1} or {@code true}. Every other value, and no value, is off. */
    public static boolean isOn(String name) {
        String value = get(name);
        return value != null && (value.strip().equals("1") || value.strip().equalsIgnoreCase("true"));
    }

    /** The earlier names of a standard name. */
    public static List<String> earlierNames(String name) {
        return EARLIER_NAMES.getOrDefault(name, List.of());
    }

    private static String read(String name) {
        String value = reader.apply(name);
        return value == null || value.isEmpty() ? null : value;
    }

    /** Replaces the source of the values, for tests. Pass null to read the process environment again. */
    public static void readFrom(UnaryOperator<String> source) {
        reader = source == null ? System::getenv : source;
        CONFLICTS_LOGGED.clear();
    }
}
