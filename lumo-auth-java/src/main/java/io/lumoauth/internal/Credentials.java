package io.lumoauth.internal;

import io.lumoauth.errors.LumoAuthConfigException;

/**
 * The check of a credential before it becomes a header or a form field. A key that was read from a file
 * often ends with a line feed. The HTTP client refuses such a header with an error that repeats the whole
 * value, so the SDK checks first. The message names what was given and never the value.
 */
public final class Credentials {

    private Credentials() {
    }

    /**
     * Gives back {@code value} when it holds printable ASCII characters only. Null passes, because it
     * means that nothing was given.
     *
     * @throws LumoAuthConfigException the value holds a line break, another control character or a
     *                                 character outside ASCII
     */
    public static String check(String what, String value) {
        if (value != null && !isClean(value)) {
            throw new LumoAuthConfigException(what + " holds a character that a credential cannot have, such as a line break "
                + "or a letter outside ASCII. Remove white space around the value when you read it from a file");
        }
        return value;
    }

    /**
     * {@link #check} for a client secret. It is always encoded before it is sent, so a letter outside ASCII is
     * allowed, and only a control character is refused.
     */
    public static String checkSecret(String what, String value) {
        if (value != null && value.chars().anyMatch(Character::isISOControl)) {
            throw new LumoAuthConfigException(what + " holds a line break or another control character. Remove white space "
                + "around the value when you read it from a file");
        }
        return value;
    }

    /** {@link #check}, and the value is required: an empty value is an error, not "not set". */
    public static String require(String what, String value) {
        if (value == null || value.isBlank()) {
            throw new LumoAuthConfigException(what + " is empty. Give a value, or leave the setting out");
        }
        return check(what, value);
    }

    /** {@link #check} for a setting that may be left out: null means "not set", and an empty value is an error. */
    public static String optional(String what, String value) {
        return value == null ? null : require(what, value);
    }

    static boolean isClean(String value) {
        return value.chars().allMatch(c -> c >= 0x20 && c < 0x7f);
    }
}
