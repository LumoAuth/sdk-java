package io.lumoauth.internal;

/**
 * The {@code traceparent} of the span that is current in the application's tracing, when there is one.
 * The SDK has no required tracing dependency: it reads the OpenTelemetry API only when the application
 * has it on the class path, and it never needs an OpenTelemetry SDK package.
 */
public final class CurrentSpan {

    /** Reads the current span as a {@code traceparent} value; null when no span is active. */
    interface Reader {
        String traceparent();
    }

    private static final Reader READER = load(CurrentSpan.class.getClassLoader());

    private CurrentSpan() {
    }

    /** The current span as a {@code traceparent} value, or null: no tracing API, or no active span. */
    public static String traceparent() {
        return read(READER);
    }

    /** Whether the OpenTelemetry API was found when the SDK was loaded. */
    public static boolean openTelemetryPresent() {
        return READER != null;
    }

    static String read(Reader reader) {
        if (reader == null) {
            return null;
        }
        try {
            return reader.traceparent();
        } catch (RuntimeException | LinkageError e) {
            // Tracing must never fail a request to LumoAuth.
            return null;
        }
    }

    /** The reader for the OpenTelemetry API that {@code loader} sees, or null when it sees none. */
    static Reader load(ClassLoader loader) {
        try {
            Class.forName("io.opentelemetry.api.trace.Span", false, loader);
            return (Reader) Class.forName("io.lumoauth.internal.OpenTelemetrySpan", true, loader)
                .getDeclaredConstructor().newInstance();
        } catch (ReflectiveOperationException | LinkageError | ClassCastException e) {
            return null;
        }
    }
}
