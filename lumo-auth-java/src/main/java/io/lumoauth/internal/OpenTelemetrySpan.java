package io.lumoauth.internal;

import io.lumoauth.TraceContext;
import io.opentelemetry.api.trace.Span;
import io.opentelemetry.api.trace.SpanContext;

/**
 * Reads the current span of the OpenTelemetry API. This is the only class of the SDK that names an
 * OpenTelemetry type. {@link CurrentSpan} loads it only after it found the API on the class path, so
 * the SDK works without {@code io.opentelemetry:opentelemetry-api}.
 */
final class OpenTelemetrySpan implements CurrentSpan.Reader {

    @Override
    public String traceparent() {
        SpanContext context = Span.current().getSpanContext();
        if (context == null || !context.isValid()) {
            return null;
        }
        // Built here, not by the configured propagator, which may write another header format.
        return TraceContext.fromSpan(context.getTraceId(), context.getSpanId(), context.isSampled());
    }
}
