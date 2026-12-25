package io.lumoauth.internal;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Method;

/** The SDK with and without the OpenTelemetry API on the class path. */
class CurrentSpanTest {

    /**
     * A class loader that defines the SDK's classes again and cannot see {@code io.opentelemetry}: the
     * class path of an application that has no tracing API.
     */
    private static final class WithoutOpenTelemetry extends ClassLoader {
        private final ClassLoader source;

        WithoutOpenTelemetry(ClassLoader source) {
            super(source);
            this.source = source;
        }

        @Override
        protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
            if (name.startsWith("io.opentelemetry.")) {
                throw new ClassNotFoundException(name);
            }
            if (!name.startsWith("io.lumoauth.")) {
                return super.loadClass(name, resolve);
            }
            synchronized (getClassLoadingLock(name)) {
                Class<?> loaded = findLoadedClass(name);
                if (loaded == null) {
                    try (InputStream in = source.getResourceAsStream(name.replace('.', '/') + ".class")) {
                        if (in == null) {
                            throw new ClassNotFoundException(name);
                        }
                        byte[] bytes = in.readAllBytes();
                        loaded = defineClass(name, bytes, 0, bytes.length);
                    } catch (IOException e) {
                        throw new ClassNotFoundException(name, e);
                    }
                }
                if (resolve) {
                    resolveClass(loaded);
                }
                return loaded;
            }
        }
    }

    @Test
    void withTheApiOnTheClassPathTheReaderIsLoaded() {
        assertThat(CurrentSpan.openTelemetryPresent()).isTrue();
        assertThat(CurrentSpan.load(CurrentSpan.class.getClassLoader())).isNotNull();
    }

    @Test
    void aClassLoaderThatHidesTheApiGivesNoReaderAndNoError() {
        ClassLoader hidden = new WithoutOpenTelemetry(CurrentSpan.class.getClassLoader());
        assertThat(CurrentSpan.load(hidden)).isNull();
        assertThat(CurrentSpan.read(null)).isNull();
    }

    @Test
    void theSdkWorksWhenTheApiIsNotOnTheClassPath() throws Exception {
        ClassLoader hidden = new WithoutOpenTelemetry(CurrentSpan.class.getClassLoader());
        Class<?> currentSpan = Class.forName("io.lumoauth.internal.CurrentSpan", true, hidden);
        assertThat(currentSpan).isNotSameAs(CurrentSpan.class);
        assertThat(currentSpan.getMethod("openTelemetryPresent").invoke(null)).isEqualTo(false);
        assertThat(currentSpan.getMethod("traceparent").invoke(null)).isNull();

        // The transport and the trace helper link and run: a request gets a trace that the SDK starts.
        Class<?> trace = Class.forName("io.lumoauth.TraceContext", true, hidden);
        Method newTraceparent = trace.getMethod("newTraceparent");
        assertThat((String) newTraceparent.invoke(null)).matches("^00-[0-9a-f]{32}-[0-9a-f]{16}-00$");
        Class<?> lumoAuth = Class.forName("io.lumoauth.LumoAuth", true, hidden);
        Object builder = lumoAuth.getMethod("builder").invoke(null);
        builder = builder.getClass().getMethod("orgId", String.class).invoke(builder, "acme");
        builder = builder.getClass().getMethod("apiKey", String.class).invoke(builder, "k");
        Object client = builder.getClass().getMethod("build").invoke(builder);
        assertThat(client.getClass().getClassLoader()).isSameAs(hidden);
        Class.forName("io.lumoauth.internal.HttpTransport", true, hidden);
    }

    @Test
    void aReaderThatFailsNeverFailsTheRequest() {
        assertThat(CurrentSpan.read(() -> {
            throw new IllegalStateException("tracing is broken");
        })).isNull();
        assertThat(CurrentSpan.read(() -> {
            throw new NoClassDefFoundError("io/opentelemetry/api/trace/Span");
        })).isNull();
    }
}
