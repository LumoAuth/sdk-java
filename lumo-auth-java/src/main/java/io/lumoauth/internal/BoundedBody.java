package io.lumoauth.internal;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;

/**
 * Reads a response body into memory up to a size limit and a deadline. {@code java.net.http} has neither:
 * its request timeout ends when the headers have arrived.
 */
public final class BoundedBody implements HttpResponse.BodySubscriber<byte[]> {

    /** The limit of a discovery document, a key set and other metadata: 1 MiB. */
    public static final int METADATA_LIMIT = 1024 * 1024;
    /** The limit of every other answer: 32 MiB. */
    public static final int DEFAULT_LIMIT = 32 * 1024 * 1024;

    /** The body is larger than the limit. {@link #tooLarge} finds it in what the HTTP client throws. */
    private static final class TooLargeException extends IOException {
        private static final long serialVersionUID = 1L;

        TooLargeException(int limit) {
            super("the response body is larger than " + limit + " bytes");
        }
    }

    private final int limit;
    private final long deadlineNanos;
    private final CompletableFuture<byte[]> result = new CompletableFuture<>();
    /** Completes at the deadline. It is cancelled when the body is there first. */
    private final CompletableFuture<Void> timer = new CompletableFuture<>();
    private final ByteArrayOutputStream received = new ByteArrayOutputStream();
    private volatile Flow.Subscription subscription;

    private BoundedBody(int limit, long deadlineNanos) {
        this.limit = limit;
        this.deadlineNanos = deadlineNanos;
        result.whenComplete((body, error) -> timer.cancel(false));
    }

    /** A handler for one request that starts now: at most {@code limit} bytes, all within {@code timeout}. */
    public static HttpResponse.BodyHandler<byte[]> handler(int limit, Duration timeout) {
        long deadline = System.nanoTime() + nanos(timeout);
        return info -> new BoundedBody(limit, deadline);
    }

    /** Whether a request failed because its answer was over the limit. The HTTP client wraps the exception. */
    public static boolean tooLarge(IOException error) {
        return error instanceof TooLargeException || error.getCause() instanceof TooLargeException;
    }

    /** A long timeout is cut at one year: the deadline is a sum that must not overflow. */
    private static long nanos(Duration timeout) {
        Duration most = Duration.ofDays(365);
        return (timeout.compareTo(most) > 0 ? most : timeout).toNanos();
    }

    @Override
    public CompletionStage<byte[]> getBody() {
        return result;
    }

    @Override
    public void onSubscribe(Flow.Subscription given) {
        if (subscription != null) {
            given.cancel();
            return;
        }
        subscription = given;
        timer.completeOnTimeout(null, Math.max(0, deadlineNanos - System.nanoTime()), TimeUnit.NANOSECONDS)
            .thenRun(() -> fail(new HttpTimeoutException("the response body did not arrive in time")));
        given.request(Long.MAX_VALUE);
    }

    @Override
    public void onNext(List<ByteBuffer> buffers) {
        if (result.isDone()) {
            return;
        }
        for (ByteBuffer buffer : buffers) {
            if ((long) received.size() + buffer.remaining() > limit) {
                fail(new TooLargeException(limit));
                return;
            }
            byte[] chunk = new byte[buffer.remaining()];
            buffer.get(chunk);
            received.writeBytes(chunk);
        }
    }

    @Override
    public void onError(Throwable error) {
        result.completeExceptionally(error);
    }

    @Override
    public void onComplete() {
        result.complete(received.toByteArray());
    }

    private void fail(IOException error) {
        if (result.completeExceptionally(error)) {
            subscription.cancel();
        }
    }
}
