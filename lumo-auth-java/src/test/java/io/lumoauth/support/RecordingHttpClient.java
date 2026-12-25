package io.lumoauth.support;

import io.lumoauth.support.FakeServer.Reply;

import java.io.ByteArrayOutputStream;
import java.net.Authenticator;
import java.net.CookieHandler;
import java.net.ProxySelector;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;

/**
 * An {@link HttpClient} that sends nothing: it records each request with its full URL and answers
 * with the next queued reply. For tests that must see the exact address of a request to a host that
 * a local server cannot stand in for, such as {@code https://auth.tickets.example/oauth/token}.
 */
public final class RecordingHttpClient extends HttpClient {

    /** One recorded request. Header names compare without case. */
    public record Sent(String method, String url, Map<String, String> headers, String body) {
        public String header(String name) {
            return headers.get(name);
        }

        public Map<String, String> form() {
            Map<String, String> out = new TreeMap<>();
            for (String pair : body.split("&")) {
                if (pair.isEmpty()) {
                    continue;
                }
                int eq = pair.indexOf('=');
                out.put(java.net.URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8),
                    java.net.URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8));
            }
            return out;
        }
    }

    /** A queued reply that stands for a host that cannot be reached: the request fails with a connection error. */
    public static final Reply UNREACHABLE = new Reply(-1, "", Map.of());

    private final Deque<Reply> replies = new ArrayDeque<>();
    private final List<Sent> requests = new ArrayList<>();

    private java.util.function.Function<Sent, Reply> responder;

    /** Answers every request from a function of the request, in place of the queue. */
    public synchronized RecordingHttpClient respondWith(java.util.function.Function<Sent, Reply> fn) {
        this.responder = fn;
        return this;
    }

    /** Adds replies: each request consumes one. A request without a reply fails the test. */
    public synchronized RecordingHttpClient queue(Reply... sequence) {
        replies.addAll(List.of(sequence));
        return this;
    }

    public synchronized List<Sent> requests() {
        return List.copyOf(requests);
    }

    public synchronized Sent last() {
        return requests.get(requests.size() - 1);
    }

    public synchronized Sent only() {
        if (requests.size() != 1) {
            throw new AssertionError("expected exactly one request, got " + requests.size());
        }
        return requests.get(0);
    }

    @Override
    @SuppressWarnings("unchecked")
    public <T> HttpResponse<T> send(HttpRequest request, HttpResponse.BodyHandler<T> handler) throws java.io.IOException {
        Map<String, String> headers = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        request.headers().map().forEach((name, values) -> headers.put(name, String.join(",", values)));
        Sent sent = new Sent(request.method(), request.uri().toString(), headers, body(request));
        Reply reply;
        synchronized (this) {
            requests.add(sent);
            reply = responder != null ? responder.apply(sent) : replies.poll();
        }
        if (reply == null) {
            throw new AssertionError("no reply queued for " + sent.method() + " " + sent.url());
        }
        if (reply == UNREACHABLE) {
            throw new java.net.ConnectException("connection refused (test)");
        }
        Map<String, List<String>> answerHeaders = new TreeMap<>();
        reply.headers().forEach((name, value) -> answerHeaders.put(name, List.of(value)));
        // The SDK reads every body as bytes.
        return (HttpResponse<T>) new Answer(request, reply.status(), HttpHeaders.of(answerHeaders, (name, value) -> true),
            reply.body().getBytes(StandardCharsets.UTF_8));
    }

    @Override
    public <T> CompletableFuture<HttpResponse<T>> sendAsync(HttpRequest request, HttpResponse.BodyHandler<T> handler) {
        try {
            return CompletableFuture.completedFuture(send(request, handler));
        } catch (java.io.IOException e) {
            return CompletableFuture.failedFuture(e);
        }
    }

    @Override
    public <T> CompletableFuture<HttpResponse<T>> sendAsync(HttpRequest request, HttpResponse.BodyHandler<T> handler,
                                                            HttpResponse.PushPromiseHandler<T> pushPromiseHandler) {
        return sendAsync(request, handler);
    }

    private static String body(HttpRequest request) {
        if (request.bodyPublisher().isEmpty()) {
            return "";
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        CompletableFuture<Void> done = new CompletableFuture<>();
        request.bodyPublisher().get().subscribe(new Flow.Subscriber<ByteBuffer>() {
            @Override
            public void onSubscribe(Flow.Subscription subscription) {
                subscription.request(Long.MAX_VALUE);
            }

            @Override
            public void onNext(ByteBuffer item) {
                byte[] bytes = new byte[item.remaining()];
                item.get(bytes);
                out.writeBytes(bytes);
            }

            @Override
            public void onError(Throwable throwable) {
                done.completeExceptionally(throwable);
            }

            @Override
            public void onComplete() {
                done.complete(null);
            }
        });
        try {
            done.get(5, TimeUnit.SECONDS);
        } catch (Exception e) {
            throw new AssertionError("could not read the request body", e);
        }
        return out.toString(StandardCharsets.UTF_8);
    }

    private record Answer(HttpRequest request, int statusCode, HttpHeaders headers, byte[] body) implements HttpResponse<byte[]> {
        @Override
        public Optional<HttpResponse<byte[]>> previousResponse() {
            return Optional.empty();
        }

        @Override
        public Optional<SSLSession> sslSession() {
            return Optional.empty();
        }

        @Override
        public URI uri() {
            return request.uri();
        }

        @Override
        public Version version() {
            return Version.HTTP_1_1;
        }
    }

    // ── The settings of a client that follows no redirect ─────────────

    @Override
    public Optional<CookieHandler> cookieHandler() {
        return Optional.empty();
    }

    @Override
    public Optional<Duration> connectTimeout() {
        return Optional.empty();
    }

    @Override
    public Redirect followRedirects() {
        return Redirect.NEVER;
    }

    @Override
    public Optional<ProxySelector> proxy() {
        return Optional.empty();
    }

    @Override
    public SSLContext sslContext() {
        try {
            return SSLContext.getDefault();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public SSLParameters sslParameters() {
        return new SSLParameters();
    }

    @Override
    public Optional<Authenticator> authenticator() {
        return Optional.empty();
    }

    @Override
    public Version version() {
        return Version.HTTP_1_1;
    }

    @Override
    public Optional<Executor> executor() {
        return Optional.empty();
    }
}
