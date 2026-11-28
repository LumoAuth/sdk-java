package io.lumoauth.mcp;

import io.modelcontextprotocol.client.transport.HttpClientStreamableHttpTransport;
import io.modelcontextprotocol.client.transport.HttpRequestSnapshot;
import io.modelcontextprotocol.client.transport.customizer.McpAsyncHttpClientRequestCustomizer;
import io.modelcontextprotocol.client.transport.customizer.McpHttpClientTransportAuthorizationErrorHandler;
import io.modelcontextprotocol.common.McpTransportContext;
import io.modelcontextprotocol.modern.client.transport.HttpClientMcpTransport;
import io.modelcontextprotocol.modern.client.transport.McpHttpAuthorizationErrorHandler;
import io.modelcontextprotocol.modern.client.transport.McpHttpRequest;
import io.modelcontextprotocol.modern.client.transport.McpHttpRequestCustomizer;
import io.modelcontextprotocol.modern.client.transport.McpHttpRequestHeaders;
import io.modelcontextprotocol.modern.client.transport.McpHttpResponseInfo;
import org.reactivestreams.Publisher;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Map;

/**
 * Plugs {@link McpAuthorization} into the official MCP Java SDK ({@code io.modelcontextprotocol.sdk:mcp},
 * 2.x), so that the SDK's own client reaches a secured MCP server as a LumoAuth agent. This is not a
 * second MCP client: the SDK speaks MCP, this class only adds the credentials.
 *
 * <pre>{@code
 * LumoAgent agent = LumoAgent.fromEnvironment();
 * McpAuthorization auth = McpAuthorization.builder(agent).resource("https://mcp.example.com/mcp").build();
 * HttpClientStreamableHttpTransport transport = LumoAuthMcpTransport
 *     .configure(HttpClientStreamableHttpTransport.builder("https://mcp.example.com").endpoint("/mcp"), auth)
 *     .build();
 * try (McpSyncClient client = McpClient.sync(transport).build()) {
 *     client.initialize();
 *     client.listTools();
 * }
 * }</pre>
 *
 * Each request gets {@code Authorization} (and {@code DPoP} for a bound token) from a request
 * customizer, on Reactor's bounded-elastic scheduler because fetching a token blocks. A 401 goes to an
 * authorization error handler that lets the transport replay the request (at most {@link #MAX_RETRIES}
 * times): after a {@code use_dpop_nonce} challenge, and after a challenge whose
 * {@code resource_metadata} gives the resource or proves the token stale. A 403 is not replayed.
 *
 * <p>Needs the MCP Java SDK on the classpath; the rest of this SDK does not.
 */
public final class LumoAuthMcpTransport {

    /** How often a request is replayed after a 401: once for a nonce, once for a new token. */
    public static final int MAX_RETRIES = 2;

    private LumoAuthMcpTransport() {
    }

    // ── Streamable HTTP transport (io.modelcontextprotocol.client.transport) ──

    /** Adds the request customizer and the authorization error handler to a Streamable HTTP transport builder. */
    public static HttpClientStreamableHttpTransport.Builder configure(HttpClientStreamableHttpTransport.Builder builder,
                                                                      McpAuthorization auth) {
        return builder.addAsyncHttpRequestCustomizer(requestCustomizer(auth))
            .authorizationErrorHandler(authorizationErrorHandler(auth));
    }

    /** A request customizer that sets the agent's credentials on each request. */
    public static McpAsyncHttpClientRequestCustomizer requestCustomizer(McpAuthorization auth) {
        return new McpAsyncHttpClientRequestCustomizer() {
            @Override
            public Publisher<HttpRequest.Builder> customize(HttpRequest.Builder builder, String method, URI endpoint,
                                                            String body, McpTransportContext context) {
                return Mono.fromCallable(() -> {
                    auth.headersFor(method, endpoint).forEach(builder::setHeader);
                    return builder;
                }).subscribeOn(Schedulers.boundedElastic());
            }
        };
    }

    /** An authorization error handler that asks {@link McpAuthorization#onUnauthorized} whether to replay. */
    public static McpHttpClientTransportAuthorizationErrorHandler authorizationErrorHandler(McpAuthorization auth) {
        return new McpHttpClientTransportAuthorizationErrorHandler() {
            @Override
            public Publisher<Boolean> handle(HttpRequestSnapshot request, HttpResponse.ResponseInfo response,
                                             McpTransportContext context) {
                return Mono.fromCallable(() -> auth.onUnauthorized(request.method(), request.requestUri(),
                    response.statusCode(), response.headers().map())).subscribeOn(Schedulers.boundedElastic());
            }

            @Override
            public int maxRetries() {
                return MAX_RETRIES;
            }
        };
    }

    // ── 2026-07-28 transport (io.modelcontextprotocol.modern.client.transport) ──

    /** Adds the request customizer and the authorization error handler to a 2026-07-28 transport builder. */
    public static HttpClientMcpTransport.Builder configure(HttpClientMcpTransport.Builder builder, McpAuthorization auth) {
        return builder.requestCustomizer(modernRequestCustomizer(auth))
            .authorizationErrorHandler(modernAuthorizationErrorHandler(auth));
    }

    /** {@link #requestCustomizer} for the 2026-07-28 transport. */
    public static McpHttpRequestCustomizer modernRequestCustomizer(McpAuthorization auth) {
        return (McpHttpRequest request, McpHttpRequestHeaders headers, McpTransportContext context) -> Mono.<Void>fromRunnable(() -> {
            for (Map.Entry<String, String> header : auth.headersFor(request.httpMethod(), request.uri()).entrySet()) {
                headers.set(header.getKey(), header.getValue());
            }
        }).subscribeOn(Schedulers.boundedElastic());
    }

    /** {@link #authorizationErrorHandler} for the 2026-07-28 transport. */
    public static McpHttpAuthorizationErrorHandler modernAuthorizationErrorHandler(McpAuthorization auth) {
        return new McpHttpAuthorizationErrorHandler() {
            @Override
            public Mono<Boolean> handle(McpHttpRequest request, McpHttpResponseInfo response, McpTransportContext context) {
                return Mono.fromCallable(() -> auth.onUnauthorized(request.httpMethod(), request.uri(), response.statusCode(),
                    response.headers().map())).subscribeOn(Schedulers.boundedElastic());
            }

            @Override
            public int maxRetries() {
                return MAX_RETRIES;
            }
        };
    }
}
