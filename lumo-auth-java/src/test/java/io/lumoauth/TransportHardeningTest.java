package io.lumoauth;

import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import io.lumoauth.aauth.AAuthVerifier;
import io.lumoauth.errors.LumoAuthConfigException;
import io.lumoauth.errors.LumoAuthException;
import io.lumoauth.errors.LumoAuthNetworkException;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.internal.ApiRequest;
import io.lumoauth.support.FakeServer;
import io.lumoauth.support.FakeServer.Reply;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

/** What the transport refuses before a request, what it reads of an answer, and what its errors show. */
class TransportHardeningTest {

    private final FakeServer server = new FakeServer();
    private final LumoAuth lumo = LumoAuth.builder().baseUrl(server.url()).orgId("acme").apiKey("lmk_key").build();

    @AfterEach
    void stop() {
        server.close();
    }

    // ── Path parameters ───────────────────────────────────────────────

    @Test
    void aDotSegmentAsAnIdIsRefusedBeforeAnyRequest() {
        for (String id : List.of(".", "..")) {
            assertThatThrownBy(() -> lumo.jit().status(id)).isInstanceOf(LumoAuthValidationException.class)
                .hasMessageContaining("requestId");
            assertThatThrownBy(() -> lumo.approvals().status(id)).isInstanceOf(LumoAuthValidationException.class)
                .hasMessageContaining("token");
            assertThatThrownBy(() -> lumo.agents().getConnectionToken(id)).isInstanceOf(LumoAuthValidationException.class)
                .hasMessageContaining("connectionId");
            LumoAuth badOrg = LumoAuth.builder().baseUrl(server.url()).orgId(id).apiKey("k").build();
            assertThatThrownBy(() -> badOrg.orgPath("/admin/users")).isInstanceOf(LumoAuthValidationException.class)
                .hasMessageContaining("orgId");
        }
        assertThat(server.requests()).isEmpty();
        // Dots inside an ID are ordinary characters.
        server.on("/orgs/acme/api/v1/jit/request/a..b/status", Reply.json(Map.of("request_id", "a..b", "status", "approved")));
        assertThat(lumo.jit().status("a..b").approved()).isTrue();
    }

    // ── Credentials ───────────────────────────────────────────────────

    @Test
    void aCredentialThatCannotBeAHeaderIsRefusedWithoutItsValue() {
        for (String tail : List.of("\n", "\r\nX-Other: 1", "\u201d", "\u00e9", "\u0000")) {
            String key = "lmk_SECRET" + tail;
            assertNoSecret(catchThrowable(() -> LumoAuth.builder().baseUrl(server.url()).apiKey(key).build()), LumoAuthConfigException.class);
            assertNoSecret(catchThrowable(() -> LumoAuth.builder().baseUrl(server.url()).apiKey(null).accessToken(key).build()),
                LumoAuthConfigException.class);
            LumoAuth provided = LumoAuth.builder().baseUrl(server.url()).apiKey(null).tokenProvider(() -> key).build();
            assertNoSecret(catchThrowable(() -> provided.request("GET", "/x", null, null)), LumoAuthConfigException.class);
            assertNoSecret(catchThrowable(() -> lumo.transport().sendRaw("GET", "/x",
                ApiRequest.empty().header("Authorization", "Bearer " + key))), LumoAuthValidationException.class);
        }
        assertNoSecret(catchThrowable(() -> LumoAuth.builder().baseUrl(server.url()).apiKey(null).clientId("c")
            .clientSecret("SECRET\n").build()), LumoAuthConfigException.class);
        assertNoSecret(catchThrowable(() -> lumo.transport().sendRaw("GET", "/x",
            ApiRequest.empty().header("X-Session", "SECRET\n"))), LumoAuthValidationException.class);
        assertThat(server.requests()).isEmpty();
    }

    private static void assertNoSecret(Throwable thrown, Class<? extends LumoAuthException> type) {
        assertThat(thrown).isInstanceOf(type);
        for (Throwable t = thrown; t != null; t = t.getCause()) {
            assertThat(String.valueOf(t.getMessage())).doesNotContain("SECRET");
        }
    }

    // ── Error text ────────────────────────────────────────────────────

    @Test
    void anErrorNamesTheRouteAndNoSecretOfTheAddress() {
        LumoAuth offline = LumoAuth.builder().baseUrl("http://127.0.0.1:1").orgId("acme").apiKey("k").build();
        assertThatThrownBy(() -> offline.approvals().status("apr_SECRET")).isInstanceOf(LumoAuthNetworkException.class)
            .hasMessageContaining("http://127.0.0.1:1/orgs/acme/").hasMessageContaining("{token}").hasMessageNotContaining("SECRET");
        assertThatThrownBy(() -> offline.jit().status("SECRET")).isInstanceOf(LumoAuthNetworkException.class)
            .hasMessageNotContaining("SECRET");
        assertThatThrownBy(() -> offline.requestRaw("GET", "/files/a?signature=SECRET", null)).isInstanceOf(LumoAuthNetworkException.class)
            .hasMessageContaining("http://127.0.0.1:1/files/a").hasMessageNotContaining("SECRET");
        assertNoSecret(catchThrowable(() -> offline.requestRaw("GET", "/files/{a}?signature=SECRET", null)), LumoAuthValidationException.class);

        server.on("/files/a", Reply.text(200, "not json"));
        assertNoSecret(catchThrowable(() -> lumo.requestNode("GET", "/files/a?signature=SECRET", null)), LumoAuthValidationException.class);
    }

    // ── Answers ───────────────────────────────────────────────────────

    @Test
    void anAnswerOverTheLimitIsRefused() throws Exception {
        byte[] chunk = " ".repeat(64 * 1024).getBytes();
        HttpServer big = raw(HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0), exchange -> {
            boolean keys = exchange.getRequestURI().getPath().endsWith("jwks.json");
            exchange.sendResponseHeaders(200, 0);
            try (OutputStream out = exchange.getResponseBody()) {
                for (int i = 0; i < (keys ? 17 : 513); i++) {
                    out.write(chunk);
                }
            }
        });
        String url = "http://127.0.0.1:" + big.getAddress().getPort();
        try {
            LumoAuth client = LumoAuth.builder().baseUrl(url).orgId("acme").apiKey("k").build();
            assertThatThrownBy(() -> client.requestRaw("GET", "/export", null)).isInstanceOf(LumoAuthNetworkException.class)
                .hasMessageContaining("larger than 33554432 bytes");
            // A key set may have 1 MiB.
            assertThatThrownBy(() -> AAuthVerifier.fetchIssuerJwks(url, null)).isInstanceOf(LumoAuthNetworkException.class)
                .hasMessageContaining("larger than 1048576 bytes");
        } finally {
            big.stop(0);
        }
    }

    @Test
    void theTimeoutCoversTheBody() throws Exception {
        CountDownLatch done = new CountDownLatch(1);
        HttpServer slow = raw(HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0), exchange -> {
            exchange.sendResponseHeaders(200, 0);
            exchange.getResponseBody().write('{');
            exchange.getResponseBody().flush();
            try {
                done.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            exchange.close();
        });
        try {
            LumoAuth client = LumoAuth.builder().baseUrl("http://127.0.0.1:" + slow.getAddress().getPort()).apiKey("k")
                .timeout(Duration.ofMillis(400)).build();
            assertTimeoutPreemptively(Duration.ofSeconds(10), () ->
                assertThatThrownBy(() -> client.requestRaw("GET", "/slow", null)).isInstanceOf(LumoAuthNetworkException.class)
                    .hasMessageContaining("in time"));
        } finally {
            done.countDown();
            slow.stop(0);
        }
    }

    private interface Handler {
        void handle(com.sun.net.httpserver.HttpExchange exchange) throws IOException;
    }

    private static HttpServer raw(HttpServer http, Handler handler) {
        http.createContext("/", handler::handle);
        http.start();
        return http;
    }

    // ── TLS and the generated client ──────────────────────────────────

    @Test
    void skippingTheCertificateCheckAppliesToThisClientOnly(@TempDir Path dir) throws Exception {
        Path store = dir.resolve("server.p12");
        Process keytool = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
            "-genkeypair", "-alias", "s", "-keyalg", "RSA", "-keysize", "2048", "-dname", "CN=other.example",
            "-storetype", "PKCS12", "-keystore", store.toString(), "-storepass", "changeit").redirectErrorStream(true).start();
        assertThat(keytool.waitFor()).isZero();
        KeyStore keys = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(store)) {
            keys.load(in, "changeit".toCharArray());
        }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keys, "changeit".toCharArray());
        KeyStore trusted = KeyStore.getInstance("PKCS12");
        trusted.load(null, null);
        trusted.setCertificateEntry("s", keys.getCertificate("s"));
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(trusted);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);

        HttpsServer https = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        https.setHttpsConfigurator(new HttpsConfigurator(context));
        raw(https, exchange -> {
            exchange.sendResponseHeaders(204, -1);
            exchange.close();
        });
        String url = "https://127.0.0.1:" + https.getAddress().getPort();
        try {
            LumoAuth skipping = LumoAuth.builder().baseUrl(url).apiKey("k").skipCertValidation(true).build();
            assertThat(skipping.requestRaw("GET", "/", null).statusCode()).isEqualTo(204);
            assertThat(System.getProperty("jdk.internal.httpclient.disableHostnameVerification")).isNull();
            // Another client of the process trusts the certificate, and still checks the host name.
            HttpClient other = HttpClient.newBuilder().sslContext(context).build();
            assertThatThrownBy(() -> other.send(HttpRequest.newBuilder(URI.create(url)).build(), HttpResponse.BodyHandlers.discarding()))
                .isInstanceOf(IOException.class);
            LumoAuth checking = LumoAuth.builder().baseUrl(url).apiKey("k").build();
            assertThatThrownBy(() -> checking.requestRaw("GET", "/", null)).isInstanceOf(LumoAuthNetworkException.class);
        } finally {
            https.stop(0);
        }
    }

    @Test
    void theClientForTheGeneratedApiFollowsNoRedirect() {
        LumoAuth following = LumoAuth.builder().baseUrl(server.url()).apiKey("k")
            .httpClient(HttpClient.newBuilder().followRedirects(HttpClient.Redirect.ALWAYS).build()).build();
        assertThat(following.apiClientConfig().httpClient().followRedirects()).isEqualTo(HttpClient.Redirect.NEVER);
        assertThat(lumo.apiClientConfig().httpClient().followRedirects()).isEqualTo(HttpClient.Redirect.NEVER);
    }
}
