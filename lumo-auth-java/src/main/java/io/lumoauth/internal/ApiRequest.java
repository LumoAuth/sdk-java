package io.lumoauth.internal;

import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.BiConsumer;

/**
 * One outbound call. Internal; resources build these.
 *
 * <p>Exactly one body kind applies: {@link #withJson(Object)} is encoded with
 * {@code Content-Type: application/json}, {@link #withRaw(byte[])} is sent verbatim
 * (AAuth signs exact bytes), {@link #withForm(Map)} is sent URL-encoded (OAuth
 * endpoints).
 */
public final class ApiRequest {

    private Object json;
    private byte[] raw;
    private Map<String, String> form;
    private final Map<String, String> query = new LinkedHashMap<>();
    private final Map<String, String> headers = new LinkedHashMap<>();
    private boolean noAuth;
    private boolean noCredentials;
    private boolean external;
    private boolean dpopProof;
    private String dpopToken;
    private BiConsumer<Map<String, String>, Map<String, String>> authenticator;
    private Duration timeout;
    private String traceparent;
    private boolean noRedirects;
    private boolean metadata;
    private String label;

    public static ApiRequest empty() {
        return new ApiRequest();
    }

    public static ApiRequest json(Object body) {
        return new ApiRequest().withJson(body);
    }

    public ApiRequest withJson(Object body) {
        this.json = body;
        return this;
    }

    public ApiRequest withRaw(byte[] body) {
        this.raw = body;
        return this;
    }

    public ApiRequest withForm(Map<String, String> form) {
        this.form = form;
        return this;
    }

    public ApiRequest query(String name, String value) {
        if (value != null) {
            query.put(name, value);
        }
        return this;
    }

    public ApiRequest header(String name, String value) {
        if (value != null) {
            headers.put(name, value);
        }
        return this;
    }

    public ApiRequest headers(Map<String, String> values) {
        if (values != null) {
            headers.putAll(values);
        }
        return this;
    }

    /** Suppresses credential injection (OAuth token endpoints authenticate through the form body). */
    public ApiRequest noAuth() {
        this.noAuth = true;
        return this;
    }

    /**
     * Sends no credential of the client at all: {@link #noAuth()}, and an {@code Authorization} or
     * {@code X-API-Key} header that the client was configured with is left out too. For a request whose
     * only credential is in its form body (a Workload Authorization Grant, or the token that asks for one).
     */
    public ApiRequest noCredentials() {
        this.noAuth = true;
        this.noCredentials = true;
        return this;
    }

    /**
     * Marks a request to an absolute URL that the caller names, outside the configured LumoAuth host.
     * None of the headers that the client was configured with are sent. A redirect is never followed,
     * whatever the HTTP client's own policy is: the 3xx answer is then an API error, so the body is not
     * sent to another address.
     */
    public ApiRequest external() {
        this.external = true;
        return this;
    }

    /**
     * Asks for a DPoP proof without an access token when the transport has a DPoP signer: for the
     * token, PAR and attestation endpoints, where the proof binds what is issued to the key.
     */
    public ApiRequest dpopProof() {
        this.dpopProof = true;
        return this;
    }

    /**
     * Presents this access token instead of the client's credential, on any origin. A {@code bound}
     * token goes out as {@code DPoP} with a proof that carries its {@code ath}: the transport needs a signer.
     */
    public ApiRequest accessToken(String token, boolean bound) {
        header("Authorization", (bound ? "DPoP " : "Bearer ") + token);
        this.dpopToken = bound ? token : null;
        return this;
    }

    /**
     * Client authentication that is applied to each attempt: it adds form fields and headers to copies of
     * the request's own. A request that is sent again (after {@code use_dpop_nonce}) thereby carries a new
     * client assertion or attestation PoP: LumoAuth accepts each {@code jti} once.
     */
    public ApiRequest authenticator(BiConsumer<Map<String, String>, Map<String, String>> value) {
        this.authenticator = value;
        return this;
    }

    public ApiRequest timeout(Duration timeout) {
        this.timeout = timeout;
        return this;
    }

    /**
     * The W3C {@code traceparent} that the caller passed for this one call. The transport sends it when
     * it is valid, and asks its other sources when it is not.
     */
    public ApiRequest traceparent(String value) {
        this.traceparent = value;
        return this;
    }

    /** Follows no redirect, also not one on the origin of the request: the caller gets the 3xx answer. */
    public ApiRequest noRedirects() {
        this.noRedirects = true;
        return this;
    }

    /** Marks a discovery document, a key set or other metadata: the answer may have 1 MiB, not 32 MiB. */
    public ApiRequest metadata() {
        this.metadata = true;
        return this;
    }

    /** What an error message calls the address of this request, for a path that can hold a secret ID. */
    ApiRequest label(String value) {
        this.label = value;
        return this;
    }

    boolean isNoRedirects() {
        return noRedirects;
    }

    int bodyLimit() {
        return metadata ? BoundedBody.METADATA_LIMIT : BoundedBody.DEFAULT_LIMIT;
    }

    String labelValue() {
        return label;
    }

    String traceparentValue() {
        return traceparent;
    }

    Object jsonBody() {
        return json;
    }

    byte[] rawBody() {
        return raw;
    }

    Map<String, String> formBody() {
        return form;
    }

    Map<String, String> queryParams() {
        return query;
    }

    Map<String, String> headerValues() {
        return headers;
    }

    boolean isNoAuth() {
        return noAuth;
    }

    boolean isNoCredentials() {
        return noCredentials;
    }

    boolean isExternal() {
        return external;
    }

    BiConsumer<Map<String, String>, Map<String, String>> authenticatorValue() {
        return authenticator;
    }

    String dpopTokenValue() {
        return dpopToken;
    }

    boolean wantsDpopProof() {
        return dpopProof;
    }

    Duration timeoutOverride() {
        return timeout;
    }
}
