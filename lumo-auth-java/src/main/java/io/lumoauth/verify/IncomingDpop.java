package io.lumoauth.verify;

/**
 * What a resource server received with a token, for the DPoP binding check.
 *
 * @param method              the HTTP method of the request
 * @param url                 the full public URL of the request (behind a proxy: the address that the client used)
 * @param proof               the {@code DPoP} request header, or null
 * @param authorizationScheme the scheme of the {@code Authorization} header: {@code DPoP} or {@code Bearer}
 * @param nonce               the nonce that this server expects in the proof, or null when it hands out none
 */
public record IncomingDpop(String method, String url, String proof, String authorizationScheme, String nonce) {

    /** A request without a server nonce. */
    public static IncomingDpop of(String method, String url, String proof, String authorizationScheme) {
        return new IncomingDpop(method, url, proof, authorizationScheme, null);
    }

    @Override
    public String toString() {
        return "IncomingDpop[method=" + method + ", url=" + url + ", proof=" + io.lumoauth.model.Models.secret(proof)
            + ", authorizationScheme=" + authorizationScheme + "]";
    }
}
