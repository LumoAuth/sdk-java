package io.lumoauth.support;

import io.lumoauth.aauth.Jwks;
import io.lumoauth.jose.SigningKey;
import io.lumoauth.support.FakeServer.Reply;

import java.util.Map;

/** An organization's discovery document and key set on a {@link FakeServer}, with its signing key. */
public final class FakeIssuer {

    public final FakeServer server;
    public final String issuer;
    public final SigningKey key;

    public FakeIssuer(FakeServer server, String orgId, String algorithm) {
        this.server = server;
        String api = "/orgs/" + orgId + "/api/v1";
        this.issuer = server.url() + api;
        this.key = SigningKey.generate(algorithm, orgId + "-" + algorithm.toLowerCase() + "-1");
        server.on(api + "/.well-known/openid-configuration", Reply.json(Map.of("issuer", issuer,
            "jwks_uri", issuer + "/.well-known/jwks.json")));
        server.on(api + "/.well-known/jwks.json", Reply.json(Jwks.of(key.publicJwk())));
    }

    /** A JWT signed with the issuer's key. */
    public String sign(Map<String, Object> header, Map<String, Object> claims) {
        return key.sign(header, claims);
    }
}
