package io.lumoauth.aauth;

import com.fasterxml.jackson.databind.JsonNode;
import io.lumoauth.Routes;
import io.lumoauth.errors.LumoAuthConfigException;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.internal.HttpTransport;
import io.lumoauth.internal.Json;
import io.lumoauth.support.ContractFiles;
import io.lumoauth.support.FakeServer;
import io.lumoauth.support.FakeServer.Reply;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * AAuth on an organization's custom domain. The AAuth routes are addressed on the domain, without
 * the organization in the path. The AAuth issuer is the exception to the custom domain rule: it
 * keeps the platform form, and the SDK reads it from the issuer metadata document. The cases come
 * from the {@code aauth} section of {@code sdk-contract/vectors/custom-domain.json}. A local server
 * stands in for the custom domain.
 */
class AAuthCustomDomainTest {

    private static final String METADATA_PATH = "/api/v1/.well-known/aauth-issuer";
    private static final String JWKS_PATH = "/api/v1/aauth/jwks.json";
    private static final String RESOURCE = "https://api.example.com";

    private final FakeServer server = new FakeServer();
    /** The local server as a custom domain: http:// is accepted for 127.0.0.1. */
    private final String domain = server.url();
    private final Keypair issuerKey = AAuthKeys.generateKeypair("issuer-1");
    private final Keypair agentKey = AAuthKeys.generateKeypair("agent-1");

    @AfterEach
    void stop() {
        server.close();
    }

    private static JsonNode aauthVector() {
        assumeTrue(ContractFiles.dir().isPresent(), "sdk-contract not found (set LUMO_SDK_CONTRACT)");
        return ContractFiles.load("vectors/custom-domain.json").get("aauth");
    }

    private static JsonNode vector() {
        return ContractFiles.load("vectors/custom-domain.json");
    }

    private AAuthClient.Builder client() {
        return AAuthClient.builder().agentIdentifier("https://agent.example.com").privateKeyPem(agentKey.privateKeyPem())
            .baseUrl("http://127.0.0.1:1").orgId(null).kid("agent-1");
    }

    private void assertNoOrganizationInAnyPath() {
        assertThat(server.requests()).isNotEmpty();
        assertThat(server.requests()).extracting(FakeServer.Recorded::path).allSatisfy(path -> assertThat(path).doesNotContain("/orgs"));
    }

    // ── The contract vector ───────────────────────────────────────────

    @Test
    void theIssuerMetadataAddressInBothForms() {
        JsonNode aauth = aauthVector();
        JsonNode vector = vector();
        HttpTransport platform = new HttpTransport(new HttpTransport.Config(vector.get("platform").get("base_url").asText(),
            vector.get("platform").get("org_id").asText(), null, null, null, null, false, null, null, null));
        HttpTransport custom = new HttpTransport(new HttpTransport.Config(null, null, null, null, null, null, false, null, null,
            vector.get("custom_domain").get("custom_domain").asText()));
        assertThat(platform.baseUrl() + platform.resolve(Routes.AAUTH_ISSUER_METADATA, null).path())
            .isEqualTo(aauth.get("issuer_metadata_url").get("platform").asText());
        assertThat(custom.baseUrl() + custom.resolve(Routes.AAUTH_ISSUER_METADATA, null).path())
            .isEqualTo(aauth.get("issuer_metadata_url").get("custom_domain").asText());
    }

    @Test
    void theIssuerComesFromTheMetadataDocumentAndNeverFromTheDomain() {
        JsonNode aauth = aauthVector();
        JsonNode vector = vector();
        server.on(METADATA_PATH, Reply.json(aauth.get("issuer_metadata_document_on_the_custom_domain").toString()));

        // With a custom domain: the audience that the agent addresses is the platform form.
        AAuthClient onDomain = client().customDomain(domain).build();
        assertThat(onDomain.issuer()).isEqualTo(aauth.get("expected_issuer").get("custom_domain").asText());
        assertThat(onDomain.issuer()).isNotEqualTo(domain).isNotEqualTo(onDomain.baseUrl());
        // Read once from the custom domain, then kept.
        onDomain.issuer();
        assertThat(server.only().path()).isEqualTo(METADATA_PATH);
        assertThat(server.only().header("Authorization")).isNull();

        // Without a custom domain nothing is fetched: base URL and org ID give the issuer, as before.
        server.reset();
        AAuthClient onPlatform = client().customDomain(null).baseUrl(vector.get("platform").get("base_url").asText())
            .orgId(vector.get("platform").get("org_id").asText()).build();
        assertThat(onPlatform.issuer()).isEqualTo(aauth.get("expected_issuer").get("platform").asText());
        assertThat(server.requests()).isEmpty();
    }

    @Test
    void anIssuerThatTheCallerConfiguredIsUsedAsItIs() {
        AAuthClient explicit = client().customDomain(domain).issuer(" https://app.lumoauth.dev/orgs/acme-corp/api/v1 ").build();
        assertThat(explicit.issuer()).isEqualTo("https://app.lumoauth.dev/orgs/acme-corp/api/v1");
        assertThat(server.requests()).isEmpty();
    }

    @Test
    void aMetadataDocumentWithoutAnIssuerIsAnError() {
        server.on(METADATA_PATH, Reply.json(Map.of("aauth_version", "1.0")));
        AAuthClient onDomain = client().customDomain(domain).build();
        assertThatThrownBy(onDomain::issuer).isInstanceOf(LumoAuthValidationException.class).hasMessageContaining("issuer");
        assertThatThrownBy(() -> JwksCache.forCustomDomain(domain).issuer()).isInstanceOf(LumoAuthValidationException.class);
        // The domain is never the fallback.
        assertThatThrownBy(() -> JwksCache.forCustomDomain(domain).verifyOptions(RESOURCE)).isInstanceOf(LumoAuthValidationException.class);
    }

    @Test
    void verificationOnACustomDomainAcceptsThePlatformIssuerAndRefusesTheDomain() {
        JsonNode aauth = aauthVector();
        String accepted = aauth.get("token_with_issuer_accepted_on_a_custom_domain").asText();
        String refused = aauth.get("token_with_issuer_refused_on_a_custom_domain").asText();
        server.on(METADATA_PATH, Reply.json(aauth.get("issuer_metadata_document_on_the_custom_domain").toString()));
        server.on(JWKS_PATH, Reply.json(issuerKey.jwks()));

        JwksCache keys = JwksCache.forCustomDomain(domain);
        assertThat(keys.issuer()).isEqualTo(accepted);

        AAuthClaims claims = AAuthVerifier.verifyAuthToken(authToken(accepted), keys.verifyOptions(RESOURCE));
        assertThat(claims.issuer()).isEqualTo(accepted);
        assertThat(claims.agent()).isEqualTo("https://agent.example.com");

        // A token that names the custom domain as its issuer is refused: the vector's value, and
        // the address of the very domain that this verifier is configured with.
        for (String issuer : new String[] {refused, domain, domain + "/api/v1"}) {
            assertThatThrownBy(() -> AAuthVerifier.verifyAuthToken(authToken(issuer), keys.verifyOptions(RESOURCE))).as(issuer)
                .isInstanceOf(LumoAuthValidationException.class).hasMessageContaining("untrusted issuer");
        }

        // Everything was fetched from the custom domain, once each, without the organization in a path.
        assertThat(server.requests()).extracting(FakeServer.Recorded::path).containsExactlyInAnyOrder(METADATA_PATH, JWKS_PATH);
        assertNoOrganizationInAnyPath();
    }

    @Test
    void aCacheForACustomDomainNeedsADomain() {
        for (String bad : new String[] {null, "", " ", "https://auth.acme.com/orgs/acme-corp", "http://auth.acme.com"}) {
            assertThatThrownBy(() -> JwksCache.forCustomDomain(bad)).as("%s", bad).isInstanceOf(LumoAuthConfigException.class);
        }
    }

    // ── Requests ──────────────────────────────────────────────────────

    @Test
    void anAAuthClientSignsTheCustomDomainAddress() {
        AAuthClient client = client().customDomain(domain).build();
        assertThat(client.orgId()).isEmpty();
        assertThat(client.baseUrl()).isEqualTo(domain);
        assertThat(client.customDomain()).contains(domain);

        server.on("/api/v1/aauth/agent/token", Reply.json(Map.of("request_type", "auth", "auth_token", "AUTH", "expires_in", 900)));
        assertThat(client.requestAuthToken("RES", "read", "AGENT").authToken()).isEqualTo("AUTH");
        FakeServer.Recorded req = server.only();
        assertThat(req.path()).isEqualTo("/api/v1/aauth/agent/token");
        // The signature covers the path that was sent: the one without the organization.
        AAuthClaims.ParsedSignatureInput parsed = AAuthClaims.parseSignatureInput(req.header("Signature-Input"));
        Map<String, String> values = Map.of(
            "@method", "POST", "@authority", domain.replace("http://", ""), "@path", "/api/v1/aauth/agent/token",
            "signature-key", "", "content-digest", req.header("Content-Digest"), "content-type", "application/json", "authorization", "");
        String base = AAuthSigner.buildSignatureBase(parsed.components(), values, parsed.created(), parsed.nonce());
        assertThat(AAuthSigner.verifySignatureBase(base, AAuthClaims.parseSignatureHeader(req.header("Signature")), agentKey.jwk().toPublicKey())).isTrue();

        server.on(METADATA_PATH, Reply.json(Map.of("issuer", "I", "jwks_uri", "J")));
        assertThat(client.discoverIssuer().issuer()).isEqualTo("I");
        server.on(JWKS_PATH, Reply.json(issuerKey.jwks()));
        assertThat(client.jwks().keys()).hasSize(1);
        assertNoOrganizationInAnyPath();
    }

    // ── Helpers ───────────────────────────────────────────────────────

    private String authToken(String issuer) {
        Map<String, Object> header = new LinkedHashMap<>(Map.of("alg", "EdDSA", "typ", "auth+jwt", "kid", "issuer-1"));
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("iss", issuer);
        claims.put("aud", RESOURCE);
        claims.put("exp", Instant.now().getEpochSecond() + 300);
        claims.put("iat", Instant.now().getEpochSecond());
        claims.put("jti", "jti-1");
        claims.put("agent", "https://agent.example.com");
        claims.put("cnf", Map.of("jwk", agentKey.jwk().toMap()));
        String h = b64(Json.encode(header));
        String c = b64(Json.encode(claims));
        return h + "." + c + "." + AAuthSigner.signSignatureBase(h + "." + c, AAuthKeys.loadPrivateKey(issuerKey.privateKeyPem()));
    }

    private static String b64(byte[] data) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(data);
    }
}
