package zm.iam.security.config;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidationException;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The issuer in a token is Keycloak's public address, which IAM may be unable
 * to reach from its own container. The keys then come from another address and
 * the issuer is still compared.
 */
class InternalJwtDecoderTest {

    /** Nothing listens here: reading it would fail the test. */
    private static final String ISSUER = "http://localhost:1/realms/zm-services";

    private RSAKey key;
    private HttpServer keys;
    private JwtDecoder decoder;

    @BeforeEach
    void serveKeys() throws Exception {
        key = new RSAKeyGenerator(2048).keyID("k").generate();
        byte[] body = new JWKSet(key.toPublicJWK()).toString().getBytes(StandardCharsets.UTF_8);
        keys = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        keys.createContext("/certs", exchange -> {
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        keys.start();
        decoder = SecurityConfig.internalDecoder(ISSUER,
                "http://127.0.0.1:" + keys.getAddress().getPort() + "/certs");
    }

    @AfterEach
    void stop() {
        keys.stop(0);
    }

    @Test
    @DisplayName("The keys come from their own address; the issuer's address is never called")
    void readsKeysFromTheirOwnAddress() throws Exception {
        assertThat(decoder.decode(token(ISSUER)).getClaimAsString("azp")).isEqualTo("ivy-events-be-svc");
    }

    @Test
    @DisplayName("A token of another realm is refused even when its signature is good")
    void anotherIssuerIsRefused() throws Exception {
        String other = token("http://localhost:1/realms/event-app");
        assertThatThrownBy(() -> decoder.decode(other)).isInstanceOf(JwtValidationException.class);
    }

    private String token(String issuer) throws Exception {
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("k").build(),
                new JWTClaimsSet.Builder().issuer(issuer).claim("azp", "ivy-events-be-svc")
                        .expirationTime(Date.from(Instant.now().plusSeconds(60))).build());
        jwt.sign(new RSASSASigner(key));
        return jwt.serialize();
    }
}
