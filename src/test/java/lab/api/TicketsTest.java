package lab.api;

import static org.junit.jupiter.api.Assertions.*;

import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.*;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.*;
import com.sun.net.httpserver.HttpServer;
import java.net.*;
import java.net.http.*;
import java.time.*;
import java.util.*;
import org.junit.jupiter.api.*;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class TicketsTest {
  private static final String ISSUER = "http://127.0.0.1/realms/test";
  private static final String API = "ticket-api";
  private static RSAKey key;
  private static HttpServer identity;
  private static volatile boolean offline;
  @LocalServerPort private int port;
  private final String ticket = "/tickets/" + UUID.randomUUID();
  private final HttpClient http = HttpClient.newHttpClient();

  @DynamicPropertySource
  static void properties(DynamicPropertyRegistry registry) throws Exception {
    key = new RSAKeyGenerator(2048).keyID("test").generate();
    identity = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    identity.createContext(
        "/keys",
        exchange -> {
          var body =
              new JWKSet(key.toPublicJWK())
                  .toString()
                  .getBytes(java.nio.charset.StandardCharsets.UTF_8);
          exchange.sendResponseHeaders(offline ? 503 : 200, body.length);
          try (var output = exchange.getResponseBody()) {
            output.write(body);
          }
        });
    identity.start();
    registry.add("issuer", () -> ISSUER);
    registry.add("keys", () -> "http://127.0.0.1:" + identity.getAddress().getPort() + "/keys");
  }

  @AfterAll
  static void shutdown() {
    identity.stop(0);
  }

  private String sign(
      String issuer, String audience, Integer validity, RSAKey signer, String... roles)
      throws Exception {
    var claims =
        new JWTClaimsSet.Builder()
            .subject("test")
            .issuer(issuer)
            .audience(audience)
            .claim("realm_access", Map.of("roles", List.of("close")))
            .claim(
                "resource_access",
                Map.of(
                    "other",
                    Map.of("roles", List.of("read", "close")),
                    API,
                    Map.of("roles", List.of(roles))));
    if (validity != null) claims.expirationTime(Date.from(Instant.now().plusSeconds(validity)));
    var token =
        new SignedJWT(
            new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(signer.getKeyID()).build(),
            claims.build());
    token.sign(new RSASSASigner(signer));
    return token.serialize();
  }

  private HttpResponse<String> send(String bearer, boolean close) throws Exception {
    var builder =
        HttpRequest.newBuilder(
                URI.create("http://127.0.0.1:" + port + ticket + (close ? "/close" : "")))
            .timeout(Duration.ofSeconds(6));
    if (bearer != null) builder.header("Authorization", "Bearer " + bearer);
    if (close) builder.POST(HttpRequest.BodyPublishers.noBody());
    return http.send(builder.build(), HttpResponse.BodyHandlers.ofString());
  }

  @Test
  void onlyTicketRolesCanChangeState() throws Exception {
    var viewer = sign(ISSUER, API, 60, key, "read");
    assertEquals("open", send(viewer, false).body());
    assertEquals(403, send(viewer, true).statusCode());
    assertEquals("open", send(viewer, false).body());
    assertEquals(204, send(sign(ISSUER, API, 60, key, "close"), true).statusCode());
    assertEquals("closed", send(viewer, false).body());
  }

  @Test
  void rejectsMissingOrInvalidCredentials() throws Exception {
    assertEquals(401, send(null, true).statusCode());
    assertEquals(401, send(sign(ISSUER + "/wrong", API, 60, key, "close"), true).statusCode());
    assertEquals(401, send(sign(ISSUER, "audit", 60, key, "close"), true).statusCode());
    assertEquals(401, send(sign(ISSUER, API, -1, key, "close"), true).statusCode());
    assertEquals(401, send(sign(ISSUER, API, null, key, "close"), true).statusCode());
    var impostor = new RSAKeyGenerator(2048).keyID("test").generate();
    assertEquals(401, send(sign(ISSUER, API, 60, impostor, "close"), true).statusCode());
    assertEquals("open", send(sign(ISSUER, API, 60, key, "read"), false).body());
  }

  @Test
  void signingKeyOutageCannotElevatePrivileges() throws Exception {
    var viewer = sign(ISSUER, API, 60, key, "read");
    assertEquals(200, send(viewer, false).statusCode());
    offline = true;
    try {
      assertEquals(403, send(viewer, true).statusCode());
      var unknown = new RSAKeyGenerator(2048).keyID("unknown").generate();
      int status = send(sign(ISSUER, API, 60, unknown, "close"), true).statusCode();
      assertEquals(401, status);
      assertEquals("open", send(viewer, false).body());
    } finally {
      offline = false;
    }
  }
}
