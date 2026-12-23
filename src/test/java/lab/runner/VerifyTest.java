package lab.runner;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.*;
import com.nimbusds.jose.jwk.*;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.*;
import com.sun.net.httpserver.*;
import java.io.*;
import java.net.*;
import java.nio.file.*;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;

/** Runs the real command against a stand-in issuer and an API whose mistakes the test controls. */
class VerifyTest {
  private static final String SECRET = "never-print-this-value";
  @TempDir private Path dir;
  private final List<String> calls = new CopyOnWriteArrayList<>();
  private final Map<String, Boolean> items = new ConcurrentHashMap<>();
  private RSAKey key;
  private HttpServer server;
  private String origin;
  private volatile String accepts = "";
  private volatile int tokenStatus = 200;
  private ByteArrayOutputStream printed;

  @BeforeEach
  void start() throws Exception {
    key = new RSAKeyGenerator(2048).keyID("k1").generate();
    server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    origin = "http://127.0.0.1:" + server.getAddress().getPort();
    String realm = "/realms/r";
    server.createContext(
        realm + "/.well-known/openid-configuration",
        x -> reply(x, 200, "{\"issuer\":\"" + origin + realm + "\"}"));
    server.createContext(
        realm + "/protocol/openid-connect/certs",
        x -> reply(x, 200, new JWKSet(key.toPublicJWK()).toString()));
    server.createContext(realm + "/protocol/openid-connect/token", this::token);
    server.createContext("/admin/realms/r", this::admin);
    server.createContext("/items", this::api);
    server.start();
    write(true);
  }

  @AfterEach
  void stop() {
    server.stop(0);
  }

  private static void reply(HttpExchange x, int status, String body) throws IOException {
    x.getRequestBody().readAllBytes();
    var bytes = body.getBytes(UTF_8);
    x.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
    if (bytes.length > 0) x.getResponseBody().write(bytes);
    x.close();
  }

  private void token(HttpExchange x) throws IOException {
    var form = new String(x.getRequestBody().readAllBytes(), UTF_8);
    if (tokenStatus != 200 || !form.contains("client_secret=" + SECRET)) {
      if (tokenStatus / 100 == 3)
        x.getResponseHeaders().set("Location", origin + "/items/stolen-credentials");
      reply(x, tokenStatus == 200 ? 401 : tokenStatus, "{\"error\":\"unauthorized_client\"}");
      return;
    }
    reply(x, 200, "{\"access_token\":\"" + mint() + "\"}");
  }

  private String mint() throws IOException {
    try {
      var realmRoles = List.of("agent", "lead", "offline_access", "default-roles-r");
      var claims =
          new JWTClaimsSet.Builder()
              .subject("s")
              .claim("azp", "writer")
              .claim("realm_access", Map.of("roles", realmRoles))
              .claim("resource_access", Map.of("api", Map.of("roles", List.of("write"))))
              .expirationTime(Date.from(Instant.now().plusSeconds(60)))
              .build();
      var jwt =
          new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("k1").build(), claims);
      jwt.sign(new RSASSASigner(key));
      return jwt.serialize();
    } catch (JOSEException e) {
      throw new IOException(e);
    }
  }

  /** A realm where agent is granted only inside the composite lead, through a group. */
  private void admin(HttpExchange x) throws IOException {
    String agent = "{\"id\":\"r1\",\"name\":\"agent\"}";
    String lead = "{\"id\":\"r2\",\"name\":\"lead\",\"composite\":true}";
    String everyone = "{\"id\":\"r3\",\"name\":\"default-roles-r\",\"composite\":true}";
    String offline = "{\"id\":\"r4\",\"name\":\"offline_access\"}";
    String body =
        switch (x.getRequestURI().toString().substring("/admin/realms/r".length())) {
          case "" -> "{\"defaultRole\":{\"id\":\"r3\"}}";
          case "/roles?max=1000" -> "[" + String.join(",", agent, lead, everyone, offline) + "]";
          case "/users/s" -> "{\"username\":\"mia\"}";
          case "/users/s/role-mappings" -> "{\"realmMappings\":[" + everyone + "]}";
          case "/users/s/groups" -> "[{\"id\":\"g1\",\"path\":\"/staff\"}]";
          case "/groups/g1" -> "{\"id\":\"g1\",\"path\":\"/staff\"}";
          case "/groups/g1/role-mappings" -> "{\"realmMappings\":[" + lead + "]}";
          case "/roles-by-id/r2/composites" -> "[" + agent + "]";
          case "/roles-by-id/r3/composites" -> "[" + offline + "]";
          case "/clients?clientId=writer" -> "[{\"id\":\"c1\",\"fullScopeAllowed\":false}]";
          case "/clients/c1/scope-mappings" -> "{\"realmMappings\":[" + lead + "]}";
          case "/clients/c1/default-client-scopes", "/clients/c1/optional-client-scopes" -> "[]";
          default -> null;
        };
    reply(x, body == null ? 404 : 200, body == null ? "" : body);
  }

  /** A strict verifier, except for the single forgery named by accepts. */
  private boolean valid(String header) {
    try {
      var jwt = JWTParser.parse(header.substring(7));
      if (jwt instanceof PlainJWT) return accepts.equals("alg-none");
      var signed = (SignedJWT) jwt;
      if (signed.getHeader().getAlgorithm().equals(JWSAlgorithm.HS256)) {
        var pem =
            "-----BEGIN PUBLIC KEY-----\n"
                + Base64.getMimeEncoder(64, new byte[] {'\n'})
                    .encodeToString(key.toRSAPublicKey().getEncoded())
                + "\n-----END PUBLIC KEY-----\n";
        return accepts.equals("hs256-key") && signed.verify(new MACVerifier(pem));
      }
      if (signed.verify(new RSASSAVerifier(key.toRSAPublicKey()))) return true;
      boolean edited = jwt.getJWTClaimsSet().getClaim("extra") != null;
      return accepts.equals(edited ? "edited-claims" : "forged-signature");
    } catch (java.text.ParseException | JOSEException e) {
      return false;
    }
  }

  private void api(HttpExchange x) throws IOException {
    calls.add(x.getRequestMethod());
    String auth = x.getRequestHeaders().getFirst("Authorization");
    if (auth == null || !valid(auth)) {
      reply(x, 401, "");
      return;
    }
    String id = x.getRequestURI().getPath().replaceFirst("/items/?", "");
    switch (x.getRequestMethod()) {
      case "POST" -> {
        items.put("n1", false);
        reply(x, 201, "{\"id\":\"n1\"}");
      }
      case "PUT" -> {
        items.put(id, true);
        reply(x, 204, "");
      }
      case "DELETE" -> {
        items.remove(id);
        reply(x, 204, "");
      }
      default -> {
        Boolean done = id.equals("fixed") ? Boolean.FALSE : items.get(id);
        reply(x, done == null ? 404 : 200, done == null ? "" : "{\"done\":" + done + "}");
      }
    }
  }

  private void write(boolean fixed) throws IOException {
    Files.writeString(dir.resolve("secret"), SECRET + "\n");
    Files.writeString(
        dir.resolve("v.json"),
        """
        {"keycloak": "ORIGIN", "realm": "r", "api": "ORIGIN", "apiClient": "api",
         "contract": "c.csv",
         "resource": {FIXED
           "create": {"caller": "writer", "method": "POST", "path": "/items", "id": "/id"},
           "delete": {"caller": "writer", "method": "DELETE", "path": "/items/{id}"}},
         "observe": {"caller": "writer", "path": "/items/{id}", "fields": {"done": "/done"}},
         "routes": [{"method": "GET", "path": "/items/{id}"},
                    {"method": "PUT", "path": "/items/{id}"}],
         "callers": {
           "writer": {"grant": "client_credentials", "client": "writer",
                      "secret": {"file": "SECRET"}, "roles": ["write"]},
           "none": {"attack": "alg-none", "from": "writer"},
           "hmac": {"attack": "hs256-key", "from": "writer"},
           "own": {"attack": "self-signed", "from": "writer"},
           "bad": {"attack": "bad-signature", "from": "writer"},
           "edit": {"attack": "edited-claims", "from": "writer", "claims": {"extra": 1}}}}
        """
            .replace("ORIGIN", origin)
            .replace("SECRET", dir.resolve("secret").toString())
            .replace("FIXED", fixed ? "\"id\": \"fixed\"," : ""));
    Files.writeString(
        dir.resolve("c.csv"),
        """
        caller,method,path,status,effect
        writer,GET,/items/{id},200,none
        writer,PUT,/items/{id},204,done=true
        none,*,*,401,none
        hmac,*,*,401,none
        own,*,*,401,none
        bad,*,*,401,none
        edit,*,*,401,none
        """);
  }

  private int verify(String... options) {
    var args = new ArrayList<>(List.of("--config", dir.resolve("v.json").toString()));
    args.addAll(List.of(options));
    printed = new ByteArrayOutputStream();
    var out = System.out;
    var err = System.err;
    try (var capture = new PrintStream(printed, true, UTF_8)) {
      System.setOut(capture);
      System.setErr(capture);
      return Verify.main(args.toArray(String[]::new));
    } finally {
      System.setOut(out);
      System.setErr(err);
      assertFalse(printed.toString(UTF_8).contains(SECRET));
      assertFalse(printed.toString(UTF_8).contains("eyJ"), "a token was printed");
    }
  }

  private void prints(String text) {
    assertTrue(printed.toString(UTF_8).contains(text), printed.toString(UTF_8));
  }

  private String host() {
    return origin.substring(7);
  }

  @Test
  void planSendsNothing() {
    assertEquals(0, verify("--plan", "--allow-state-changes", host()));
    assertEquals(List.of(), calls);
    prints("Send      PUT /items/{id} x6");
  }

  @Test
  void withoutOptInOnlyReadsAreSentAndTheRunIsIncomplete() {
    assertEquals(3, verify());
    assertEquals(Set.of("GET"), Set.copyOf(calls));
    prints("6 of 12 rows sent, 0 deviate");
    prints("INCOMPLETE");
  }

  @Test
  void optInMustNameTheConfiguredApi() {
    assertEquals(2, verify("--allow-state-changes", "api.example.test"));
    assertEquals(List.of(), calls);
  }

  @Test
  void wholeContractPassesAndCleansUp() {
    assertEquals(0, verify("--allow-state-changes", host()));
    assertEquals(Map.of(), items);
    prints("12 of 12 rows sent, 0 deviate");
  }

  @Test
  void everyForgeryIsWellFormedEnoughToFoolAVerifierWithThatFlaw() {
    var flaws =
        Map.of(
            "alg-none", List.of("none"),
            "hs256-key", List.of("hmac"),
            "forged-signature", List.of("own", "bad"),
            "edited-claims", List.of("edit"));
    flaws.forEach(
        (flaw, callers) -> {
          accepts = flaw;
          assertEquals(1, verify("--allow-state-changes", host()));
          prints(callers.size() * 2 + " deviate");
          for (var caller : callers) prints("| " + caller + " | **200**, expected 401 |");
          prints("the API did not reject");
        });
  }

  @Test
  void anUndeclaredRoleFailsEvenWhenEveryStatusMatches() throws Exception {
    var file = dir.resolve("v.json");
    Files.writeString(
        file, Files.readString(file).replace("\"roles\": [\"write\"]", "\"roles\": []"));
    assertEquals(1, verify("--allow-state-changes", host()));
    prints("0 deviate");
    prints("token carries write, which is not declared for writer");
  }

  @Test
  void aRedirectNeverReceivesTheCredential() {
    tokenStatus = 307;
    assertEquals(4, verify());
    assertEquals(List.of(), calls);
    prints("Keycloak refused a token for writer: HTTP 307 unauthorized_client");
  }

  @Test
  void readsNeedAnExistingIdWhenCreatingIsOff() throws Exception {
    write(false);
    assertEquals(3, verify());
    assertEquals(List.of(), calls);
    prints("0 of 12 rows sent");
  }

  private void edit(String from, String to) throws IOException {
    var file = dir.resolve("v.json");
    var text = Files.readString(file);
    assertTrue(text.contains(from), from);
    Files.writeString(file, text.replace(from, to));
  }

  /** Switches the file to realm roles and an admin caller. */
  private void realmRoles(String declared, String untested) throws IOException {
    edit("\"apiClient\": \"api\",", "\"untestedRoles\": [" + untested + "],");
    edit("\"roles\": [\"write\"]", "\"roles\": [" + declared + "]");
    edit(
        "\"callers\": {",
        "\"admin\": {\"grant\": \"client_credentials\", \"client\": \"inspector\","
            + " \"secret\": {\"file\": \""
            + dir.resolve("secret")
            + "\"}}, \"callers\": {");
  }

  @Test
  void realmRolesPassWhenDeclaredAndBuiltInRolesAreIgnored() throws Exception {
    realmRoles("\"agent\", \"lead\"", "");
    assertEquals(0, verify("--allow-state-changes", host()));
  }

  @Test
  void anUndeclaredRealmRoleStopsTheRunBeforeAnyProbe() throws Exception {
    realmRoles("\"lead\"", "");
    assertEquals(2, verify("--allow-state-changes", host()));
    prints("no caller declares: agent.");
    assertEquals(List.of(), calls);
  }

  @Test
  void aSurplusRealmRoleIsTracedThroughGroupAndComposite() throws Exception {
    realmRoles("\"lead\"", "\"agent\"");
    assertEquals(1, verify("--allow-state-changes", host()));
    prints("token carries agent, which is not declared for writer");
    prints("granted: user mia > group /staff > role lead > role agent\n");
    prints("let through: client writer > scope mapping > role lead > role agent\n");
  }

  /** Replaces the client credentials with a token obtained elsewhere. */
  private void bearer(String token, String role) throws IOException {
    var file = Files.writeString(dir.resolve("token"), token + "\n");
    edit("\"grant\": \"client_credentials\", \"client\": \"writer\",", "\"grant\": \"bearer\",");
    edit(
        "\"secret\": {\"file\": \"" + dir.resolve("secret") + "\"}, \"roles\": [\"write\"]",
        "\"token\": {\"file\": \"" + file + "\"}, \"roles\": [\"" + role + "\"]");
  }

  @Test
  void aBearerTokenIsUsedAsGiven() throws Exception {
    bearer(mint(), "write");
    tokenStatus = 500; // Keycloak must not be asked for one.
    assertEquals(0, verify("--allow-state-changes", host()));
    prints("12 of 12 rows sent, 0 deviate");
  }

  @Test
  void aBearerTokenWhoseClaimsDifferFromItsDeclaredRolesFails() throws Exception {
    bearer(mint(), "read");
    assertEquals(1, verify("--allow-state-changes", host()));
    prints("0 deviate");
    prints("token carries write, which is not declared for writer");
    prints("token lacks read, which is declared for writer");
  }

  @Test
  void setUpCallsAreAnnouncedWheneverTheyWillBeSent() throws Exception {
    String step = "first PUT /items/{id} as writer";
    edit(
        "{\"method\": \"PUT\", \"path\": \"/items/{id}\"}",
        "{\"method\": \"PUT\", \"path\": \"/items/{id}\", \"before\":"
            + " [{\"caller\": \"writer\", \"method\": \"PUT\", \"path\": \"/items/{id}\"}]}");
    var contract = dir.resolve("c.csv");
    Files.writeString(contract, Files.readString(contract).replace("done=true", "none"));
    assertEquals(0, verify("--allow-state-changes", host()));
    prints(step);
    // One set-up call and one probe for each of the six PUT rows.
    assertEquals(12, Collections.frequency(calls, "PUT"));
    assertEquals(3, verify());
    assertFalse(printed.toString(UTF_8).contains(step));
    assertEquals(0, verify("--plan"));
    prints(step);
  }
}
