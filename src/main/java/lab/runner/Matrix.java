package lab.runner;

import static lab.runner.Rehearsal.check;

import java.net.*;
import java.net.http.*;
import java.time.Duration;
import java.util.*;
import tools.jackson.databind.*;
import tools.jackson.databind.json.JsonMapper;

final class Matrix {
  static final ObjectMapper JSON = JsonMapper.builder().build();
  private final HttpClient http =
      HttpClient.newBuilder()
          .connectTimeout(Duration.ofSeconds(2))
          .proxy(HttpClient.Builder.NO_PROXY)
          .build();
  private final String origin;
  private final String api;
  private JsonNode clients;

  Matrix(int issuerPort, int apiPort) {
    origin = "http://127.0.0.1:" + issuerPort;
    api = "http://127.0.0.1:" + apiPort + "/tickets/";
  }

  record Reply(int statusCode, String body) {}

  Reply send(String url, String method, String data, String token) throws Exception {
    var request = HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(7));
    if (token != null) request.header("Authorization", "Bearer " + token);
    if (data != null)
      request.header(
          "Content-Type",
          method.equals("DELETE") ? "application/json" : "application/x-www-form-urlencoded");
    var response =
        http.send(
            request
                .method(
                    method,
                    data == null
                        ? HttpRequest.BodyPublishers.noBody()
                        : HttpRequest.BodyPublishers.ofString(data))
                .build(),
            HttpResponse.BodyHandlers.ofInputStream());
    try (var stream = response.body()) {
      var bytes = stream.readNBytes(128 * 1024);
      check(bytes.length < 128 * 1024, "Unexpected response size");
      return new Reply(
          response.statusCode(), new String(bytes, java.nio.charset.StandardCharsets.UTF_8));
    }
  }

  void ready() throws Exception {
    for (int i = 0; i < 100; i++) {
      try {
        var discovery =
            send(origin + "/realms/master/.well-known/openid-configuration", "GET", null, null);
        if (discovery.statusCode() == 200
            && JSON.readTree(discovery.body())
                .path("issuer")
                .asString("")
                .equals(origin + "/realms/master")
            && send(api + UUID.randomUUID(), "GET", null, null).statusCode() == 401) return;
      } catch (java.io.IOException ignored) {
        /* Ports can open before either server is ready. */
      }
      Thread.sleep(1000);
    }
    throw new IllegalStateException("Check the loopback ports and container memory");
  }

  private String token(String realm, String form) throws Exception {
    var response =
        send(origin + "/realms/" + realm + "/protocol/openid-connect/token", "POST", form, null);
    check(response.statusCode() == 200, "Token request rejected");
    String bearer = JSON.readTree(response.body()).path("access_token").asString("");
    check(!bearer.isBlank(), "Missing access token");
    return bearer;
  }

  String admin(String password) throws Exception {
    return token(
        "master",
        "grant_type=password&client_id=admin-cli&username=rehearsal&password=" + password);
  }

  void removeClose(String admin, JsonNode outputs) throws Exception {
    String root = origin + "/admin/realms/tickets/";
    String client = UUID.fromString(outputs.at("/api_id/value").asString()).toString();
    String user = UUID.fromString(outputs.at("/operator_id/value").asString()).toString();
    var role = send(root + "clients/" + client + "/roles/close", "GET", null, admin);
    check(
        role.statusCode() == 200
            && JSON.readTree(role.body()).path("name").asString("").equals("close"),
        "Cannot identify close permission");
    var result =
        send(
            root + "users/" + user + "/role-mappings/clients/" + client,
            "DELETE",
            "[" + role.body() + "]",
            admin);
    check(result.statusCode() == 204, "Mapping removal failed");
  }

  String callerToken(String caller) throws Exception {
    if (caller.equals("missing")) return null;
    boolean audit = caller.equals("wrong-audience");
    String client = audit ? "viewer" : caller;
    String secret = clients.path(client).asString("");
    check(secret.matches("[a-zA-Z0-9._~-]+"), "Unexpected client credential format");
    String jwt =
        token(
            "tickets",
            "grant_type=client_credentials&client_id="
                + client
                + "&client_secret="
                + secret
                + "&scope="
                + (audit ? "audit" : "ticket-api"));
    var claims = JSON.readTree(Base64.getUrlDecoder().decode(jwt.split("\\.")[1]));
    check(
        claims.path("iss").asString("").equals(origin + "/realms/tickets")
            && claims.path("aud").asString("").equals(audit ? "audit" : "ticket-api"),
        "Incorrect token issuer or audience");
    return jwt;
  }

  private String inspect(String url) throws Exception {
    var response = send(url, "GET", null, callerToken("operator"));
    check(
        response.statusCode() == 200 && Set.of("open", "closed").contains(response.body()),
        "Observer could not read ticket");
    return response.body();
  }

  List<Contract> verify(List<Contract> contract, JsonNode outputs) throws Exception {
    clients = outputs.at("/clients/value");
    var failures = new ArrayList<Contract>();
    for (var row : contract) {
      String url = api + UUID.randomUUID();
      check(inspect(url).equals("open"), "Fixture not fresh");
      var read = send(url, "GET", null, callerToken(row.caller()));
      check(read.statusCode() != 200 || read.body().equals("open"), "Unexpected read body");
      var close = send(url + "/close", "POST", null, callerToken(row.caller()));
      var seen = new Contract(row.caller(), read.statusCode(), close.statusCode(), inspect(url));
      if (!seen.equals(row)) failures.add(seen);
      System.out.printf(
          "| %s | %s | %s | %s |%n",
          row.caller(), row.summary(), seen.summary(), seen.equals(row) ? "PASS" : "FAIL");
    }
    return failures;
  }
}
