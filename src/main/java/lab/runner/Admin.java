package lab.runner;

import static lab.runner.Problem.require;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import tools.jackson.databind.JsonNode;

/** The only privileged calls the lab makes itself. Loopback only. */
final class Admin {
  private final Http http = new Http();
  final String origin;
  final String api;
  private final String password;

  Admin(int issuerPort, int apiPort, String password) {
    origin = "http://127.0.0.1:" + issuerPort;
    api = "http://127.0.0.1:" + apiPort;
    this.password = password;
  }

  void ready() throws Exception {
    for (int i = 0; i < 100; i++) {
      try {
        String realm = origin + "/realms/master";
        var discovery =
            http.send(realm + "/.well-known/openid-configuration", "GET", null, null, null);
        if (discovery.status() == 200
            && Settings.JSON.readTree(discovery.body()).path("issuer").asString("").equals(realm)
            && http.send(api + "/tickets/" + UUID.randomUUID(), "GET", null, null, null).status()
                == 401) return;
      } catch (java.io.IOException ignored) {
        /* Ports can open before either server is ready. */
      }
      Thread.sleep(1000);
    }
    throw new IllegalStateException("Check the loopback ports and container memory");
  }

  /** Succeeds only against the server that was started with this run's own password. */
  String token() throws Exception {
    var reply =
        http.send(
            origin + "/realms/master/protocol/openid-connect/token",
            "POST",
            "application/x-www-form-urlencoded",
            "grant_type=password&client_id=admin-cli&username=rehearsal&password="
                + URLEncoder.encode(password, StandardCharsets.UTF_8),
            null);
    require(reply.status() == 200, "Token request rejected");
    String bearer = Settings.JSON.readTree(reply.body()).path("access_token").asString("");
    require(!bearer.isBlank(), "Missing access token");
    return bearer;
  }

  void removeClose(JsonNode outputs) throws Exception {
    String root = origin + "/admin/realms/tickets/";
    String client = UUID.fromString(outputs.at("/api_id/value").asString()).toString();
    String user = UUID.fromString(outputs.at("/operator_id/value").asString()).toString();
    String admin = token();
    var role = http.send(root + "clients/" + client + "/roles/close", "GET", null, null, admin);
    require(
        role.status() == 200
            && Settings.JSON.readTree(role.body()).path("name").asString("").equals("close"),
        "Cannot identify close permission");
    var result =
        http.send(
            root + "users/" + user + "/role-mappings/clients/" + client,
            "DELETE",
            "application/json",
            "[" + role.body() + "]",
            admin);
    require(result.status() == 204, "Mapping removal failed");
  }
}
