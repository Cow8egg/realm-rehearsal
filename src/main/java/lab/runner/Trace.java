package lab.runner;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.*;
import tools.jackson.databind.JsonNode;

/** Read-only walk through Keycloak's admin API that explains how a role reached a token. */
final class Trace {
  private static final int MOST_PATHS = 8;
  private final Surface surface;
  private final Http http;
  private final String token;
  private final Map<String, JsonNode> cache = new HashMap<>();
  private final String defaultRole;

  Trace(Surface surface, Http http, Tokens tokens) throws Exception {
    this.surface = surface;
    this.http = http;
    token = tokens.issue(surface.admin());
    defaultRole = get("").path("defaultRole").path("id").asString("");
  }

  private JsonNode get(String path) throws Exception {
    var known = cache.get(path);
    if (known != null) return known;
    String url = surface.keycloak() + "/admin/realms/" + surface.realm() + path;
    var reply = http.send(url, "GET", null, null, token);
    Problem.require(
        reply.status() == 200,
        "The admin caller got HTTP "
            + reply.status()
            + " reading the realm. It needs view-realm, view-users and view-clients");
    var node = Settings.JSON.readTree(reply.body());
    cache.put(path, node);
    return node;
  }

  private JsonNode client(String clientId) throws Exception {
    var found = get("/clients?clientId=" + URLEncoder.encode(clientId, StandardCharsets.UTF_8));
    Problem.require(found.size() == 1, "Keycloak has no client " + clientId);
    return found.get(0);
  }

  /** A role that exists in the realm but in no declaration is a permission nobody tests. */
  void coverage() throws Exception {
    var live = new TreeSet<String>();
    get(surface.apiClient() == null
            ? "/roles?max=1000"
            : "/clients/" + client(surface.apiClient()).path("id").asString() + "/roles?max=1000")
        .forEach(role -> live.add(role.path("name").asString()));
    live.removeAll(Tokens.builtIn(surface));
    var declared = new TreeSet<>(surface.untestedRoles());
    for (var caller : surface.callers().values()) {
      if (caller.roles() != null) declared.addAll(caller.roles());
    }
    var untested = new TreeSet<>(live);
    untested.removeAll(declared);
    declared.removeAll(live);
    if (!untested.isEmpty())
      throw Problem.input(
          "Roles in Keycloak that no caller declares: "
              + String.join(", ", untested)
              + ". Add a caller for each, or list it under untestedRoles");
    if (!declared.isEmpty())
      throw Problem.input(
          "Declared roles that Keycloak does not have: " + String.join(", ", declared));
  }

  /** Every chain of assignments that gives this user the role. */
  List<String> grants(JsonNode claims, String role) throws Exception {
    String user = "/users/" + id(claims.path("sub").asString(""));
    String name = "user " + get(user).path("username").asString("?");
    var paths = new ArrayList<String>();
    mappings(name, get(user + "/role-mappings"), role, paths);
    for (var membership : get(user + "/groups")) {
      String prefix = name + " > group " + membership.path("path").asString();
      var group = membership;
      while (true) {
        String at = "/groups/" + id(group.path("id").asString(""));
        mappings(prefix, get(at + "/role-mappings"), role, paths);
        String parent = get(at).path("parentId").asString("");
        if (parent.isEmpty()) break;
        group = get("/groups/" + id(parent));
        prefix += " > parent group " + group.path("path").asString();
      }
    }
    return paths;
  }

  /** Every reason the client was allowed to put the role into the token. */
  List<String> passes(JsonNode claims, String role) throws Exception {
    String name = claims.path("azp").asString("");
    var client = client(name);
    String prefix = "client " + name;
    if (client.path("fullScopeAllowed").asBoolean(false))
      return List.of(prefix + " > full scope allowed");
    if (name.equals(surface.apiClient())) return List.of(prefix + " > its own role");
    String at = "/clients/" + id(client.path("id").asString(""));
    var paths = new ArrayList<String>();
    mappings(prefix + " > scope mapping", get(at + "/scope-mappings"), role, paths);
    var requested = List.of(claims.path("scope").asString("").split(" "));
    for (String kind : List.of("default", "optional")) {
      for (var scope : get(at + "/" + kind + "-client-scopes")) {
        String scopeName = scope.path("name").asString();
        if (kind.equals("optional") && !requested.contains(scopeName)) continue;
        mappings(
            prefix + " > client scope " + scopeName,
            get("/client-scopes/" + id(scope.path("id").asString("")) + "/scope-mappings"),
            role,
            paths);
      }
    }
    return paths;
  }

  private void mappings(String prefix, JsonNode mappings, String role, List<String> paths)
      throws Exception {
    for (var assigned : mappings.path("realmMappings"))
      walk(prefix, assigned, role, new HashSet<>(), paths);
    for (var client : mappings.path("clientMappings")) {
      for (var assigned : client.path("mappings"))
        walk(prefix, assigned, role, new HashSet<>(), paths);
    }
  }

  private void walk(
      String prefix, JsonNode role, String wanted, Set<String> seen, List<String> paths)
      throws Exception {
    String id = id(role.path("id").asString(""));
    if (paths.size() >= MOST_PATHS || !seen.add(id)) return;
    boolean ofClient = role.path("clientRole").asBoolean(false);
    String name = role.path("name").asString();
    String owner =
        ofClient
            ? get("/clients/" + id(role.path("containerId").asString("")))
                .path("clientId")
                .asString()
            : null;
    String chain =
        prefix
            + " > "
            + (ofClient
                ? owner + ":" + name
                : (id.equals(defaultRole) ? "default role " : "role ") + name);
    if (name.equals(wanted) && Objects.equals(owner, surface.apiClient())) {
      paths.add(chain);
    } else if (role.path("composite").asBoolean(false)) {
      for (var child : get("/roles-by-id/" + id + "/composites"))
        walk(chain, child, wanted, seen, paths);
    }
    seen.remove(id);
  }

  private static String id(String value) {
    Problem.require(value.matches("[A-Za-z0-9-]{1,64}"), "Keycloak returned an unexpected id");
    return value;
  }
}
