package lab.runner;

import java.net.URI;
import java.nio.file.*;
import java.util.*;
import java.util.function.UnaryOperator;
import tools.jackson.databind.JsonNode;

/**
 * Everything the verifier may talk to: two origins, the callers and the routes. It holds references
 * to credentials, never their values, and it has no access to Terraform. Without apiClient the API
 * is taken to authorize on realm roles.
 */
record Surface(
    String keycloak,
    String realm,
    String issuer,
    String api,
    String apiClient,
    String audience,
    Resource resource,
    Observe observe,
    Map<String, Caller> callers,
    List<Route> routes,
    Caller admin,
    Set<String> untestedRoles,
    int clockSkewSeconds,
    Path contract) {

  static final Set<String> SAFE = Set.of("GET", "HEAD");
  static final Set<String> ATTACKS =
      Set.of("expired", "bad-signature", "edited-claims", "self-signed", "alg-none", "hs256-key");
  private static final Set<String> METHODS =
      Set.of("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE");

  /** Where a credential lives. The value is read at the moment it is needed. */
  record Secret(String kind, String name) {
    String read(UnaryOperator<String> environment) {
      String value;
      try {
        value = kind.equals("env") ? environment.apply(name) : Files.readString(Path.of(name));
      } catch (java.io.IOException | RuntimeException e) {
        throw new Problem(Problem.OPERATIONAL, "Cannot read credential file " + name);
      }
      if (value == null || value.isBlank())
        throw new Problem(Problem.OPERATIONAL, "Credential " + kind + " " + name + " is empty");
      return value.strip();
    }
  }

  /** One way of arriving at the API. roles is null when the owner chose not to declare them. */
  record Caller(
      String name,
      String grant,
      String realm,
      String client,
      Secret secret,
      String user,
      Secret credential,
      String scope,
      String audience,
      String from,
      JsonNode claims,
      Set<String> roles) {
    boolean attack() {
      return from != null;
    }
  }

  record Step(String caller, String method, String path, JsonNode body) {}

  record Route(Step call, List<Step> before) {
    String key() {
      return call.method() + " " + call.path();
    }

    boolean safe() {
      return SAFE.contains(call.method()) && before.isEmpty();
    }

    boolean needsResource() {
      return call.path().contains("{id}");
    }
  }

  /** Fresh random UUID, a fixed id for read-only runs, or a create call with optional delete. */
  record Resource(boolean fresh, String id, Step create, String idFrom, Step delete) {}

  record Observe(Step call, SortedMap<String, String> fields) {}

  static Surface load(Path file, UnaryOperator<String> environment) {
    String text;
    try {
      text = Files.readString(file);
    } catch (java.io.IOException e) {
      throw Problem.input("Cannot read " + file);
    }
    return parse(file, text, environment);
  }

  static Surface parse(Path file, String text, UnaryOperator<String> environment) {
    var root =
        Settings.parse(file.getFileName().toString(), text)
            .object(
                "keycloak",
                "realm",
                "issuer",
                "api",
                "apiClient",
                "audience",
                "allowHttp",
                "contract",
                "resource",
                "observe",
                "callers",
                "routes",
                "admin",
                "untestedRoles",
                "clockSkewSeconds");
    boolean http = root.flag("allowHttp");
    String realm = name(root.at("realm"));
    String audience = root.string("audience", null);
    String keycloak = origin(root.at("keycloak"), environment, http);
    var callers = new LinkedHashMap<String, Caller>();
    root.at("callers")
        .entries()
        .forEach(e -> callers.put(name(e), caller(e.getKey(), e.getValue(), realm, audience)));
    if (callers.isEmpty()) throw root.at("callers").error("declare at least one caller");
    for (var caller : callers.values()) {
      if (!caller.attack()) continue;
      var source = callers.get(caller.from());
      if (source == null || source.attack() || source.grant().equals("none"))
        throw root.at("callers")
            .at(caller.name())
            .error("from must name a caller with a real token");
    }
    var routes = new ArrayList<Route>();
    var keys = new HashSet<String>();
    for (var item : root.list("routes")) {
      item.object("method", "path", "body", "before");
      var before = new ArrayList<Step>();
      for (var step : item.list("before")) before.add(step(step, callers, null));
      var route =
          new Route(
              new Step(null, method(item), path(item.at("path")), item.node().get("body")), before);
      if (!keys.add(route.key())) throw item.error("duplicate route " + route.key());
      routes.add(route);
    }
    if (routes.isEmpty()) throw root.at("routes").error("declare at least one route");
    Observe observe = root.has("observe") ? observe(root.at("observe"), callers) : null;
    if (observe == null && !routes.stream().allMatch(Route::safe))
      throw root.error(
          "observe is required, because a status code alone cannot show a state change");
    Resource resource = root.has("resource") ? resource(root.at("resource"), callers) : null;
    if (resource == null && (observe != null || routes.stream().anyMatch(Route::needsResource)))
      throw root.error("resource is required for paths that contain {id}");
    Caller admin = null;
    if (root.has("admin")) {
      admin = caller("admin", root.at("admin"), realm, null);
      if (admin.attack() || admin.grant().equals("none"))
        throw root.at("admin").error("expected a grant with a real token");
    }
    var untested = root.names("untestedRoles");
    for (var caller : callers.values()) {
      if (caller.roles() != null && !Collections.disjoint(caller.roles(), untested))
        throw root.at("untestedRoles")
            .error("lists a role that caller " + caller.name() + " covers");
    }
    var parent = file.toAbsolutePath().getParent();
    return new Surface(
        keycloak,
        realm,
        root.string("issuer", keycloak + "/realms/" + realm),
        origin(root.at("api"), environment, http),
        root.string("apiClient", null),
        audience,
        resource,
        observe,
        Collections.unmodifiableMap(callers),
        List.copyOf(routes),
        admin,
        untested,
        root.number("clockSkewSeconds", 0, 300),
        parent.resolve(root.string("contract")));
  }

  private static String name(Map.Entry<String, Settings> entry) {
    if (!entry.getKey().matches("[A-Za-z0-9][A-Za-z0-9._-]*"))
      throw entry.getValue().error("caller names use letters, digits, dot, dash and underscore");
    return entry.getKey();
  }

  private static String name(Settings item) {
    if (!item.string().matches("[A-Za-z0-9._-]+")) throw item.error("unsupported realm name");
    return item.string();
  }

  private static String origin(Settings item, UnaryOperator<String> environment, boolean http) {
    String value;
    if (item.node() != null && item.node().isObject()) {
      String variable = item.object("env").string("env");
      value = environment.apply(variable);
      if (value == null) throw item.error("environment variable " + variable + " is not set");
    } else {
      value = item.string();
    }
    try {
      var uri = URI.create(value);
      boolean loopback = Set.of("127.0.0.1", "localhost", "[::1]").contains(uri.getHost());
      if (uri.getHost() == null
          || uri.getUserInfo() != null
          || uri.getQuery() != null
          || uri.getFragment() != null
          || value.endsWith("/")) throw item.error("expected a base URL without trailing slash");
      if ("https".equals(uri.getScheme()) || ("http".equals(uri.getScheme()) && (loopback || http)))
        return value;
      throw item.error(
          "use https. Plain http is accepted for loopback, or with \"allowHttp\": true");
    } catch (IllegalArgumentException e) {
      throw item.error("expected a base URL");
    }
  }

  private static Secret secret(Settings item) {
    if (item.node() != null && item.node().isString())
      throw item.error("holds a literal credential. Use {\"env\": NAME} or {\"file\": PATH}");
    item.object("env", "file");
    if (item.node().size() != 1) throw item.error("expected exactly one of env and file");
    String kind = item.has("env") ? "env" : "file";
    return new Secret(kind, item.string(kind));
  }

  private static Caller caller(String name, Settings item, String realm, String audience) {
    item.object();
    if (item.has("attack")) {
      String attack = item.string("attack");
      if (!ATTACKS.contains(attack))
        throw item.at("attack").error("unknown attack. Known: " + new TreeSet<>(ATTACKS));
      boolean edits = attack.equals("edited-claims");
      if (edits) item.object("attack", "from", "claims").at("claims").object();
      else item.object("attack", "from");
      return new Caller(
          name,
          attack,
          realm,
          null,
          null,
          null,
          null,
          null,
          null,
          item.string("from"),
          item.node().get("claims"),
          null);
    }
    String grant = item.string("grant");
    var keys = new ArrayList<>(List.of("grant"));
    switch (grant) {
      case "none" -> {}
      case "bearer" -> keys.addAll(List.of("token", "audience", "roles"));
      case "client_credentials" ->
          keys.addAll(List.of("client", "secret", "scope", "realm", "audience", "roles"));
      case "password" ->
          keys.addAll(
              List.of(
                  "client", "secret", "user", "password", "scope", "realm", "audience", "roles"));
      default ->
          throw item.at("grant")
              .error("unknown grant. Known: none, bearer, client_credentials, password");
    }
    item.object(keys.toArray(String[]::new));
    boolean token = keys.contains("client");
    boolean password = grant.equals("password");
    return new Caller(
        name,
        grant,
        item.has("realm") ? name(item.at("realm")) : realm,
        token ? item.string("client") : null,
        item.has("secret") || grant.equals("client_credentials") ? secret(item.at("secret")) : null,
        password ? item.string("user") : null,
        password
            ? secret(item.at("password"))
            : grant.equals("bearer") ? secret(item.at("token")) : null,
        item.string("scope", null),
        item.string("audience", audience),
        null,
        null,
        item.has("roles") ? item.names("roles") : null);
  }

  private static String method(Settings item) {
    String method = item.string("method");
    if (!METHODS.contains(method))
      throw item.at("method").error("expected one of " + new TreeSet<>(METHODS));
    return method;
  }

  private static String path(Settings item) {
    String path = item.string();
    if (!path.matches("/([A-Za-z0-9._~%?&=:@+/-]|\\{id\\}|\\{uuid\\})*")
        || path.startsWith("//")
        || path.contains(".."))
      throw item.error("expected an absolute path. Placeholders: {id}, {uuid}");
    return path;
  }

  private static Step step(Settings item, Map<String, Caller> callers, String method) {
    if (method == null) item.object("caller", "method", "path", "body");
    var caller = callers.get(item.string("caller"));
    if (caller == null || caller.attack() || caller.grant().equals("none"))
      throw item.at("caller").error("expected a declared caller with a real token");
    return new Step(
        caller.name(),
        method == null ? method(item) : method,
        path(item.at("path")),
        item.node().get("body"));
  }

  private static Observe observe(Settings item, Map<String, Caller> callers) {
    var fields = new TreeMap<String, String>();
    item.object("caller", "path", "fields")
        .at("fields")
        .entries()
        .forEach(
            e -> {
              if (!e.getKey().matches("[A-Za-z0-9_-]+") || !e.getValue().string().startsWith("/"))
                throw e.getValue()
                    .error("expected a simple name and a JSON pointer such as /state");
              fields.put(e.getKey(), e.getValue().string());
            });
    if (fields.isEmpty()) throw item.at("fields").error("name at least one observed field");
    return new Observe(step(item, callers, "GET"), Collections.unmodifiableSortedMap(fields));
  }

  private static Resource resource(Settings item, Map<String, Caller> callers) {
    item.object("fresh", "id", "create", "delete");
    boolean fresh = item.flag("fresh");
    Step create = null;
    String from = null;
    if (item.has("create")) {
      var call = item.at("create").object("caller", "method", "path", "body", "id");
      create = step(new Settings(call.where(), without(call.node(), "id")), callers, null);
      from = call.string("id");
      if (!from.equals("header:Location") && !from.startsWith("/"))
        throw call.at("id").error("expected a JSON pointer such as /id, or header:Location");
    }
    String id = item.string("id", null);
    if (id != null && !Http.segment(id)) throw item.at("id").error("unsupported characters");
    if (fresh ? id != null || create != null : id == null && create == null)
      throw item.error("use \"fresh\": true, or an existing id, a create call or both");
    if (item.has("delete") && create == null) throw item.at("delete").error("requires create");
    return new Resource(
        fresh,
        id,
        create,
        from,
        item.has("delete") ? step(item.at("delete"), callers, null) : null);
  }

  private static JsonNode without(JsonNode node, String key) {
    var copy = (tools.jackson.databind.node.ObjectNode) node.deepCopy();
    copy.remove(key);
    return copy;
  }
}
