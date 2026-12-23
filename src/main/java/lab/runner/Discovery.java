package lab.runner;

import static java.nio.charset.StandardCharsets.UTF_8;

import java.net.URLEncoder;
import java.security.MessageDigest;
import java.util.*;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.*;

/**
 * Reads a realm with GET requests only and decides what belongs to its owner. Whatever Keycloak
 * created by itself and nobody changed is left out. Whatever cannot be adopted is named.
 */
final class Discovery {
  private static final Map<String, String> BROKERS =
      Map.of(
          "oidc", "oidc",
          "keycloak-oidc", "oidc",
          "google", "oidc_google",
          "github", "oidc_github",
          "facebook", "oidc_facebook",
          "microsoft", "oidc_microsoft",
          "openshift-v4", "oidc_openshift_v4",
          "saml", "saml");

  final Map<String, Item> items = new LinkedHashMap<>();

  /** Ids that other objects refer to, with the expression that replaces them. */
  final Map<String, String> references = new HashMap<>();

  /** Names of built-in objects that adopted ones refer to, with their ids. */
  final SortedMap<String, String> builtInIds = new TreeMap<>();

  final List<String> leftOut = new ArrayList<>();
  final List<String> unsupported = new ArrayList<>();

  /** Fingerprints of what a fresh realm contains, used to notice changed built-in objects. */
  final ObjectNode seen = Settings.JSON.createObjectNode();

  /** One built-in object of each kind, for the defaults of settings the provider lacks. */
  final Map<String, JsonNode> samples = new TreeMap<>();

  private final Adoption adoption;
  private final Http http;
  private final java.util.concurrent.Callable<String> token;
  private final Redactor redactor;
  private final JsonNode baseline;
  private final JsonNode modelled;
  private final Set<String> labels = new HashSet<>();
  private final Map<String, String> clientNames = new HashMap<>();

  Discovery(
      Adoption adoption,
      Http http,
      java.util.concurrent.Callable<String> token,
      Redactor redactor,
      JsonNode baseline,
      JsonNode modelled) {
    this.adoption = adoption;
    this.http = http;
    this.token = token;
    this.redactor = redactor;
    this.baseline = baseline;
    this.modelled = modelled;
  }

  /** Returns null where the credential may not look or the server has no such feature. */
  private JsonNode look(String path) throws Exception {
    String url = adoption.keycloak() + "/admin/realms/" + adoption.realm() + path;
    var reply = http.send(url, "GET", null, null, token.call(), "application/json");
    if (reply.status() == 403 || reply.status() == 404 || reply.status() == 501) return null;
    Problem.require(
        reply.status() == 200, "Keycloak answered HTTP " + reply.status() + " for " + path);
    JsonNode node;
    try {
      node = Settings.JSON.readTree(reply.body());
    } catch (tools.jackson.core.JacksonException e) {
      throw new Problem(Problem.OPERATIONAL, "Keycloak did not answer with JSON for " + path);
    }
    redactor.learn(node);
    return node;
  }

  private JsonNode get(String path, String role) throws Exception {
    var node = look(path);
    if (node == null)
      throw new Problem(
          Problem.OPERATIONAL, "The credential may not read " + path + ". Grant it " + role);
    return node;
  }

  /** Follows paging, so a large realm is read completely. */
  private List<JsonNode> pages(String path, String role) throws Exception {
    var all = new ArrayList<JsonNode>();
    String join = path.contains("?") ? "&" : "?";
    for (int first = 0; ; first += 100) {
      var page = get(path + join + "first=" + first + "&max=100", role);
      page.forEach(all::add);
      if (page.size() < 100) return all;
    }
  }

  private static String encode(String text) {
    return URLEncoder.encode(text, UTF_8).replace("+", "%20");
  }

  private static String text(JsonNode node, String key) {
    return node.path(key).asString("");
  }

  private String label(String type, String name) {
    String plain = name.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]+", "_");
    plain = plain.replaceAll("^_|_$", "");
    if (plain.isEmpty() || Character.isDigit(plain.charAt(0))) plain = "x_" + plain;
    String label = plain;
    for (int i = 2; !labels.add(type + "." + label); i++) label = plain + "_" + i;
    return label;
  }

  private Item add(String file, String kind, String name, String id, String title) {
    String type = "keycloak_" + kind;
    var item = new Item(file, type, label(type, name), adoption.realm() + "/" + id, title);
    items.put(item.address(), item);
    return item;
  }

  private void refer(String id, Item item) {
    references.put(id, item.address() + ".id");
  }

  /** Remembers a built-in object so that generated code can name it instead of repeating its id. */
  private void builtIn(String name, String id) {
    builtInIds.put(name, id);
    references.put(id, "local.built_in[" + Hcl.quote(name) + "]");
  }

  // Ids differ between realms, so compare everything else.
  private JsonNode comparable(JsonNode node) {
    if (node.isObject()) {
      var copy = Settings.JSON.createObjectNode();
      for (var key : new TreeSet<>(node.propertyNames())) {
        if (Set.of("id", "containerId", "secret", "access", "flowId", "parentId", "notBefore")
            .contains(key)) continue;
        copy.set(key, comparable(node.get(key)));
      }
      return copy;
    }
    if (node.isArray()) {
      var parts = new TreeMap<String, JsonNode>();
      for (var each : node) {
        var part = comparable(each);
        parts.put(part.toString(), part);
      }
      return Settings.JSON.createArrayNode().addAll(parts.values());
    }
    if (node.isString())
      return StringNode.valueOf(
          node.asString()
              .replace("/realms/" + adoption.realm() + "/", "/realms/{realm}/")
              .replace("default-roles-" + adoption.realm(), "default-roles-{realm}")
              .replace("/admin/" + adoption.realm() + "/", "/admin/{realm}/"));
    return node;
  }

  /** Whether the object exists in every fresh realm and still looks the way it does there. */
  private boolean untouched(String name, JsonNode node) throws Exception {
    var bytes = comparable(node).toString().getBytes(UTF_8);
    String print =
        HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes), 0, 12);
    seen.put(name, print);
    var expected = baseline.path("objects").path(name);
    if (expected.isMissingNode()) return false;
    // Some defaults depend on realm features, so there can be more than one.
    for (var each : expected) {
      if (!each.asString().equals(print)) continue;
      leftOut.add(name);
      return true;
    }
    return false;
  }

  private boolean known(String name) {
    return baseline.path("objects").has(name);
  }

  /** Names every setting with a value that the provider has no attribute for. */
  private void unmodelled(String kind, String name, JsonNode node) {
    var fields = new HashSet<String>();
    modelled.path(kind).forEach(field -> fields.add(field.asString()));
    var defaults = baseline.path("defaults").path(kind);
    for (var key : node.propertyNames()) {
      var value = node.get(key);
      // Events, mappers, scopes and policies have resources or report lines of their own.
      if (key.toLowerCase(Locale.ROOT).contains("events")
          || Set.of(
                  "enabledEventTypes",
                  "clientPolicies",
                  "clientProfiles",
                  "protocolMappers",
                  "defaultClientScopes",
                  "optionalClientScopes",
                  "defaultGroups",
                  "types",
                  "subGroupCount")
              .contains(key)) continue;
      if (fields.contains(key)
          || Set.of("access", "clientScopeMappings", "scopeMappings", "secret", "composites")
              .contains(key)
          || value.isNull()
          || (value.isNumber() && value.asInt() <= 0)
          || (value.isBoolean() && !value.asBoolean())
          || ((value.isContainer() || value.isString()) && value.isEmpty())
          || (value.isString() && value.asString().isEmpty())) continue;
      if (comparable(value).equals(defaults.path(key))) continue;
      unsupported.add(name + ": the provider has no attribute for \"" + key + "\"");
    }
  }

  void run() throws Exception {
    var realm = get("", "view-realm");
    var item = new Item("realm.tf", "keycloak_realm", "realm", adoption.realm(), "realm");
    items.put(item.address(), item.with("realm", adoption.realm()));
    if (realm.has("requiredCredentials")) ((ObjectNode) realm).remove("requiredCredentials");
    samples.put("realm", comparable(realm));
    unmodelled("realm", "realm", realm);
    events();
    var clients = pages("/clients", "view-clients");
    for (var client : clients) clientNames.put(text(client, "id"), text(client, "clientId"));
    var owned = new LinkedHashMap<String, JsonNode>();
    var details = new HashMap<String, List<JsonNode>>();
    for (var client : clients) {
      String id = text(client, "id");
      String name = text(client, "clientId");
      var roles = pages("/clients/" + id + "/roles?briefRepresentation=false", "view-clients");
      details.put(id, roles);
      if (name.equals("account")) samples.put("client", comparable(client));
      if (known("client " + name) || baseline.path("objects").isEmpty()) {
        var whole = ((ObjectNode) client.deepCopy());
        var described = whole.putArray("roles");
        for (var role : roles) described.add(described(role));
        whole.set("scopeMappings", scopeMappings("/clients/" + id));
        if (untouched("client " + name, whole)) {
          builtIn(name, id);
          for (var role : roles) builtIn(name + ":" + text(role, "name"), text(role, "id"));
          continue;
        }
      }
      owned.put(id, client);
    }
    for (var entry : owned.entrySet()) client(entry.getValue(), details.get(entry.getKey()));
    realmRoles(realm);
    groups();
    clientScopes();
    for (var client : owned.values()) grants(client);
    identityProviders();
    components();
    flows();
    rest();
  }

  private void events() throws Exception {
    var events = look("/events/config");
    if (events == null) unsupported.add("event settings: not visible without view-events");
    else if (!untouched("event settings", events))
      add("realm.tf", "realm_events", "events", "", "event settings");
    var item = items.get("keycloak_realm_events.events");
    if (item != null) realmLevel(item);
  }

  /** Realm-wide objects are imported by the realm's name alone. */
  private void realmLevel(Item item) {
    items.put(
        item.address(), new Item(item.file, item.type, item.label, adoption.realm(), item.title));
  }

  private JsonNode described(JsonNode role) throws Exception {
    var copy = (ObjectNode) role.deepCopy();
    if (role.path("composite").asBoolean(false)) {
      var parts = copy.putArray("parts");
      for (var part : get("/roles-by-id/" + text(role, "id") + "/composites", "view-realm"))
        parts.add(roleName(part));
    }
    return copy;
  }

  private String roleName(JsonNode role) {
    return role.path("clientRole").asBoolean(false)
        ? clientNames.get(text(role, "containerId")) + "/" + text(role, "name")
        : text(role, "name");
  }

  private JsonNode scopeMappings(String owner) throws Exception {
    var names = Settings.JSON.createArrayNode();
    for (var role : assigned(get(owner + "/scope-mappings", "view-clients")))
      names.add(roleName(role));
    return names;
  }

  /** Flattens realm and client role mappings. */
  private static List<JsonNode> assigned(JsonNode mappings) {
    var roles = new ArrayList<JsonNode>();
    mappings.path("realmMappings").forEach(roles::add);
    for (var client : mappings.path("clientMappings")) client.path("mappings").forEach(roles::add);
    return roles;
  }

  private void role(JsonNode role, String prefix) {
    String name = text(role, "name");
    var item =
        add("roles.tf", "role", prefix + name, text(role, "id"), "role " + prefix + name)
            .with("name", name);
    refer(text(role, "id"), item);
    unmodelled("role", item.title, role);
  }

  private void realmRoles(JsonNode realm) throws Exception {
    String standard = text(realm.path("defaultRole"), "id");
    for (var role : pages("/roles?briefRepresentation=false", "view-realm")) {
      String name = text(role, "name");
      if (text(role, "id").equals(standard)) {
        add("roles.tf", "default_roles", "default_roles", standard, "default roles")
            .with("default_roles", List.of());
        references.put(standard, "keycloak_default_roles.default_roles.id");
      } else if (untouched("role " + name, described(role))) {
        builtIn(name, text(role, "id"));
      } else {
        role(role, "");
      }
    }
  }

  private void groups() throws Exception {
    for (var group : pages("/groups?briefRepresentation=false", "view-users")) group(group);
    var defaults = get("/default-groups", "view-realm");
    if (!defaults.isEmpty())
      realmLevel(add("groups.tf", "default_groups", "default_groups", "", "default groups"));
    var item = items.get("keycloak_default_groups.default_groups");
    if (item != null) item.with("group_ids", List.of());
  }

  private void group(JsonNode group) throws Exception {
    String id = text(group, "id");
    String path = text(group, "path");
    var item =
        add("groups.tf", "group", path, id, "group " + path).with("name", text(group, "name"));
    refer(id, item);
    unmodelled("group", item.title, group);
    if (!assigned(get("/groups/" + id + "/role-mappings", "view-users")).isEmpty())
      add("groups.tf", "group_roles", path, id, "roles of group " + path)
          .with("group_id", id)
          .with("role_ids", List.of());
    for (var child : pages("/groups/" + id + "/children?briefRepresentation=false", "view-users"))
      group(child);
  }

  private void client(JsonNode client, List<JsonNode> roles) throws Exception {
    String id = text(client, "id");
    String name = text(client, "clientId");
    boolean saml = text(client, "protocol").equals("saml");
    var item =
        add("clients.tf", saml ? "saml_client" : "openid_client", name, id, "client " + name)
            .with("client_id", name);
    if (!saml)
      item.with(
          "access_type",
          client.path("bearerOnly").asBoolean(false)
              ? "BEARER-ONLY"
              : client.path("publicClient").asBoolean(false) ? "PUBLIC" : "CONFIDENTIAL");
    refer(id, item);
    unmodelled("client", item.title, client);
    for (var role : roles) role(role, name + ":");
    mappers("clients.tf", client, "client/" + id, "client_id", id, item.title);
    if (client.path("authorizationServicesEnabled").asBoolean(false))
      unsupported.add(item.title + ": authorization resources, scopes, policies and permissions");
    assignments("clients.tf", name, "client/" + adoption.realm() + "/" + id, item.title)
        .with("client_id", id);
  }

  /** Default and optional scopes of a client or of the realm. */
  private Item assignments(String file, String name, String id, String owner) {
    String type = "keycloak_client_scope_assignments";
    var item = new Item(file, type, label(type, name), id, "client scopes of " + owner);
    items.put(item.address(), item);
    return item.with("default_scopes", List.of()).with("optional_scopes", List.of());
  }

  private void mappers(
      String file, JsonNode owner, String path, String key, String id, String title) {
    for (var mapper : owner.path("protocolMappers")) {
      String name = text(mapper, "name");
      add(
              file,
              "generic_protocol_mapper",
              title.replaceFirst("^[a-z ]+ ", "") + "_" + name,
              path + "/" + text(mapper, "id"),
              "mapper " + name + " of " + title)
          .with(key, id)
          .with("name", name)
          .with("protocol", text(mapper, "protocol"))
          .with("protocol_mapper", text(mapper, "protocolMapper"))
          .with("config", mapper.path("config"));
    }
  }

  /** Role scope mappings, and what the client's own service account may do. */
  private void grants(JsonNode client) throws Exception {
    String id = text(client, "id");
    String name = text(client, "clientId");
    scopeRoles("clients.tf", "client", "/clients/" + id, "client_id", id, name);
    if (!client.path("serviceAccountsEnabled").asBoolean(false)) return;
    String user = text(get("/clients/" + id + "/service-account-user", "view-clients"), "id");
    references.put(user, references.get(id).replaceAll("id$", "service_account_user_id"));
    boolean standard = false;
    for (var role : assigned(get("/users/" + user + "/role-mappings", "view-users"))) {
      String roleName = roleName(role);
      if (roleName.equals("default-roles-" + adoption.realm())) {
        standard = true;
        continue;
      }
      boolean ofClient = role.path("clientRole").asBoolean(false);
      String owner = text(role, "containerId");
      var item =
          add(
                  "clients.tf",
                  ofClient
                      ? "openid_client_service_account_role"
                      : "openid_client_service_account_realm_role",
                  name + "_" + roleName,
                  user + "/" + (ofClient ? owner + "/" : "") + text(role, "id"),
                  "role " + roleName + " of the service account of " + name)
              .with("service_account_user_id", user)
              .with("role", text(role, "name"));
      if (ofClient) item.with("client_id", owner);
    }
    if (!standard)
      unsupported.add("service account of " + name + ": the default role was taken away from it");
    if (!get("/users/" + user + "/groups", "view-users").isEmpty())
      unsupported.add("service account of " + name + ": its group memberships");
  }

  private void scopeRoles(String file, String kind, String path, String key, String id, String name)
      throws Exception {
    for (var role : assigned(get(path + "/scope-mappings", "view-clients"))) {
      String roleName = roleName(role);
      add(
              file,
              "generic_role_mapper",
              name + "_" + roleName,
              kind
                  + "/"
                  + id
                  + "/scope-mappings/"
                  + text(role, "containerId")
                  + "/"
                  + text(role, "id"),
              "role " + roleName + " in the scope of " + name)
          .with(key, id)
          .with("role_id", text(role, "id"));
    }
  }

  private void clientScopes() throws Exception {
    for (var scope : get("/client-scopes", "view-clients")) {
      String id = text(scope, "id");
      String name = text(scope, "name");
      if (name.equals("profile")) samples.put("scope", comparable(scope));
      var whole = (ObjectNode) scope.deepCopy();
      whole.set("scopeMappings", scopeMappings("/client-scopes/" + id));
      if (untouched("client scope " + name, whole)) continue;
      boolean saml = text(scope, "protocol").equals("saml");
      var item =
          add(
                  "scopes.tf",
                  saml ? "saml_client_scope" : "openid_client_scope",
                  name,
                  id,
                  "client scope " + name)
              .with("name", name);
      refer(id, item);
      unmodelled("scope", item.title, scope);
      mappers("scopes.tf", scope, "client-scope/" + id, "client_scope_id", id, item.title);
      scopeRoles("scopes.tf", "client-scope", "/client-scopes/" + id, "client_scope_id", id, name);
    }
    boolean standard = true;
    for (String kind : List.of("default", "optional")) {
      var given = get("/default-" + kind + "-client-scopes", "view-realm");
      var names = Settings.JSON.createArrayNode();
      given.forEach(scope -> names.add(text(scope, "name")));
      standard &= untouched(kind + " client scopes of the realm", names);
    }
    if (standard) return;
    leftOut.removeIf(name -> name.endsWith("client scopes of the realm"));
    assignments("scopes.tf", "realm", "realm/" + adoption.realm(), "the realm");
  }

  private void identityProviders() throws Exception {
    for (var broker : pages("/identity-provider/instances", "view-identity-providers")) {
      String alias = text(broker, "alias");
      String title = "identity provider " + alias;
      String kind = BROKERS.get(text(broker, "providerId"));
      var config = broker.path("config");
      if (kind == null) {
        unsupported.add(title + ": type " + text(broker, "providerId"));
        continue;
      }
      var item = add("identity.tf", kind + "_identity_provider", alias, alias, title);
      references.put("alias:" + alias, item.address() + ".alias");
      if (kind.equals("saml"))
        item.with("alias", alias)
            .with("entity_id", text(config, "entityId"))
            .with("single_sign_on_service_url", text(config, "singleSignOnServiceUrl"));
      else {
        // The mask means "keep the stored secret". The provider insists on some value.
        item.with("client_id", text(config, "clientId")).with("client_secret", Redactor.MASK);
        if (kind.equals("oidc"))
          item.with("alias", alias)
              .with("authorization_url", text(config, "authorizationUrl"))
              .with("token_url", text(config, "tokenUrl"));
      }
      unmodelled("idp", title, broker);
      for (var mapper :
          get(
              "/identity-provider/instances/" + encode(alias) + "/mappers",
              "view-identity-providers"))
        add(
                "identity.tf",
                "custom_identity_provider_mapper",
                alias + "_" + text(mapper, "name"),
                alias + "/" + text(mapper, "id"),
                "mapper " + text(mapper, "name") + " of " + title)
            .with("name", text(mapper, "name"))
            .with("identity_provider_alias", alias)
            .with("identity_provider_mapper", text(mapper, "identityProviderMapper"));
    }
  }

  private void components() throws Exception {
    var directories = new ArrayList<JsonNode>();
    var parents = new HashMap<String, String>();
    var all = get("/components", "view-realm");
    for (var part : all) {
      String provider = text(part, "providerId");
      if (text(part, "providerType").endsWith("UserStorageProvider")) {
        if (provider.equals("ldap")) directories.add(part);
        else unsupported.add("user federation " + text(part, "name") + ": type " + provider);
      }
    }
    for (var directory : directories) {
      String id = text(directory, "id");
      String name = text(directory, "name");
      var config = directory.path("config");
      boolean bind = config.has("bindCredential");
      parents.put(id, name);
      // The import id could carry the real password. The mask makes Keycloak keep its own.
      var item =
          add(
                  "identity.tf",
                  "ldap_user_federation",
                  name,
                  id + (bind ? "/" + Redactor.MASK : ""),
                  "user federation " + name)
              .with("name", name)
              .with("connection_url", first(config, "connectionUrl"))
              .with("rdn_ldap_attribute", first(config, "rdnLDAPAttribute"))
              .with("username_ldap_attribute", first(config, "usernameLDAPAttribute"))
              .with("uuid_ldap_attribute", first(config, "uuidLDAPAttribute"))
              .with("users_dn", first(config, "usersDn"))
              .with(
                  "user_object_classes", List.of(first(config, "userObjectClasses").split(", *")));
      if (bind)
        item.with("bind_dn", first(config, "bindDn")).with("bind_credential", Redactor.MASK);
      refer(id, item);
    }
    for (var part : all) {
      String type = text(part, "providerType");
      String name = text(part, "name");
      String parent = parents.get(text(part, "parentId"));
      if (parent != null)
        add(
                "identity.tf",
                "ldap_custom_mapper",
                parent + "_" + name,
                text(part, "parentId") + "/" + text(part, "id"),
                "mapper " + name + " of user federation " + parent)
            .with("name", name)
            .with("ldap_user_federation_id", text(part, "parentId"))
            .with("provider_id", text(part, "providerId"))
            .with("provider_type", type);
      else if (type.endsWith("KeyProvider")) {
        if (known("key provider " + name + " " + text(part, "providerId")))
          leftOut.add("key provider " + name);
        else unsupported.add("key provider " + name + ": keys stay in Keycloak");
        seen.put("key provider " + name + " " + text(part, "providerId"), "present");
      } else if (type.endsWith("ClientRegistrationPolicy")) {
        String kind = text(part, "subType");
        if (!untouched("client registration policy " + kind + " " + name, part))
          unsupported.add("client registration policy " + name + " (" + kind + ")");
      } else if (!type.endsWith("UserStorageProvider")
          && !type.endsWith("LDAPStorageMapper")
          && !type.endsWith("UserProfileProvider")) {
        unsupported.add("component " + name + " of type " + type);
      }
    }
  }

  private static String first(JsonNode config, String key) {
    return config.path(key).path(0).asString("");
  }

  private void flows() throws Exception {
    for (var flow : get("/authentication/flows", "view-realm")) {
      String alias = text(flow, "alias");
      var steps = get("/authentication/flows/" + encode(alias) + "/executions", "view-realm");
      if (flow.path("builtIn").asBoolean(false)) {
        var whole = (ObjectNode) flow.deepCopy();
        whole.set("steps", steps);
        if (!untouched("flow " + alias, whole))
          unsupported.add("built-in flow " + alias + ": it was changed. Copy it to manage it");
        continue;
      }
      var item =
          add("flows.tf", "authentication_flow", alias, text(flow, "id"), "flow " + alias)
              .with("alias", alias);
      refer(text(flow, "id"), item);
      references.put("flow:" + alias, item.address() + ".alias");
      var parents = new ArrayList<>(List.of(alias));
      for (var step : steps) {
        int level = step.path("level").asInt(0);
        while (parents.size() > level + 1) parents.removeLast();
        String parent = parents.getLast();
        String name = text(step, "displayName");
        if (step.path("authenticationFlow").asBoolean(false)) {
          var part =
              add(
                      "flows.tf",
                      "authentication_subflow",
                      name,
                      parent + "/" + text(step, "flowId"),
                      "subflow " + name + " of " + alias)
                  .with("alias", name)
                  .with("parent_flow_alias", parent);
          references.put("flow:" + name, part.address() + ".alias");
          parents.add(name);
          continue;
        }
        String provider = text(step, "providerId");
        var part =
            add(
                    "flows.tf",
                    "authentication_execution",
                    parent + "_" + provider,
                    parent + "/" + text(step, "id"),
                    "step " + provider + " of " + parent)
                .with("parent_flow_alias", parent)
                .with("authenticator", provider);
        refer(text(step, "id"), part);
        String settings = text(step, "authenticationConfig");
        if (settings.isEmpty()) continue;
        var config = get("/authentication/config/" + settings, "view-realm");
        String title = "settings " + text(config, "alias") + " of step " + provider;
        var secret = secretKey(config.path("config"));
        if (secret != null) {
          unsupported.add(
              title + ": \"" + secret + "\" is a secret the provider would show in code");
          continue;
        }
        add(
                "flows.tf",
                "authentication_execution_config",
                text(config, "alias"),
                text(step, "id") + "/" + settings,
                title)
            .with("alias", text(config, "alias"))
            .with("execution_id", text(step, "id"))
            .with("config", config.path("config"));
      }
    }
    for (var action : get("/authentication/required-actions", "view-realm")) {
      String alias = text(action, "alias");
      if (!untouched("required action " + alias, action))
        add("flows.tf", "required_action", alias, alias, "required action " + alias)
            .with("alias", alias);
    }
  }

  private static String secretKey(JsonNode config) {
    for (var key : config.propertyNames()) if (Redactor.secret(key, config.get(key))) return key;
    return null;
  }

  private void rest() throws Exception {
    var profile = look("/users/profile");
    if (profile == null) unsupported.add("user profile: not visible without view-users");
    else if (!untouched("user profile", profile))
      unsupported.add("user profile: it was changed, and the provider cannot import one");
    for (var locale : get("/localization", "view-realm"))
      add(
              "realm.tf",
              "realm_localization",
              locale.asString(),
              locale.asString(),
              "texts in " + locale.asString())
          .with("locale", locale.asString());
    var organizations = look("/organizations?first=0&max=1000&briefRepresentation=false");
    if (organizations == null)
      leftOut.add("organizations (switched off, or not visible without view-organizations)");
    else
      for (var each : organizations)
        add(
                "identity.tf",
                "organization",
                text(each, "name"),
                text(each, "id"),
                "organization " + text(each, "name"))
            .with("name", text(each, "name"))
            .with("domain", each.path("domains"));
    for (String kind : List.of("profiles", "policies")) {
      var policies = look("/client-policies/" + kind);
      if (policies == null) continue;
      for (var policy : policies.path(kind))
        unsupported.add(
            "client policy " + kind.replaceAll("ies$", "y") + " " + text(policy, "name"));
    }
    var workflows = look("/workflows");
    if (workflows == null)
      unsupported.add("workflows: Keycloak shows them only to accounts that may change the realm");
    else for (var each : workflows) unsupported.add("workflow " + text(each, "name"));
  }

  /** Values of settings without a provider attribute in a fresh realm. Used for the baseline. */
  static ObjectNode defaults(JsonNode modelled, Map<String, JsonNode> samples) {
    var all = Settings.JSON.createObjectNode();
    samples.forEach(
        (kind, node) -> {
          var fields = new HashSet<String>();
          modelled.path(kind).forEach(field -> fields.add(field.asString()));
          var kept = all.putObject(kind);
          for (var key : node.propertyNames())
            if (!fields.contains(key) && !Set.of("id", "protocolMappers").contains(key))
              kept.set(key, node.get(key));
        });
    return all;
  }
}
