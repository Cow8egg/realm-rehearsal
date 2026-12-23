package lab.runner;

import java.io.IOException;
import java.nio.file.*;
import java.util.*;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * Lets the provider say what it read. Each plan lists the attributes that differ from the code, and
 * those values go into the code until no difference is left. Defaults therefore never appear.
 */
final class Generator {
  private static final Pattern EXPECTED = Pattern.compile("expected ([a-z0-9_]+) to be");
  private final Discovery discovery;
  private final Adoption adoption;
  private final JsonNode schema;
  private final Redactor redactor;
  private final Set<String> tried = new HashSet<>();

  Generator(Discovery discovery, Adoption adoption, JsonNode schema, Redactor redactor) {
    this.discovery = discovery;
    this.adoption = adoption;
    this.schema = schema;
    this.redactor = redactor;
    for (var item : discovery.items.values()) {
      if (item.type.equals("keycloak_realm")) continue;
      boolean longName = block(item).path("attributes").has("realm_id");
      item.config.put(longName ? "realm_id" : "realm", adoption.realm());
    }
  }

  int size() {
    return discovery.items.size();
  }

  private JsonNode block(Item item) {
    return schema.path(item.type).path("block");
  }

  void write(Path directory) throws IOException {
    var files = new TreeMap<String, StringBuilder>();
    for (var name : List.of("realm", "roles", "clients", "scopes", "groups", "identity", "flows"))
      files.put(name + ".tf", new StringBuilder());
    var imports =
        new StringBuilder("# Each block takes over an existing object. None creates one.\n");
    for (var item : discovery.items.values()) {
      files.get(item.file).append(render(item)).append('\n');
      imports.append(
          "import {\n  to = %s\n  id = %s\n}\n".formatted(item.address(), Hcl.quote(item.id)));
    }
    var all = new StringBuilder();
    files.values().forEach(all::append);
    var used = new StringBuilder();
    discovery.builtInIds.forEach(
        (name, id) -> {
          if (all.indexOf("local.built_in[" + Hcl.quote(name) + "]") >= 0)
            used.append("    ")
                .append(Hcl.quote(name))
                .append(" = ")
                .append(Hcl.quote(id))
                .append('\n');
        });
    if (!used.isEmpty())
      files
          .get("roles.tf")
          .insert(
              0,
              "# Objects Keycloak created. They are referred to, not managed.\n"
                  + "locals {\n  built_in = {\n"
                  + used
                  + "  }\n}\n\n");
    files.put("imports.tf", imports);
    for (var file : files.entrySet()) {
      var path = directory.resolve(file.getKey());
      if (file.getValue().isEmpty()) {
        Files.deleteIfExists(path);
        continue;
      }
      if (redactor.found(file.getValue().toString()))
        throw new Problem(
            Problem.OPERATIONAL,
            "A secret would have appeared in " + file.getKey() + ". Nothing was written");
      Files.writeString(path, file.getValue());
    }
  }

  private String reference(Item item, String key, String value) {
    String found =
        switch (key) {
          case "realm_id", "realm" ->
              value.equals(adoption.realm()) ? "keycloak_realm.realm.id" : null;
          case "parent_flow_alias" -> discovery.references.get("flow:" + value);
          case "identity_provider_alias" -> discovery.references.get("alias:" + value);
          default -> discovery.references.get(value);
        };
    // An object cannot refer to itself, and the realm comes before everything else.
    if (found == null
        || found.startsWith(item.address() + ".")
        || item.type.equals("keycloak_realm")) return null;
    return found;
  }

  private String render(Item item) {
    var text = new StringBuilder();
    text.append("resource \"%s\" \"%s\" {\n".formatted(item.type, item.label));
    var blocks = block(item).path("block_types");
    for (var key : item.config.propertyNames()) {
      if (!blocks.has(key)) attribute(item, key, item.config.get(key), "  ", text);
    }
    for (var key : item.config.propertyNames()) {
      if (blocks.has(key)) block(item, key, item.config.get(key), blocks.path(key), "  ", text);
    }
    if (!item.ignored.isEmpty())
      text.append("  lifecycle {\n    ignore_changes = [")
          .append(String.join(", ", item.ignored))
          .append("]\n  }\n");
    return text.append("}\n").toString();
  }

  private void attribute(Item item, String key, JsonNode value, String indent, StringBuilder text) {
    text.append(indent).append(key).append(" = ");
    text.append(
        Hcl.value(key, value, (name, id) -> reference(item, name, id), indent.substring(2)));
    text.append('\n');
  }

  private void block(
      Item item, String name, JsonNode values, JsonNode type, String indent, StringBuilder text) {
    var attributes = type.path("block").path("attributes");
    var nested = type.path("block").path("block_types");
    for (var value : values) {
      text.append(indent).append(name).append(" {\n");
      for (var key : value.propertyNames()) {
        var each = value.get(key);
        // An empty text in a block means "not set", and some pairs may not be half set.
        if (each.isNull() || (each.isString() && each.asString().isEmpty())) continue;
        if (nested.has(key)) {
          block(item, key, each, nested.path(key), indent + "  ", text);
          continue;
        }
        var kind = attributes.path(key);
        boolean settable = kind.path("optional").asBoolean() || kind.path("required").asBoolean();
        if (settable && !kind.has("deprecated")) attribute(item, key, each, indent + "  ", text);
      }
      text.append(indent).append("}\n");
    }
  }

  /** Copies differences into the code. Returns true when the plan imports and nothing else. */
  boolean settle(JsonNode plan) {
    boolean clean = true;
    int imports = 0;
    for (var each : plan.path("resource_changes")) {
      var change = each.path("change");
      var item = discovery.items.get(each.path("address").asString());
      Problem.require(item != null, "The plan contains an object that was not generated");
      if (change.has("importing")) imports++;
      if (complete(item, change)) clean = false;
      var actions = change.path("actions");
      if (actions.size() == 1 && actions.get(0).asString().equals("no-op")) continue;
      clean = false;
      adjust(item, change);
    }
    Problem.require(!clean || imports == size(), "The plan does not import every object");
    return clean;
  }

  /**
   * The provider accepts whatever Keycloak has for some attributes, redirect addresses and login
   * flows among them. A plan shows no difference there, so write them down or drift goes unseen.
   */
  private boolean complete(Item item, JsonNode change) {
    if (!tried.add(item.address())) return false;
    var before = change.path("before");
    boolean added = false;
    for (var attribute : block(item).path("attributes").properties()) {
      String key = attribute.getKey();
      var kind = attribute.getValue();
      var value = before.path(key);
      if (!kind.path("computed").asBoolean()
          || !kind.path("optional").asBoolean()
          || kind.has("deprecated")
          || kind.path("sensitive").asBoolean()
          || Set.of("id", "realm_id", "realm", "realm_internal_id").contains(key)
          || item.config.has(key)
          || value.isMissingNode()
          || value.isNull()
          || (value.isString() && value.asString().isEmpty())
          || (value.isObject() && exposes(value))) continue;
      item.config.set(key, value);
      item.extra.add(key);
      added = true;
    }
    return added;
  }

  private void adjust(Item item, JsonNode change) {
    var before = change.path("before");
    var after = change.path("after");
    var hidden = change.path("before_sensitive");
    var attributes = block(item).path("attributes");
    var blocks = block(item).path("block_types");
    boolean progress = false;
    for (var key : before.propertyNames()) {
      var value = before.get(key);
      // The internal id is a second name for the realm. The provider accepts only one.
      if (value.equals(after.path(key)) || Set.of("id", "realm_internal_id").contains(key))
        continue;
      var kind = attributes.path(key);
      boolean settable =
          blocks.has(key) || kind.path("optional").asBoolean() || kind.path("required").asBoolean();
      if (!settable) continue;
      boolean first = tried.add(item.address() + "." + key);
      if (value.isObject() && !blocks.has(key)) value = withoutSecrets(item, key, value);
      boolean mask = value.isString() && value.asString().equals(Redactor.MASK);
      boolean secret = hidden.path(key).asBoolean(false) && !mask;
      if (first && !secret && !value.isNull() && !(blocks.has(key) && exposes(value))) {
        item.config.set(key, value);
        progress = true;
      } else if (item.ignored.add(key)) {
        // Import does not report this attribute, or it is a secret. Leave it alone.
        // A mask stays, because some resources insist on a secret. It means "unchanged".
        if (secret && item.config.path(key).asString("").equals(Redactor.MASK)) {
          progress = true;
          continue;
        }
        if (!kind.path("required").asBoolean()) item.config.remove(key);
        progress = true;
      }
    }
    if (!progress) drop(item, "the plan would change it");
  }

  private JsonNode withoutSecrets(Item item, String key, JsonNode map) {
    var copy = (ObjectNode) map.deepCopy();
    for (var name : new ArrayList<>(copy.propertyNames())) {
      if (Redactor.secret(name, copy.get(name))) {
        copy.remove(name);
        item.ignored.add(key + "[" + Hcl.quote(name) + "]");
      }
    }
    return copy;
  }

  /** Whether a nested block carries a readable secret. A masked one is safe to write. */
  private static boolean exposes(JsonNode node) {
    if (node.isArray()) {
      for (var each : node) if (exposes(each)) return true;
      return false;
    }
    if (!node.isObject()) return false;
    for (var key : node.propertyNames()) {
      var value = node.get(key);
      if (Redactor.secret(key, value) && !value.asString().equals(Redactor.MASK)) return true;
      if (value.isContainer() && exposes(value)) return true;
    }
    return false;
  }

  private void drop(Item item, String reason) {
    discovery.items.remove(item.address());
    discovery.unsupported.add(item.title + ": " + reason);
    // Whatever refers to it falls back to the plain id or name.
    discovery.references.values().removeIf(value -> value.startsWith(item.address() + "."));
  }

  /** Drops what the provider refused, by name. Stops if the error belongs to no object. */
  void refused(String output) {
    boolean dropped = false;
    String other = "no explanation";
    for (var line : output.split("\n")) {
      if (!line.startsWith("{")) continue;
      var message = Settings.JSON.readTree(line);
      var diagnostic = message.path("diagnostic");
      if (!diagnostic.path("severity").asString("").equals("error")) continue;
      String summary = redactor.clean(diagnostic.path("summary").asString(""));
      var item = discovery.items.get(diagnostic.path("address").asString(""));
      other = summary + " " + redactor.clean(diagnostic.path("detail").asString(""));
      if (item == null) continue;
      if (unset(item, summary) || retract(item, other)) {
        dropped = true;
        continue;
      }
      if (item.type.equals("keycloak_realm")) continue;
      drop(item, "the provider refused it (" + summary + ")");
      dropped = true;
    }
    Problem.require(dropped, "tofu plan failed: " + other.strip());
  }

  /** Takes back what complete() wrote if the provider does not accept its own reading. */
  private static boolean retract(Item item, String message) {
    var refused = new ArrayList<>(item.extra);
    if (refused.stream().anyMatch(message::contains))
      refused.removeIf(key -> !message.contains(key));
    item.extra.removeAll(refused);
    refused.forEach(item.config::remove);
    return item.ignored.addAll(refused);
  }

  /** Keycloak can store an empty value that the provider does not accept. Then leave it alone. */
  private static boolean unset(Item item, String summary) {
    var name = EXPECTED.matcher(summary);
    if (!name.find()) return false;
    var value = item.config.path(name.group(1));
    boolean empty = value.isString() && value.asString().isEmpty();
    if (!empty && !(value.isNumber() && value.asInt() == 0)) return false;
    item.config.remove(name.group(1));
    item.ignored.add(name.group(1));
    return true;
  }

  void giveUp() {
    throw new Problem(
        Problem.OPERATIONAL, "The plan did not settle, so nothing was written. Please report this");
  }

  String report(String summary, Set<String> excess) {
    var text = new StringBuilder("# Adoption of realm " + adoption.realm() + "\n\n");
    text.append(summary).append(".\n\n## Not adopted\n\n");
    if (discovery.unsupported.isEmpty()) text.append("Nothing.\n");
    discovery.unsupported.stream()
        .sorted()
        .forEach(line -> text.append("- ").append(line).append('\n'));
    text.append("- users, sessions and their credentials: never exported\n");
    text.append("\n## Not compared\n\nOpenTofu will not report a change of these attributes.\n\n");
    boolean any = false;
    for (var item : discovery.items.values()) {
      if (item.ignored.isEmpty()) continue;
      any = true;
      text.append("- `").append(item.address()).append("`: ");
      text.append(String.join(", ", item.ignored)).append('\n');
    }
    if (!any) text.append("None.\n");
    text.append("\n## Left out because Keycloak created it and nobody changed it\n\n");
    discovery.leftOut.stream()
        .sorted()
        .forEach(line -> text.append("- ").append(line).append('\n'));
    if (!excess.isEmpty())
      text.append("\n## Credential\n\nIt could do more than read: ")
          .append(String.join(", ", excess))
          .append(".\n");
    text.append("\n## Adopted\n\n");
    for (var item : discovery.items.values())
      text.append("- ").append(item.title).append(" → `").append(item.address()).append("`\n");
    return text.toString();
  }
}
