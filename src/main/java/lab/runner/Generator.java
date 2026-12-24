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
  private final JsonNode modelled;
  private final JsonNode defaults;
  private boolean freezing;
  private static final Map<String, String> CACHE =
      Map.of(
          "cachePolicy", "policy",
          "maxLifespan", "max_lifespan",
          "evictionDay", "eviction_day",
          "evictionHour", "eviction_hour",
          "evictionMinute", "eviction_minute");

  // A single secret inside spoils the whole object, and no permission depends on the object.
  private static final Set<String> LEAVES =
      Set.of(
          "keycloak_generic_protocol_mapper",
          "keycloak_custom_identity_provider_mapper",
          "keycloak_ldap_custom_mapper",
          "keycloak_authentication_execution_config",
          "keycloak_required_action",
          "keycloak_organization");

  // Objects whose update leaves alone what the provider does not send.
  private static final Set<String> MERGED =
      Set.of("client", "samlClient", "scope", "realm", "events", "role", "defaultRole", "group");

  Generator(
      Discovery discovery,
      Adoption adoption,
      JsonNode schema,
      Redactor redactor,
      JsonNode modelled,
      JsonNode defaults) {
    this.modelled = modelled;
    this.defaults = defaults;
    this.discovery = discovery;
    this.adoption = adoption;
    this.schema = schema;
    this.redactor = redactor;
    for (var item : discovery.items.values()) {
      if (item.type.equals("keycloak_realm")) continue;
      boolean longName = block(item).path("attributes").has("realm_id");
      item.config.put(longName ? "realm_id" : "realm", adoption.realm());
    }
    for (var item : List.copyOf(discovery.items.values())) {
      if (item.unnameable) {
        drop(item, "its name looks like a secret");
        continue;
      }
      for (var key : List.copyOf(item.config.propertyNames())) {
        if (key.equals("realm_id") || key.equals("realm")) continue;
        put(item, key, item.config.get(key));
      }
    }
  }

  /** Writes a value into the code unless it is or contains a secret. */
  private void put(Item item, String key, JsonNode value) {
    var attribute = block(item).path("attributes").path(key);
    var safe = screen(item, key, value);
    if (!discovery.items.containsKey(item.address())) return;
    if (safe != null) {
      item.config.set(key, safe);
      return;
    }
    item.ignored.add(key);
    item.config.remove(key);
    if (!attribute.path("required").asBoolean()) return;
    // Something has to stand here. ignore_changes keeps it from ever reaching Keycloak.
    if (value.isArray()) item.config.putArray(key);
    else if (value.isObject()) item.config.putObject(key);
    else {
      String text = value.asString();
      int scheme = text.indexOf("://");
      item.config.put(
          key, scheme > 0 ? text.substring(0, scheme) + "://withheld.invalid" : "withheld");
    }
  }

  /** Returns the value without secrets, or null if nothing of it may be written. */
  private JsonNode screen(Item item, String key, JsonNode value) {
    boolean map = value.isObject() && !block(item).path("block_types").has(key);
    if (!map) {
      if (!tainted(item, key, key, value)) return value;
      leave(item, key);
      return null;
    }
    var copy = (ObjectNode) value.deepCopy();
    for (var name : List.copyOf(copy.propertyNames())) {
      if (named(item, key, name)) {
        leave(item, key);
        return null;
      }
      if (!tainted(item, setting(key, name), name, copy.get(name))) continue;
      copy.remove(name);
      item.ignored.add(setting(key, name));
      leave(item, setting(key, name));
    }
    return copy;
  }

  private static String setting(String map, String name) {
    return map + "[" + Hcl.quote(name) + "]";
  }

  private void leave(Item item, String setting) {
    if (LEAVES.contains(item.type) && discovery.items.containsKey(item.address()))
      drop(item, setting + " looks like a secret (" + item.secrets.get(setting).kind() + ")");
  }

  /** Whether the name of a map entry is itself a secret. */
  private boolean named(Item item, String map, String name) {
    var findings = Detector.find("", name);
    if (findings.isEmpty()) return false;
    item.secrets.put(map, new Detector.Finding("in the name of an entry", name));
    return true;
  }

  private boolean tainted(Item item, String setting, String name, JsonNode value) {
    if (value.isArray()) {
      for (var each : value) if (tainted(item, setting, name, each)) return true;
      return false;
    }
    if (value.isObject()) {
      for (var key : value.propertyNames()) {
        if (!Detector.find("", key).isEmpty() || tainted(item, setting, key, value.get(key)))
          return true;
      }
      return false;
    }
    if (!value.isString() || value.asString().isEmpty()) return false;
    String text = value.asString();
    if (text.equals(Redactor.MASK)) {
      // Keycloak says there is a secret. Only known arguments may send the mask back.
      if (!item.type.equals("keycloak_authentication_execution_config")) return false;
      item.secrets.put(setting, new Detector.Finding("Keycloak masks it", text));
      return true;
    }
    var findings = Detector.find(name, text);
    String kind = findings.isEmpty() ? null : findings.getFirst().kind();
    // Texts for the login pages have names such as "password" and are public.
    boolean texts = item.type.equals("keycloak_realm_localization");
    if (!texts && Redactor.secret(name, value)) kind = "its name says so";
    else if (kind == null && redactor.repeats(text)) kind = "repeats a secret from elsewhere";
    if (kind == null) return false;
    String entry = item.title + ": " + setting;
    if (adoption.notSecret().contains(entry)) {
      discovery.exceptions.add(entry);
      redactor.allow(name, text);
      return false;
    }
    item.secrets.put(setting, new Detector.Finding(kind, text));
    return true;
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
    var missing = new TreeSet<String>(item.fragile);
    item.unread.forEach(
        (setting, written) -> {
          if (written) missing.remove(setting);
        });
    if (!item.secrets.isEmpty())
      text.append("  # Not written here because it looks like a secret: ")
          .append(redactor.shown(String.join(", ", item.secrets.keySet())))
          .append('\n');
    if (freezing && item.frozen) {
      text.append(
              "  # Import cannot read all settings of this object, so an update could erase some.")
          .append(" See \"Take over\" in REPORT.md.\n");
      if (!missing.isEmpty())
        text.append("  # Set in Keycloak but missing here, so taking it over could erase: ")
            .append(redactor.shown(String.join(", ", missing)))
            .append('\n');
      var rest = new TreeSet<String>(item.ignored);
      rest.removeAll(item.filled);
      text.append("  # To take it over, ")
          .append(
              rest.isEmpty()
                  ? "delete this block"
                  : "replace \"all\" with [" + String.join(", ", rest) + "]")
          .append(".\n");
      return text.append("  lifecycle {\n    ignore_changes = all\n  }\n}\n").toString();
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
        // An empty text in a block means "not set", and some pairs may not be half set. Only the
        // absence of a password has to be said.
        var about = attributes.path(key);
        boolean password =
            about.path("sensitive").asBoolean() && !about.path("write_only").asBoolean();
        if (each.isNull() || (each.isString() && each.asString().isEmpty() && !password)) continue;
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
      item.state = change.path("before");
      // The provider may have read more than discovery did.
      redactor.learnValues(item.state);
      for (var hidden : change.path("before_sensitive").properties())
        if (hidden.getValue().asBoolean(false))
          redactor.add(item.state.path(hidden.getKey()).asString(""));
      if (complete(item, change)) clean = false;
      if (!discovery.items.containsKey(item.address())) {
        clean = false;
        continue;
      }
      var actions = change.path("actions");
      if (actions.size() == 1 && actions.get(0).asString().equals("no-op")) continue;
      clean = false;
      adjust(item, change);
    }
    Problem.require(!clean || imports == size(), "The plan does not import every object");
    if (!clean || freezing) return clean;
    // One more plan, now with the final rules for objects that must not be updated.
    freezing = true;
    return discovery.items.values().stream().noneMatch(item -> item.frozen);
  }

  /**
   * Compares what Keycloak returned with what the provider read. Settings it missed go into the
   * code if there is a place for them. If an update could overwrite one, the object is frozen.
   */
  private void account(Item item) {
    var typed = new HashSet<String>();
    modelled.path(item.kind).forEach(field -> typed.add(field.asString()));
    var usual = defaults.path(item.kind.equals("samlClient") ? "client" : item.kind);
    boolean defences = false;
    for (var leaf : Coverage.leaves(item.kind, discovery.comparable(item.source))) {
      // Keycloak lists some realm settings twice. The code has them once, as attributes.
      if (item.kind.equals("realm")
          && leaf.parent().isEmpty()
          && Coverage.same(leaf.value(), item.source.path("attributes").path(leaf.name()))
          && !Coverage.standard(item.kind, leaf, item.source, usual)) continue;
      // Defaults are known without the realm's name. The provider reads and writes it.
      var real = original(item, leaf);
      var full = new Coverage.Leaf(leaf.path(), leaf.parent(), leaf.name(), real);
      if (Coverage.covered(leaf, item.state) || Coverage.covered(full, item.state)) continue;
      if (Coverage.standard(item.kind, leaf, item.source, usual)) {
        item.standard.add(leaf.path());
        continue;
      }
      boolean masked = real.isString() && real.asString().equals(Redactor.MASK);
      // The mask in the code is all there is to write.
      if (masked && Coverage.covered(full, item.config)) continue;
      // Keycloak merges some updates into what it has. In the others, silence means "remove".
      boolean mine = leaf.parent().equals("attributes") && item.kind.equals("realm");
      if (mine || typed.contains(leaf.name()) || !MERGED.contains(item.kind)) {
        item.frozen = true;
        item.fragile.add(leaf.path());
      }
      if (masked) {
        item.unread.put(leaf.path(), false);
        continue;
      }
      if (named(item, leaf.parent(), leaf.name())) {
        if (item.fragile.remove(leaf.path())) item.fragile.add(leaf.parent());
        continue;
      }
      if (tainted(item, leaf.path(), leaf.name(), real)) continue;
      boolean defence = item.kind.equals("realm") && Defences.owns(leaf.name());
      defences |= defence;
      item.unread.put(
          leaf.path(),
          defence ? Defences.writes(leaf.name(), item.source) : write(item, leaf, real, typed));
    }
    if (item.source.has("secret"))
      item.secrets.put(
          "secret", new Detector.Finding("client secret", item.source.path("secret").asString("")));
    // Fingerprints leave this out, because revoking all sessions changes it.
    if (item.source.has("notBefore")) {
      if (item.source.path("notBefore").asInt(0) == 0) item.standard.add("notBefore");
      else item.unread.put("notBefore", false);
    }
    if (!defences) return;
    // The block is written as a whole, so one secret in a header keeps all of it out.
    var block = Settings.JSON.createArrayNode().add(Defences.block(item.source));
    if (tainted(item, "security_defenses", "", block)) {
      item.unread.replaceAll((path, there) -> there && !Defences.owns(last(path)));
      return;
    }
    item.config.set("security_defenses", block);
    item.filled.add("security_defenses");
  }

  private static String last(String path) {
    return path.replaceAll("^.*\\[\"|\"\\]$", "");
  }

  private static JsonNode original(Item item, Coverage.Leaf leaf) {
    var node = leaf.parent().isEmpty() ? item.source : item.source.path(leaf.parent());
    var value = node.path(leaf.name());
    if (value.isArray() && value.size() == 1) value = value.get(0);
    return value.isMissingNode() ? leaf.value() : value;
  }

  /** Puts a setting where the provider will read it once the owner takes the object over. */
  private boolean write(Item item, Coverage.Leaf leaf, JsonNode value, Set<String> typed) {
    var attributes = block(item).path("attributes");
    if (!typed.contains(leaf.name())
        && Set.of("attributes", "config").contains(leaf.parent())
        && !value.isContainer()) {
      for (var map : List.of("extra_config", "attributes")) {
        if (!attributes.has(map)) continue;
        item.config.withObject("/" + map).put(leaf.name(), text(value));
        item.filled.add(map);
        return true;
      }
    }
    String cache = CACHE.get(leaf.name());
    if (item.kind.equals("ldap") && cache != null) {
      var block = item.config.path("cache").path(0);
      var target =
          block.isObject() ? (ObjectNode) block : item.config.putArray("cache").addObject();
      String text = text(value);
      if (cache.startsWith("eviction_")) target.put(cache, Integer.parseInt(text));
      else target.put(cache, cache.equals("policy") ? text : text + "ms");
      item.filled.add("cache");
      return true;
    }
    String key = Coverage.attribute(leaf, attributes);
    if (key == null || item.config.has(key) && !item.config.get(key).isNull()) return false;
    var kind = attributes.path(key);
    if (kind.path("sensitive").asBoolean() || !kind.path("optional").asBoolean()) return false;
    var converted = convert(kind.path("type"), value);
    if (converted == null) return false;
    item.config.set(key, converted);
    item.filled.add(key);
    return true;
  }

  private static String text(JsonNode value) {
    return value.isString() ? value.asString() : value.toString();
  }

  private static JsonNode convert(JsonNode type, JsonNode value) {
    String text = text(value);
    if (type.isArray()) {
      if (type.get(0).asString().equals("map")) return null;
      if (value.isArray()) return value;
      return Settings.JSON.createArrayNode().add(text);
    }
    if (value.isContainer()) return null;
    return switch (type.asString()) {
      case "bool" ->
          text.equals("true") || text.equals("false")
              ? tools.jackson.databind.node.BooleanNode.valueOf(text.equals("true"))
              : null;
      case "number" ->
          text.matches("-?[0-9]{1,9}")
              ? tools.jackson.databind.node.IntNode.valueOf(Integer.parseInt(text))
              : null;
      default -> tools.jackson.databind.node.StringNode.valueOf(text);
    };
  }

  /**
   * The provider accepts whatever Keycloak has for some attributes, redirect addresses and login
   * flows among them. A plan shows no difference there, so write them down or drift goes unseen.
   */
  private boolean complete(Item item, JsonNode change) {
    if (!tried.add(item.address())) return false;
    var before = change.path("before");
    var silent = new HashSet<String>();
    modelled.path("suppressed").path(item.type).forEach(name -> silent.add(name.asString()));
    account(item);
    boolean added = !item.filled.isEmpty();
    for (var attribute : block(item).path("attributes").properties()) {
      String key = attribute.getKey();
      var kind = attribute.getValue();
      var value = before.path(key);
      if (!(kind.path("computed").asBoolean() || silent.contains(key))
          || !kind.path("optional").asBoolean()
          || kind.has("deprecated")
          || kind.path("sensitive").asBoolean()
          || Set.of("id", "realm_id", "realm", "realm_internal_id").contains(key)
          || item.config.has(key)
          || value.isMissingNode()
          || value.isNull()
          || (value.isString() && value.asString().isEmpty() && !silent.contains(key))) continue;
      put(item, key, value);
      if (item.config.has(key)) item.extra.add(key);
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
      boolean mask = value.isString() && value.asString().equals(Redactor.MASK);
      boolean secret = hidden.path(key).asBoolean(false) && !mask;
      if (first && !secret && !value.isNull() && !item.filled.contains(key)) {
        put(item, key, value);
        if (!discovery.items.containsKey(item.address())) return;
        progress = true;
      } else if (item.ignored.add(key)) {
        // Import does not report this attribute, or it is a secret. Leave it alone.
        // A mask stays, because some resources insist on a secret. It means "unchanged".
        if (secret && item.config.path(key).asString("").equals(Redactor.MASK)) {
          progress = true;
          continue;
        }
        if (!kind.path("required").asBoolean() && !item.filled.contains(key))
          item.config.remove(key);
        progress = true;
      }
    }
    if (!progress) drop(item, "the plan would change it");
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
      String where = other + " " + diagnostic.path("snippet").path("code").asString("");
      if (item == null) continue;
      if (unset(item, summary) || retract(item, where)) {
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
    // An entry of a map can be refused alone.
    var map = item.config.path("extra_config");
    for (var name : List.copyOf(map.propertyNames())) {
      if (!message.contains("\"" + name + "\"")) continue;
      ((ObjectNode) map).remove(name);
      item.unread.replaceAll((path, there) -> there && !path.endsWith("[" + Hcl.quote(name) + "]"));
      return true;
    }
    var refused = new ArrayList<>(item.extra);
    refused.addAll(item.filled);
    if (refused.stream().anyMatch(message::contains))
      refused.removeIf(key -> !message.contains(key));
    item.extra.removeAll(refused);
    if (item.filled.removeAll(refused)) item.unread.replaceAll((path, there) -> false);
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

  /** Lines for the console: whole objects left out, and secrets kept out of the code. */
  List<String> notices() {
    var lines = new ArrayList<String>();
    discovery.unsupported.forEach(line -> lines.add("not adopted: " + line));
    for (var item : discovery.items.values())
      item.secrets.forEach(
          (setting, what) -> {
            // Every confidential client has one, so only the report lists them.
            if (!setting.equals("secret"))
              lines.add(
                  "kept out of the code: %s: %s (%s)".formatted(item.title, setting, what.kind()));
          });
    for (var item : discovery.items.values())
      if (item.frozen) lines.add("protected from updates until you take it over: " + item.title);
    for (var entry : adoption.notSecret())
      if (!discovery.exceptions.contains(entry))
        lines.add("an entry of notSecret matches no setting that looks like a secret");
    return lines.stream().map(redactor::shown).sorted().toList();
  }

  String report(String summary, Set<String> excess) {
    var text = new StringBuilder("# Adoption of realm " + adoption.realm() + "\n\n");
    text.append(summary)
        .append(
            ".\n\nSettings carry Keycloak's names, or the provider's where the code has them.\n");
    var lines = new ArrayList<>(discovery.unsupported);
    lines.add("users, sessions and their credentials: never exported");
    section(text, "Not adopted", "", lines);

    lines.clear();
    for (var item : discovery.items.values())
      item.secrets.forEach(
          (setting, what) ->
              lines.add(
                  "%s: %s (%s). %s"
                      .formatted(
                          item.title,
                          setting,
                          what.kind(),
                          holds(item.state, what.text())
                              ? "Its value is in the encrypted state only"
                              : "Its value is in neither the code nor the state"
                                  + (item.fragile.contains(setting)
                                      ? ". Taking the object over could erase it"
                                      : ""))));
    section(
        text,
        "Looks like a secret and is not in the code",
        "Keycloak keeps the value. If one is no secret, add the part before the bracket to"
            + " `notSecret`.",
        lines);

    lines.clear();
    for (var item : discovery.items.values()) {
      if (!item.frozen) continue;
      var ready = new TreeSet<String>();
      item.unread.forEach(
          (setting, written) -> {
            if (written) ready.add(setting);
          });
      lines.add(
          "`"
              + item.address()
              + "`: "
              + (ready.isEmpty() ? "nothing to add" : String.join(", ", ready)));
    }
    section(
        text,
        "Take over",
        "The provider does not read these settings on import, and its next update would overwrite"
            + " them. So `ignore_changes = all` blocks every update of these objects. The code"
            + " already has the values listed here. To manage an object, do what the comment above"
            + " its `ignore_changes` says, check that the plan sets nothing else, and apply it. Do"
            + " not do that while another section lists a setting of it that could be erased.",
        lines);

    lines.clear();
    for (var item : discovery.items.values())
      item.unread.forEach(
          (setting, written) -> {
            if (!written)
              lines.add(
                  item.title
                      + ": "
                      + setting
                      + (item.fragile.contains(setting)
                          ? ". Taking the object over could erase it"
                          : ""));
          });
    section(
        text,
        "Not in the code",
        "The provider has no way to express these settings. They stay as they are in Keycloak.",
        lines);

    lines.clear();
    for (var item : discovery.items.values()) {
      var names = new TreeSet<String>();
      for (var key : item.ignored)
        if (!item.filled.contains(key))
          names.addAll(names(key, item.state.path(key), block(item).path("block_types").has(key)));
      names.addAll(silent(item, true));
      item.unread.forEach(
          (setting, written) -> {
            if (written) names.add(setting);
          });
      if (!names.isEmpty()) lines.add("`" + item.address() + "`: " + String.join(", ", names));
    }
    section(
        text,
        "Not compared",
        "OpenTofu will not report a change of these settings, except those that `./lab tofu plan`"
            + " lists as changed outside OpenTofu.",
        lines);

    lines.clear();
    var groups = new TreeMap<String, List<String>>();
    for (var item : discovery.items.values()) {
      var names = silent(item, false);
      if (!names.isEmpty())
        groups
            .computeIfAbsent(String.join(", ", names), each -> new ArrayList<>())
            .add("`" + item.address() + "`");
    }
    groups.forEach((names, owners) -> lines.add(String.join(", ", owners) + ": " + names));
    section(
        text,
        "At the provider's default",
        "In the state but not in the code. OpenTofu does report a change of these, and `./lab tofu"
            + " plan` does so for the objects under Take over.",
        lines);

    lines.clear();
    for (var item : discovery.items.values())
      if (!item.standard.isEmpty()) lines.add(item.title + ": " + String.join(", ", item.standard));
    section(
        text,
        "Not read and not written, but nothing would be lost",
        "At Keycloak's default, fixed by the type of the object, or set by Keycloak itself."
            + " OpenTofu does not report a change of these.",
        lines);

    section(
        text, "Left out because Keycloak created it and nobody changed it", "", discovery.leftOut);
    if (!excess.isEmpty())
      text.append("\n## Credential\n\nIt could do more than read: ")
          .append(String.join(", ", excess))
          .append(".\n");
    lines.clear();
    for (var item : discovery.items.values()) lines.add(item.title + " → `" + item.address() + "`");
    section(text, "Adopted", "", lines);
    return text.toString();
  }

  private void section(StringBuilder text, String title, String note, List<String> lines) {
    text.append("\n## ").append(title).append("\n\n");
    if (lines.isEmpty()) {
      text.append("Nothing.\n");
      return;
    }
    if (!note.isEmpty()) text.append(note).append("\n\n");
    lines.stream()
        .map(redactor::shown)
        .sorted()
        .forEach(line -> text.append("- ").append(line).append('\n'));
  }

  /** Settings in the state that the code does not mention, by whether OpenTofu would notice. */
  private Set<String> silent(Item item, boolean silent) {
    var quiet = new HashSet<String>();
    modelled.path("suppressed").path(item.type).forEach(name -> quiet.add(name.asString()));
    var attributes = block(item).path("attributes");
    var blocks = block(item).path("block_types");
    var names = new TreeSet<String>();
    for (var key : item.state.propertyNames()) {
      var kind = attributes.path(key);
      boolean settable =
          blocks.has(key) || kind.path("optional").asBoolean() || kind.path("required").asBoolean();
      if (!settable
          || Coverage.empty(item.state.get(key))
          || item.config.has(key)
          || item.ignored.contains(key)
          || Set.of("realm_id", "realm", "realm_internal_id", "id").contains(key)) continue;
      boolean hidden = kind.path("computed").asBoolean() || quiet.contains(key);
      if (hidden == silent) names.addAll(names(key, item.state.get(key), blocks.has(key)));
    }
    return names;
  }

  /** A block by the names of what is set in it, anything else by its own name. */
  private static Set<String> names(String key, JsonNode value, boolean block) {
    var names = new TreeSet<String>();
    if (value.isObject() && !value.isEmpty()) {
      for (var name : value.propertyNames()) names.add(setting(key, name));
      return names;
    }
    if (!block) return Set.of(key);
    for (var each : value)
      for (var name : each.propertyNames())
        if (!Coverage.empty(each.get(name)))
          names.addAll(
              names(
                  setting(key, name),
                  each.get(name),
                  each.get(name).isArray() && each.get(name).path(0).isObject()));
    return names;
  }

  private static boolean holds(JsonNode state, String text) {
    if (text.isEmpty() || text.equals(Redactor.MASK)) return false;
    if (state.isString()) return state.asString().contains(text);
    for (var name : state.propertyNames()) if (name.contains(text)) return true;
    for (var each : state) if (holds(each, text)) return true;
    return false;
  }
}
