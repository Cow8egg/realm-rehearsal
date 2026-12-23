package lab.runner;

import java.util.*;
import java.util.stream.Stream;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.*;
import tools.jackson.databind.json.JsonMapper;

/** Strict view of one JSON object. Unknown keys and wrong types name their exact location. */
record Settings(String where, JsonNode node) {
  static final ObjectMapper JSON =
      JsonMapper.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION).build();

  static Settings parse(String file, String text) {
    try {
      return new Settings(file, JSON.readTree(text)).object();
    } catch (tools.jackson.core.JacksonException e) {
      // The parser's own message can quote the document, so report only the position.
      var at = e.getLocation();
      throw Problem.input(
          file
              + (at == null ? "" : ":" + at.getLineNr() + ":" + at.getColumnNr())
              + ": invalid JSON or duplicate key");
    }
  }

  Settings object(String... allowed) {
    if (node == null || !node.isObject()) throw error("expected an object");
    if (allowed.length > 0) {
      for (var name : node.propertyNames()) {
        if (!List.of(allowed).contains(name))
          throw error("unknown key \"" + name + "\". Allowed: " + String.join(", ", allowed));
      }
    }
    return this;
  }

  boolean has(String key) {
    return node.has(key);
  }

  Settings at(String key) {
    return new Settings(where + " " + key, node.get(key));
  }

  Stream<Map.Entry<String, Settings>> entries() {
    return object().node.propertyNames().stream().map(name -> Map.entry(name, at(name)));
  }

  List<Settings> list(String key) {
    if (!has(key)) return List.of();
    var array = node.get(key);
    if (!array.isArray()) throw at(key).error("expected a list");
    var items = new ArrayList<Settings>();
    for (var item : array)
      items.add(new Settings(where + " " + key + "[" + items.size() + "]", item));
    return items;
  }

  Set<String> names(String key) {
    var names = new TreeSet<String>();
    for (var item : list(key)) {
      if (!names.add(item.string())) throw item.error("listed twice");
    }
    return Collections.unmodifiableSet(names);
  }

  String string() {
    if (node == null || !node.isString() || node.asString().isBlank())
      throw error("expected a non-empty string");
    return node.asString();
  }

  String string(String key) {
    return at(key).string();
  }

  String string(String key, String fallback) {
    return has(key) ? string(key) : fallback;
  }

  boolean flag(String key) {
    if (!has(key)) return false;
    if (!node.get(key).isBoolean()) throw at(key).error("expected true or false");
    return node.get(key).asBoolean();
  }

  int number(String key, int fallback, int max) {
    if (!has(key)) return fallback;
    var value = node.get(key);
    if (!value.isInt() || value.asInt() < 0 || value.asInt() > max)
      throw at(key).error("expected a whole number from 0 to " + max);
    return value.asInt();
  }

  Problem error(String message) {
    return Problem.input(where + ": " + message);
  }
}
