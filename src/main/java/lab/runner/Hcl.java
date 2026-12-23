package lab.runner;

import java.util.*;
import java.util.function.BiFunction;
import tools.jackson.databind.JsonNode;

/** Renders JSON values as OpenTofu expressions. */
final class Hcl {
  private Hcl() {}

  static String quote(String text) {
    // JSON and HCL share their escapes. Only template markers need more.
    return Settings.JSON.writeValueAsString(text).replace("${", "$${").replace("%{", "%%{");
  }

  /** reference turns a known id into an expression, or returns null. */
  static String value(
      String key, JsonNode node, BiFunction<String, String, String> reference, String indent) {
    if (node.isString()) {
      String expression = reference.apply(key, node.asString());
      return expression != null ? expression : quote(node.asString());
    }
    if (node.isArray()) {
      if (node.isEmpty()) return "[]";
      var text = new StringBuilder("[\n");
      for (var item : node)
        text.append(indent)
            .append("    ")
            .append(value(key, item, reference, indent + "  "))
            .append(",\n");
      return text.append(indent).append("  ]").toString();
    }
    if (node.isObject()) {
      if (node.isEmpty()) return "{}";
      var text = new StringBuilder("{\n");
      for (var name : new TreeSet<>(node.propertyNames()))
        text.append(indent)
            .append("    ")
            .append(quote(name))
            .append(" = ")
            .append(value(name, node.get(name), reference, indent + "  "))
            .append('\n');
      return text.append(indent).append("  }").toString();
    }
    return node.toString();
  }
}
