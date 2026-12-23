package lab.runner;

import java.util.*;
import tools.jackson.databind.*;
import tools.jackson.databind.node.ObjectNode;

/** One object to adopt. config grows until the plan has nothing left to change. */
final class Item {
  final String type;
  final String label;
  final String id;
  final String title;
  final String file;
  final ObjectNode config = Settings.JSON.createObjectNode();
  final Set<String> ignored = new TreeSet<>();

  /** Attributes the provider would have accepted without a word in the code. */
  final Set<String> extra = new TreeSet<>();

  Item(String file, String type, String label, String id, String title) {
    this.file = file;
    this.type = type;
    this.label = label;
    this.id = id;
    this.title = title;
  }

  String address() {
    return type + "." + label;
  }

  Item with(String key, Object value) {
    config.set(key, Settings.JSON.valueToTree(value));
    return this;
  }
}
