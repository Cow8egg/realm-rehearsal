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

  /** What Keycloak returned for this object, and which kind of object it is. */
  JsonNode source = Settings.JSON.createObjectNode();

  String kind = "";

  /**
   * Settings that look like secrets, with what they look like. Their values stay out of the code.
   */
  final Map<String, Detector.Finding> secrets = new TreeMap<>();

  /** Settings the provider does not read on import. True if the code has them all the same. */
  final Map<String, Boolean> unread = new TreeMap<>();

  /** The part of unread that is at Keycloak's default or kept by Keycloak itself. */
  final Set<String> standard = new TreeSet<>();

  /** Attributes written from Keycloak's answer because the provider does not read them. */
  final Set<String> filled = new TreeSet<>();

  /** Settings that the next update would overwrite unless the code has them. */
  final Set<String> fragile = new TreeSet<>();

  /** An update would overwrite settings that nobody read, so OpenTofu may not send one. */
  boolean frozen;

  /** Set if the name itself is a secret. Then nothing about the object may be written. */
  boolean unnameable;

  /** What the provider last read. */
  JsonNode state = Settings.JSON.createObjectNode();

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

  Item from(String kind, JsonNode source) {
    this.kind = kind;
    this.source = source;
    return this;
  }

  Item with(String key, Object value) {
    config.set(key, Settings.JSON.valueToTree(value));
    return this;
  }
}
