package lab.runner;

import static java.nio.charset.StandardCharsets.UTF_8;

import java.net.URLEncoder;
import java.util.*;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;

/**
 * Remembers every secret the process has seen and recognises it in any common encoding. Nothing is
 * written or printed before it has passed this check.
 */
final class Redactor {
  /** What Keycloak returns in place of a stored secret. Sent back, it means "unchanged". */
  static final String MASK = "**********";

  private static final Pattern NAME =
      Pattern.compile(
          "(?i)(secret(?!ar)|password(?!less)|passphrase|passwd|passwort|kennwort|pwd$"
              + "|private[._-]?key|bind[._-]?credential|credentials?$"
              + "|api[._-]?key|access[._-]?key$|token$)");
  // Rules about passwords, and which kinds of credential a new user needs.
  private static final Set<String> PUBLIC =
      Set.of("passwordPolicy", "password_policy", "requiredCredentials", "discoverable_credential");
  private static final Pattern FLAG = Pattern.compile("true|false|[0-9]*");

  /** Every secret with its encodings and the names of the settings it was seen in. */
  private record Known(Set<String> forms, Set<String> names) {}

  private final Map<String, Known> known = new HashMap<>();

  /** Whether a setting is a secret by its name. Flags and numbers are settings about secrets. */
  static boolean secret(String key, JsonNode value) {
    if (value == null || !value.isString() || FLAG.matcher(value.asString()).matches())
      return false;
    return NAME.matcher(key).find() && !PUBLIC.contains(key);
  }

  /** Collects the secrets of an API answer, by name and by value. */
  void learn(JsonNode node) {
    learn("", node, true);
  }

  /** Collects only what looks like a secret, whatever the setting is called. */
  void learnValues(JsonNode node) {
    learn("", node, false);
  }

  private void learn(String name, JsonNode node, boolean names) {
    if (node.isObject()) {
      for (var key : node.propertyNames()) {
        remember("", Detector.find("", key));
        learn(key, node.get(key), names);
      }
    } else if (node.isArray()) {
      node.forEach(each -> learn(name, each, names));
    } else if (node.isString()) {
      if (names && secret(name, node)) add(node.asString(), name);
      remember("", Detector.find(name, node.asString()));
    }
  }

  private void remember(String name, List<Detector.Finding> findings) {
    // A single word would hide every text that happens to contain it.
    for (var finding : findings)
      if (!finding.text().matches("[a-z]+|[A-Z]+|[0-9]+")) add(finding.text(), name);
  }

  void add(String secret) {
    add(secret, "given");
  }

  private void add(String secret, String name) {
    if (secret.length() < 6 || secret.equals(MASK)) return;
    known
        .computeIfAbsent(secret, text -> new Known(encodings(text), new HashSet<>()))
        .names()
        .add(plain(name));
  }

  /** Setting names differ between Keycloak and the provider only in case and separators. */
  private static String plain(String name) {
    return name.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]", "");
  }

  /** The owner declared that this setting is no secret. It stays one under any other name. */
  void allow(String name, String value) {
    known
        .entrySet()
        .removeIf(
            each -> {
              if (!value.contains(each.getKey())) return false;
              var names = each.getValue().names();
              names.remove("");
              names.remove(plain(name));
              return names.isEmpty();
            });
  }

  private static Set<String> encodings(String secret) {
    var bytes = secret.getBytes(UTF_8);
    String json = Settings.JSON.writeValueAsString(secret);
    var hex = HexFormat.of();
    var forms =
        new HashSet<>(
            List.of(
                secret,
                json.substring(1, json.length() - 1),
                URLEncoder.encode(secret, UTF_8),
                hex.formatHex(bytes),
                hex.withUpperCase().formatHex(bytes)));
    // Three alignments cover base64 of a larger text that contains the secret.
    for (int skip = 0; skip < 3 && bytes.length - skip > 8; skip++) {
      var part = Arrays.copyOfRange(bytes, skip, skip + (bytes.length - skip) / 3 * 3);
      forms.add(Base64.getEncoder().encodeToString(part));
      forms.add(Base64.getUrlEncoder().encodeToString(part));
    }
    return forms;
  }

  boolean found(String text) {
    return holds(text, 0) || text.contains("PRIVATE KEY-----");
  }

  /** Whether a setting repeats a secret seen elsewhere. Short ones could be ordinary words. */
  boolean repeats(String text) {
    return holds(text, 12);
  }

  private boolean holds(String text, int least) {
    for (var each : known.entrySet())
      if (each.getKey().length() >= least
          && each.getValue().forms().stream().anyMatch(text::contains)) return true;
    return false;
  }

  /** Text from another program, safe to show. It may quote values this process never saw. */
  String clean(String text) {
    return shown(Detector.hide(text));
  }

  /** A line of our own, without the names or values that turned out to be secrets. */
  String shown(String text) {
    String shown = text;
    var longest = new ArrayList<>(known.keySet());
    longest.sort(Comparator.comparing(String::length).reversed());
    for (var secret : longest) shown = shown.replace(secret, "(withheld)");
    return found(shown) ? "(message withheld, it contained a secret)" : shown;
  }
}
