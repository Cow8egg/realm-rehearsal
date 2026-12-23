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
          "(?i)(secret|password(?!less)|passphrase|private[._-]?key|bind[._-]?credential|keytab"
              + "|api[._-]?key"
              + "|(api|auth|bearer|access)[._-]?token$)");
  private static final Pattern FLAG = Pattern.compile("true|false|[0-9]*");
  private final Set<String> forms = new HashSet<>();

  /** Whether a setting is a secret by its name. Flags and numbers are settings about secrets. */
  static boolean secret(String key, JsonNode value) {
    if (value == null || !value.isString() || FLAG.matcher(value.asString()).matches())
      return false;
    return NAME.matcher(key).find() && !Set.of("passwordPolicy", "password_policy").contains(key);
  }

  /** Collects the secrets of an API answer. */
  void learn(JsonNode node) {
    if (node.isObject()) {
      for (var key : node.propertyNames()) {
        var value = node.get(key);
        if (value.isArray()) value.forEach(each -> learn(key, each));
        else learn(key, value);
      }
    } else if (node.isArray()) {
      node.forEach(this::learn);
    }
  }

  private void learn(String key, JsonNode value) {
    if (value.isObject()) learn(value);
    else if (secret(key, value)) add(value.asString());
  }

  void add(String secret) {
    if (secret.length() < 6 || secret.equals(MASK)) return;
    var bytes = secret.getBytes(UTF_8);
    String json = Settings.JSON.writeValueAsString(secret);
    var hex = HexFormat.of();
    forms.addAll(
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
  }

  boolean found(String text) {
    return forms.stream().anyMatch(text::contains) || text.contains("PRIVATE KEY-----");
  }

  /** Text from another program, safe to show. */
  String clean(String text) {
    return found(text) ? "(message withheld, it contained a secret)" : text;
  }
}
