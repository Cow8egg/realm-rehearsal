package lab.runner;

import java.io.ByteArrayInputStream;
import java.security.KeyFactory;
import java.security.cert.CertificateFactory;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.*;
import java.util.regex.*;
import tools.jackson.databind.JsonNode;

/**
 * Recognises secrets by what they look like. Keycloak accepts free text in many places, and people
 * paste keys and tokens there under any name.
 */
final class Detector {
  /** kind is safe to print. text is the secret itself and is not. */
  record Finding(String kind, String text) {}

  private record Format(String kind, Pattern pattern) {}

  // Java repeats a group by recursion, so in all patterns only single characters repeat freely.
  private static final List<Format> FORMATS =
      List.of(
          format("private key", "-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\\s\\S]*"),
          format("private key", "\\bAGE-SECRET-KEY-1[0-9A-Z]{20,}"),
          format("signed token", "\\beyJ[\\w-]{8,}\\.[\\w-]*\\.[\\w-]*(?:\\.[\\w-]+){0,9}"),
          format("GitHub token", "\\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\\w{20,})"),
          format(
              "GitLab token",
              "\\bgl(?:pat|oas|dt|rt|rtr|cbt|ptt|ft|soat|imt|agent|ffct)-[\\w-]{20,}"),
          format("Slack token", "\\bxox[a-z]-[\\w-]{10,}|\\bxapp-[\\w-]{10,}"),
          format("web hook address", "hooks\\.slack\\.com/(?:services|workflows)/[\\w/-]{16,}"),
          format("web hook address", "discord(?:app)?\\.com/api/webhooks/\\d+/[\\w-]{20,}"),
          format("cloud access key", "\\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}\\b"),
          format("Google key", "\\bAIza[\\w-]{30,}|\\bya29\\.[\\w-]{20,}|\\bGOCSPX-[\\w-]{16,}"),
          format("payment key", "\\b(?:sk|rk)_(?:live|test)_\\w{16,}|\\bwhsec_[\\w+/=]{16,}"),
          format("API key", "\\bsk-[\\w-]{20,}|\\bhf_[A-Za-z0-9]{20,}|\\bSK[0-9a-f]{32}\\b"),
          format("API key", "\\bSG\\.[\\w-]{16,}\\.[\\w-]{16,}|\\bxkeysib-[\\w-]{20,}"),
          format("API key", "\\bkey-[0-9a-f]{32}\\b|\\bsq0[a-z]{3}-[\\w-]{20,}"),
          format("API key", "\\bshp(?:at|ca|pa|ss)_[0-9a-fA-F]{20,}|\\blin_api_\\w{20,}"),
          format("API key", "\\bATATT3[\\w=-]{20,}|\\bfigd_[\\w-]{20,}|\\bdop_v1_\\w{20,}"),
          format("registry token", "\\bnpm_\\w{20,}|\\bpypi-[\\w-]{20,}|\\bdckr_pat_[\\w-]{20,}"),
          format("vault token", "\\bhv[sbr]\\.[\\w-]{20,}"),
          format("password hash", "\\$(?:2[abxy]|5|6|argon2[a-z]*|scrypt|y)\\$[^\\s\"']{20,}"));

  private static final Pattern URL =
      Pattern.compile("[A-Za-z][A-Za-z0-9+.:-]{0,30}://[^\\s\"'<>`]+");
  private static final Pattern LOGIN =
      Pattern.compile("://([^/?#\\s:@]*):([^/?#\\s]+)@|://([^/?#\\s:@]{16,})@");
  private static final Pattern PARAMETER =
      Pattern.compile("[?&;#]([A-Za-z0-9_.%-]{1,60})=([^&;#\\s\"'<>]+)");
  private static final Pattern STRONG_PARAMETER =
      Pattern.compile(
          "(?i).*(token|secret|passw(or)?d|passwort|kennwort|pwd|api[_.-]?key|credential"
              + "|signature|private|access[_.-]?key|sig$).*");
  private static final Pattern WEAK_PARAMETER =
      Pattern.compile("(?i)(key|k|code|auth|authorization|pass|hmac|t|sid|session|otp)");
  private static final Pattern ASSIGNMENT =
      Pattern.compile(
          "(?i)\\b(?:pass(?:word|wort|phrase|wd)?|kennwort|pwd|secret|geheimnis|token|credentials?"
              + "|api[ _-]?key|access[ _-]?key|bearer|basic)\\b(?![-_.])[\"']?"
              + "\\s*((?:is|ist|lautet|was)\\b|[:=]+>?)?\\s*[\"'`(]?([^\\s\"'`<>()]{6,})");
  private static final Pattern PLACEHOLDER =
      Pattern.compile("(?i)(\\$\\{|\\{|%7b|<|\\$\\(|\\*{3}|x{4,}|\\.{3}).*");
  private static final Pattern PUBLIC =
      Pattern.compile(
          "-----BEGIN ((?:(?!PRIVATE)[A-Z0-9 ]){1,60})-----[^-]*-----END \\1-----"
              + "|\\b(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-[a-z0-9-]+|sk-[a-z0-9@.-]+openssh\\.com)"
              + "\\s+[A-Za-z0-9+/=]+"
              + "|data:(?:image|font|audio|video)/[a-z0-9.+-]+(?:;[a-z0-9=-]+){0,9};base64,[\\w+/=]+"
              + "|\\b[\\w-]+\\.apps\\.googleusercontent\\.com"
              + "|\\b[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\\b"
              + "|\\b(?:sha(?:1|224|256|384|512)|md5)[-:=][\\w+/=-]{20,}");
  private static final Pattern RUN = Pattern.compile("[A-Za-z0-9+/_=-]{16,}");
  private static final Pattern DER =
      Pattern.compile("[A-Za-z0-9+/_-][A-Za-z0-9+/_\\s-]{55,}={0,2}");
  private static final Pattern PASSWORD =
      Pattern.compile("(?<![^\\s\"'=:,;])[A-Za-z0-9!@#$%^&*?~+=_.-]{10,64}(?![^\\s\"',;])");
  private static final Pattern PART =
      Pattern.compile(
          "[A-Za-z]?[a-z]{0,11}[0-9]*|[A-Z]{1,12}[0-9]{0,5}|[0-9]*[a-z]{0,4}|[a-z][0-9]+[a-z]");
  // The 150 most frequent letter pairs of English words and prose, with a few German ones.
  private static final Set<String> PAIRS =
      Set.of(
          ("ab ac ad ag ak al am an ap ar as at au be bi bl ca ce ch ci cl co cr ct da de di do ea ec"
                  + " ed ef ei el em en ep er es et ey fe fi fo ga ge gi gr ha he hi ho ia ic id ie"
                  + " if ig il im in io ir is it ke la le li ll lm lo lu ly ma me mi mo mp na nc nd"
                  + " ne ng ni no ns nt oa oc og ol om on op or os ot ou ov pa pe ph pi pl po pp pr"
                  + " pt ra rc re ri rm ro rs rt ru sa sc se sh si so sp ss st su ta te th ti to tr"
                  + " ts tt tu ty ue ul um un up ur us ut ve vi yc ze")
              .split(" "));
  // Things that look random and are meant to be public.
  private static final Set<String> IDENTIFIERS =
      Set.of(
          "id", "ids", "identifier", "kid", "uuid", "guid", "aaguid", "aaguids", "hash", "digest");
  private static final Pattern FINGERPRINT =
      Pattern.compile(
          "(?i)(hash|digest|checksum|fingerprint|thumbprint|etag|commit|revision|build|version"
              + "|certificates?|cert|certs|public|jwks?|site|sha[0-9]*|md5|x5c|x5t|modulus)");
  private static final Set<String> JWK_PUBLIC =
      Set.of("n", "e", "x", "y", "kid", "x5t", "x5t#S256", "x5c", "kty", "alg", "crv", "use");

  private Detector() {}

  private static Format format(String kind, String pattern) {
    return new Format(kind, Pattern.compile(pattern));
  }

  /** What looks like a secret in the value of the setting called name. */
  static List<Finding> find(String name, String value) {
    var found = new LinkedHashSet<Finding>();
    if (value == null || value.length() < 6 || value.equals(Redactor.MASK)) return List.of();
    for (var format : FORMATS) {
      var match = format.pattern().matcher(value);
      while (match.find()) found.add(new Finding(format.kind(), match.group()));
    }
    embedded(value, found);
    urls(value, found);
    // Public material is cut out first. What is left is judged by how random it looks.
    String rest = keys(PUBLIC.matcher(value).replaceAll(" "), found);
    // The parts of an address were judged above.
    assignments(URL.matcher(rest).replaceAll(" "), found);
    if (!publicName(name)) random(rest, found);
    return List.copyOf(found);
  }

  /** Settings stored as a JSON text have names of their own. */
  private static void embedded(String value, Set<Finding> found) {
    String text = value.strip();
    if (!text.startsWith("{") && !text.startsWith("[")) return;
    JsonNode node;
    try {
      node = Settings.JSON.readTree(text);
    } catch (tools.jackson.core.JacksonException e) {
      return;
    }
    walk("", node, found);
  }

  private static void walk(String name, JsonNode node, Set<Finding> found) {
    if (node.isObject()) {
      boolean jwk = node.has("kty");
      for (var key : node.propertyNames()) {
        var value = node.get(key);
        if (jwk && JWK_PUBLIC.contains(key)) continue;
        if (jwk && value.isString()) found.add(new Finding("private key", value.asString()));
        else if (Redactor.secret(key, value))
          found.add(new Finding("setting named like a secret", value.asString()));
        else walk(key, value, found);
      }
    } else if (node.isArray()) {
      node.forEach(each -> walk(name, each, found));
    } else if (node.isString()) {
      found.addAll(find(name, node.asString()));
    }
  }

  private static void urls(String value, Set<Finding> found) {
    var url = URL.matcher(value);
    while (url.find()) {
      var login = LOGIN.matcher(url.group());
      if (login.find()) {
        String password = login.group(2) != null ? login.group(2) : login.group(3);
        if (!PLACEHOLDER.matcher(password).matches())
          found.add(new Finding("password in a URL", password));
      }
    }
    var parameter = PARAMETER.matcher(value);
    while (parameter.find()) {
      String name = parameter.group(1);
      String text = parameter.group(2);
      if (PLACEHOLDER.matcher(text).matches() || text.matches("(?i)true|false|[0-9]{1,5}"))
        continue;
      boolean strong = STRONG_PARAMETER.matcher(name).matches() && text.length() >= 4;
      boolean weak = WEAK_PARAMETER.matcher(name).matches() && text.length() >= 8 && mixed(text);
      if (strong || weak) found.add(new Finding("secret in a URL", text));
    }
  }

  private static void assignments(String value, Set<Finding> found) {
    var match = ASSIGNMENT.matcher(value);
    while (match.find()) {
      String text = match.group(2);
      // "Password forgotten?" is a sentence. "Password: rosebud?" may well be meant.
      if (match.group(1) == null) text = text.replaceAll("[.,;:!?]+$", "");
      if (!PLACEHOLDER.matcher(text).matches() && !text.contains("://") && mixed(text))
        found.add(new Finding("password in a text", text.replaceAll("[.,;]+$", "")));
    }
  }

  /** Digits next to letters, or symbols inside. Words and plain numbers have neither. */
  private static boolean mixed(String text) {
    boolean letter = text.chars().anyMatch(Character::isLetter);
    boolean other =
        text.chars().anyMatch(c -> Character.isDigit(c) || "!@#$%^&*?~+=".indexOf(c) >= 0);
    return letter && other;
  }

  /** Base64 of a key or certificate without its frame. Returns the text without public ones. */
  private static String keys(String value, Set<Finding> found) {
    var rest = new StringBuilder();
    int from = 0;
    var match = DER.matcher(value);
    while (match.find()) {
      String text = match.group().replaceAll("\\s", "");
      String kind = text.length() < 56 ? null : der(text);
      if (kind == null) continue;
      if (kind.equals("private key")) found.add(new Finding(kind, match.group()));
      rest.append(value, from, match.start()).append(' ');
      from = match.end();
    }
    return rest.append(value.substring(from)).toString();
  }

  private static String der(String text) {
    byte[] bytes;
    try {
      bytes = Base64.getDecoder().decode(text.replace('-', '+').replace('_', '/'));
    } catch (IllegalArgumentException e) {
      return null;
    }
    if (bytes.length < 40 || bytes[0] != 0x30) return null;
    try {
      CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(bytes));
      return "certificate";
    } catch (java.security.cert.CertificateException e) {
      // Not a certificate.
    }
    for (var algorithm : List.of("RSA", "EC", "Ed25519", "X25519", "DSA")) {
      try {
        KeyFactory.getInstance(algorithm).generatePublic(new X509EncodedKeySpec(bytes));
        return "public key";
      } catch (java.security.GeneralSecurityException e) {
        // Try the next kind.
      }
      try {
        KeyFactory.getInstance(algorithm).generatePrivate(new PKCS8EncodedKeySpec(bytes));
        return "private key";
      } catch (java.security.GeneralSecurityException e) {
        // Try the next kind.
      }
    }
    // A version number 0 or 1 first is how the older RSA and EC formats start a private key.
    int body = (bytes[1] & 0x80) == 0 ? 2 : 2 + (bytes[1] & 0x7f);
    boolean version = bytes.length > body + 2 && bytes[body] == 2 && bytes[body + 1] == 1;
    return version && bytes[body + 2] <= 1 ? "private key" : null;
  }

  private static boolean publicName(String name) {
    var words =
        name.replaceAll("([a-z0-9])([A-Z])", "$1 $2").toLowerCase(Locale.ROOT).split("[^a-z0-9]+");
    if (words.length == 0) return false;
    return IDENTIFIERS.contains(words[words.length - 1])
        || Arrays.stream(words).anyMatch(word -> FINGERPRINT.matcher(word).matches());
  }

  private static void random(String value, Set<Finding> found) {
    var run = RUN.matcher(value);
    while (run.find()) {
      String text = run.group();
      var before = value.substring(0, run.start()).split("[^A-Za-z0-9]+");
      if (before.length > 0 && publicName(before[before.length - 1])) continue;
      if (looksRandom(text)) found.add(new Finding("long random text", text));
    }
    var word = PASSWORD.matcher(value);
    while (word.find()) {
      String text = word.group();
      if (!text.matches("(?s)(?=.*[a-z])(?=.*[A-Z])(?=.*[0-9]).*")) continue;
      boolean symbol = text.matches(".*[!@#$%^&*?~+=].*");
      if (symbol ? changes(text) >= 0.45 : changes(text) >= 0.5 && words(text) < 0.3)
        found.add(new Finding("password", text));
    }
  }

  /**
   * Words consist of letter pairs that are common in English and German, random text does not. Of
   * 20 random base64 characters, about three in a thousand get past this, of 24 one.
   */
  static boolean looksRandom(String text) {
    if (text.matches("[0-9a-fA-F]+"))
      return text.length() >= 24 && text.matches(".*[a-fA-F].*") && text.matches(".*[0-9].*");
    String core = text.replaceAll("[+/_=-]", "");
    int marks = text.replaceAll("^=+|=+$", "").length() - core.length();
    if (text.length() < 16
        || core.length() < 13
        || core.matches("[0-9]+")
        || marks > 2 + text.length() / 8) return false;
    var parts = text.split("[+/_=-]+");
    // Paths, versions and names such as 2001/10/xml-exc-c14n.
    if (parts.length > 2 && Arrays.stream(parts).allMatch(part -> PART.matcher(part).matches()))
      return false;
    boolean digits = core.matches(".*[0-9].*");
    boolean both = core.matches(".*[a-z].*") && core.matches(".*[A-Z].*");
    return (digits || both || core.length() >= 24)
        && words(core) < (text.length() < 20 ? 0.3 : 0.4);
  }

  /** The share of neighbouring characters that form a common pair within a word. */
  private static double words(String text) {
    int count = 0;
    for (int i = 1; i < text.length(); i++) {
      boolean broken =
          Character.isLowerCase(text.charAt(i - 1)) && Character.isUpperCase(text.charAt(i));
      String pair = text.substring(i - 1, i + 1).toLowerCase(Locale.ROOT);
      if (!broken && PAIRS.contains(pair)) count++;
    }
    return count / (double) (text.length() - 1);
  }

  /** How often the kind of character changes. A capital followed by a small letter is a word. */
  private static double changes(String text) {
    int count = 0;
    for (int i = 1; i < text.length(); i++) {
      int left = kind(text.charAt(i - 1));
      int right = kind(text.charAt(i));
      if (left != right && !(left == 1 && right == 0)) count++;
    }
    return count / (double) (text.length() - 1);
  }

  private static int kind(char c) {
    if (c >= 'a' && c <= 'z') return 0;
    if (c >= 'A' && c <= 'Z') return 1;
    return c >= '0' && c <= '9' ? 2 : 3;
  }

  /** Removes everything that looks like a secret from a text that is about to be shown. */
  static String hide(String text) {
    String shown = text;
    for (var finding : find("", text)) shown = shown.replace(finding.text(), "(withheld)");
    return shown;
  }
}
