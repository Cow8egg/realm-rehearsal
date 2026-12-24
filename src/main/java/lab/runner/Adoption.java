package lab.runner;

import java.nio.file.*;
import java.util.*;
import java.util.function.UnaryOperator;

/** The file behind ./lab adopt. It names credentials and never holds one. */
record Adoption(
    String text,
    String keycloak,
    String realm,
    String version,
    Surface.Caller credential,
    Surface.Caller applyCredential,
    Google google,
    Surface.Secret passphrase,
    Set<String> notSecret) {

  /** Where the encrypted state lives and who may open it. */
  record Google(
      String project,
      String location,
      String bucket,
      String keyRing,
      String key,
      String prefix,
      List<String> people) {
    String keyId() {
      return "projects/%s/locations/%s/keyRings/%s/cryptoKeys/%s"
          .formatted(project, location, keyRing, key);
    }
  }

  static Adoption load(Path file, UnaryOperator<String> environment) {
    try {
      return parse(file.getFileName().toString(), Files.readString(file), environment);
    } catch (java.io.IOException e) {
      throw Problem.input("Cannot read " + file);
    }
  }

  static Adoption parse(String name, String text, UnaryOperator<String> environment) {
    var root =
        Settings.parse(name, text)
            .object(
                "keycloak",
                "realm",
                "allowHttp",
                "keycloakVersion",
                "credential",
                "applyCredential",
                "state",
                "notSecret");
    String realm = Surface.name(root.at("realm"));
    var credential = caller(root, "credential", realm);
    var applyCredential =
        root.has("applyCredential") ? caller(root, "applyCredential", realm) : credential;
    String version = root.string("keycloakVersion");
    if (!version.matches("[0-9]+\\.[0-9]+\\.[0-9]+"))
      throw root.at("keycloakVersion").error("expected a version such as 26.8.4");
    var state = root.at("state").object("gcp", "local");
    if (state.node().size() != 1) throw state.error("expected exactly one of gcp and local");
    Google google = null;
    Surface.Secret passphrase = null;
    if (state.has("gcp")) {
      google = google(state.at("gcp"));
    } else {
      passphrase = Surface.secret(state.at("local").object("passphrase").at("passphrase"));
    }
    return new Adoption(
        text,
        Surface.origin(root.at("keycloak"), environment, root.flag("allowHttp")),
        realm,
        version,
        credential,
        applyCredential,
        google,
        passphrase,
        exceptions(root));
  }

  private static Surface.Caller caller(Settings root, String key, String realm) {
    var caller = Surface.caller(key, root.at(key), realm, null);
    if (caller.attack() || caller.grant().equals("none"))
      throw root.at(key).error("expected a grant with a real token");
    return caller;
  }

  /** Names of settings that only look like secrets. Each entry covers one setting of one object. */
  private static Set<String> exceptions(Settings root) {
    for (var item : root.list("notSecret")) {
      String name = item.string();
      // The message must not repeat the entry, because it could be the secret itself.
      if (!name.contains(": ") || name.contains("*") || !Detector.find("", name).isEmpty())
        throw item.error("expected \"object: setting\" as in REPORT.md, not a value or a pattern");
    }
    return root.names("notSecret");
  }

  private static Google google(Settings item) {
    item.object("project", "location", "bucket", "keyRing", "key", "prefix", "people");
    var people = List.copyOf(item.names("people"));
    if (people.isEmpty()) throw item.at("people").error("name at least one Google account");
    for (var person : people) {
      if (!person.matches("[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}")
          || person.endsWith("gserviceaccount.com"))
        throw item.at("people").error("expected the e-mail addresses of people");
    }
    return new Google(
        plain(item, "project"),
        plain(item, "location"),
        plain(item, "bucket"),
        plain(item, "keyRing"),
        plain(item, "key"),
        plain(item, "prefix"),
        people);
  }

  private static String plain(Settings item, String key) {
    String value = item.string(key);
    if (!value.matches("[A-Za-z0-9][A-Za-z0-9._/:-]*"))
      throw item.at(key).error("unsupported name");
    return value;
  }
}
