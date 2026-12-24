package lab.runner;

import static org.junit.jupiter.api.Assertions.*;

import java.security.*;
import java.util.*;
import org.junit.jupiter.api.Test;

/** Secrets by their looks, and what only looks like one. No secret is stored here, only made. */
class DetectorTest {
  private static final SecureRandom RANDOM = new SecureRandom();
  private static final String DIGITS = "0123456789";
  private static final String SMALL = "abcdefghijklmnopqrstuvwxyz";
  private static final String LETTERS = SMALL + SMALL.toUpperCase(Locale.ROOT);

  private static String random(int length, String alphabet) {
    var text = new StringBuilder();
    for (int i = 0; i < length; i++)
      text.append(alphabet.charAt(RANDOM.nextInt(alphabet.length())));
    return text.toString();
  }

  private static String base64(byte[] bytes) {
    return Base64.getEncoder().encodeToString(bytes);
  }

  private static String url(String json) {
    return Base64.getUrlEncoder().withoutPadding().encodeToString(json.getBytes());
  }

  private static String pem(String kind, byte[] bytes) {
    return "-----BEGIN " + kind + "-----\n" + base64(bytes) + "\n-----END " + kind + "-----";
  }

  private static void found(String name, String value, String secret) {
    var texts = Detector.find(name, value).stream().map(Detector.Finding::text).toList();
    assertTrue(texts.stream().anyMatch(text -> text.contains(secret)), "missed in " + name);
    assertFalse(Detector.hide(value).contains(secret), "not hidden in " + name);
  }

  @Test
  void knownFormatsAreFound() {
    String word = LETTERS + DIGITS;
    for (var token :
        List.of(
            "ghp" + "_" + random(36, word),
            "github" + "_pat_" + random(60, word),
            "glpat" + "-" + random(20, word),
            "xoxb" + "-" + random(12, DIGITS) + "-" + random(24, word),
            "AKIA" + random(16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"),
            "AIza" + random(35, word),
            "sk_live" + "_" + random(24, word),
            "npm" + "_" + random(36, word),
            "hvs" + "." + random(24, word),
            "$2b" + "$12$" + random(53, word)))
      found("note", "Use " + token + " for uploads", token);
    String hook = random(24, word);
    found("note", "https://hooks.slack." + "com/services/T0001/B0002/" + hook, hook);
  }

  @Test
  void keysAndTokensAreFound() throws Exception {
    for (var algorithm : List.of("RSA", "EC", "Ed25519")) {
      var pair = KeyPairGenerator.getInstance(algorithm).generateKeyPair();
      var secret = pair.getPrivate().getEncoded();
      found("note", pem("PRIVATE KEY", secret), base64(secret));
      found("cert", base64(secret), base64(secret));
      assertEquals(List.of(), Detector.find("note", base64(pair.getPublic().getEncoded())));
      assertEquals(
          List.of(), Detector.find("note", pem("PUBLIC KEY", pair.getPublic().getEncoded())));
    }
    String sign = random(43, LETTERS + DIGITS);
    String token = url("{\"alg\":\"HS256\"}") + "." + url("{\"sub\":\"mia\"}") + "." + sign;
    found("description", "Example: " + token, token);
    found("jwks", "{\"kty\": \"oct\", \"kid\": \"1\", \"k\": \"" + sign + "\"}", sign);
  }

  /** Certificate chains and long texts must not depend on how deep the stack may grow. */
  @Test
  void longTextsAreSearchedCompletely() throws Exception {
    String token = "ghp" + "_" + random(36, LETTERS + DIGITS);
    String end = " " + token;
    found("note", random(200_000, LETTERS + DIGITS + "+/") + end, token);
    found("note", (random(64, LETTERS + DIGITS + "+/") + "\n").repeat(3000) + end, token);
    found("note", "word ".repeat(40_000) + end, token);
    found("note", "-----BEGIN " + "A ".repeat(100_000) + end, token);
    found("note", "data:image/png" + ";a=b".repeat(50_000) + end, token);
    found("note", "https://example.test/?a=b" + "&a=b".repeat(50_000) + end, token);
    String signed = url("{\"alg\":\"HS256\"}") + ".".repeat(2) + "x" + ".x".repeat(50_000);
    found("note", signed + end, token);
    var generator = KeyPairGenerator.getInstance("RSA");
    generator.initialize(4096);
    var key = generator.generateKeyPair().getPrivate().getEncoded();
    String wrapped = base64(key).replaceAll("(.{64})", "$1\n");
    found("note", wrapped, wrapped.substring(0, 1000));
  }

  @Test
  void addressesWithLoginsAreFound() {
    String word = "pw" + random(8, SMALL) + random(2, DIGITS);
    found("url", "https://shop:" + word + "@idp.example.test/auth", word);
    found("url", "ldap://reader:" + word + "@directory.example.test", word);
    for (var name :
        List.of("token", "api_key", "access_token", "sig", "client_secret", "X-Signature"))
      found("url", "https://example.test/x?a=1&" + name + "=" + word + "&b=2", word);
    found("html", "<img src=\"https://example.test/x?key=" + word + "\">", word);
    found("description", "Test login: demo, password: " + word, word);
    found("description", "Das Passwort ist " + word, word);
  }

  @Test
  void longRandomTextIsFound() {
    int missed = 0;
    for (int i = 0; i < 2000; i++) {
      for (var alphabet :
          List.of(
              LETTERS + DIGITS + "-_", LETTERS + DIGITS + "+/", SMALL + DIGITS, "0123456789abcdef"))
        if (Detector.find("note", random(32, alphabet)).isEmpty()) missed++;
    }
    // Measured at about 1 in 5,000. Text can be random and still consist of ordinary pairs.
    assertTrue(missed <= 16, missed + " of 8000 missed");
    String random = random(40, "0123456789abcdef");
    found("note", "{\"theme\": \"dark\", \"value\": \"" + random + "\"}", random);
    // The name of a setting only excuses randomness, never a known format.
    assertEquals(List.of(), Detector.find("git.commit", random));
    String token = "ghp" + "_" + random(36, LETTERS + DIGITS);
    found("commit", token, token);
  }

  @Test
  void ordinaryTextIsLeftAlone() {
    String hash = random(63, "0123456789abcdef") + "a";
    for (var value :
        List.of(
            UUID.randomUUID().toString(),
            "urn:uuid:" + UUID.randomUUID(),
            "sha256:" + hash,
            "ssh-ed25519 " + base64(new byte[51]) + " mia@example.test",
            "https://sso.example.test/realms/acme/protocol/openid-connect/auth?client_id=shop"
                + "&response_type=code&scope=openid%20profile",
            "https://help.example.test/search?q=password+reset&page=12&lang=de",
            "https://shop.example.test/reset?token=${token}",
            "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
            "http://www.w3.org/2001/10/xml-exc-c14n#WithComments",
            "openid profile email offline_access microprofile-jwt",
            "(&(objectClass=inetOrgPerson)(memberOf=cn=staff,ou=groups,dc=example,dc=test))",
            "org.keycloak.storage.ldap.mappers.LDAPStorageMapper",
            "frame-src 'self'; frame-ancestors 'self'; object-src 'none';",
            "max-age=31536000; includeSubDomains",
            "length(12) and notUsername and passwordHistory(3) and hashIterations(210000)",
            "kunden-portal-frontend-produktion-eu-central-1",
            "GeschaeftsfuehrungFreigabeRechnung2026",
            "Passwort vergessen? Bitte die Personalabteilung fragen.",
            "Your password: at least 12 characters",
            "Password must contain 12 characters",
            "The token expires after 300 seconds",
            "1766500000000000000000",
            "+49 30 1234567890",
            "ada.lovelace+keycloak@example.test",
            "HmacSHA512withRSAandMGF1",
            Redactor.MASK)) assertEquals(List.of(), Detector.find("note", value), value);
    assertEquals(List.of(), Detector.find("build.sha256", hash));
    assertEquals(List.of(), Detector.find("saml.artifact.binding.identifier", hash));
  }

  @Test
  void limitsAreAsDocumented() {
    // docs/adopt.md names these. If one is found one day, change the text there.
    for (var value : List.of("rosebud", "password: rosebud", "Summer2026!", "deadbeef0123"))
      assertEquals(List.of(), Detector.find("note", value), value);
    assertEquals(List.of(), Detector.find("tenant.id", random(32, LETTERS + DIGITS)));
  }
}
