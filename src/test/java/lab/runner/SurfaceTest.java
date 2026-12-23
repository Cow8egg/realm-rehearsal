package lab.runner;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.file.Path;
import org.junit.jupiter.api.Test;

class SurfaceTest {
  private static final String VALID =
      """
      {"keycloak": "https://sso.example.test", "realm": "r", "api": "https://api.example.test",
       "apiClient": "api", "contract": "c.csv",
       "resource": {"id": "7"},
       "observe": {"caller": "a", "path": "/x/{id}", "fields": {"state": "/state"}},
       "routes": [{"method": "GET", "path": "/x/{id}"}],
       "callers": {
         "a": {"grant": "client_credentials", "client": "a", "secret": {"env": "A"}},
         "b": {"grant": "none"}}}
      """;

  private static Surface parse(String text) {
    return Surface.parse(Path.of("s.json"), text, name -> null);
  }

  private static void refused(String from, String to, String message) {
    assertTrue(VALID.contains(from));
    var problem = assertThrows(Problem.class, () -> parse(VALID.replace(from, to)));
    assertEquals(Problem.INPUT, problem.status);
    assertTrue(problem.getMessage().contains(message), problem.getMessage());
  }

  @Test
  void acceptsAMinimalFile() {
    var surface = parse(VALID);
    assertEquals("https://sso.example.test/realms/r", surface.issuer());
    assertNull(surface.callers().get("a").roles());
  }

  @Test
  void literalCredentialsAreRefusedWithoutRepeatingThem() {
    var problem =
        assertThrows(
            Problem.class, () -> parse(VALID.replace("{\"env\": \"A\"}", "\"do-not-print\"")));
    assertTrue(problem.getMessage().contains("callers a secret: holds a literal credential"));
    assertFalse(problem.getMessage().contains("do-not-print"));
    problem = assertThrows(Problem.class, () -> parse("{\"secret\": do-not-print}"));
    assertFalse(problem.getMessage().contains("do-not-print"));
  }

  @Test
  void mistakesNameTheirLocation() {
    refused("\"realm\"", "\"relam\"", "unknown key \"relam\"");
    refused("\"b\": {", "\"a\": {", "duplicate key");
    refused("https://api.", "http://api.", "use https");
    refused("https://api.", "https://user@api.", "base URL");
    refused("\"path\": \"/x/{id}\"}]", "\"path\": \"x\"}]", "routes[0] path");
    refused("\"path\": \"/x/{id}\"}]", "\"path\": \"/../admin\"}]", "absolute path");
    refused("\"grant\": \"none\"", "\"attack\": \"magic\", \"from\": \"a\"", "unknown attack");
    refused("\"grant\": \"none\"", "\"attack\": \"alg-none\", \"from\": \"b\"", "from must name");
    refused("{\"caller\": \"a\"", "{\"caller\": \"b\"", "declared caller with a real token");
  }

  @Test
  void aWriteCannotBeDeclaredWithoutAnObserver() {
    var text = VALID.replaceAll("\"observe\".*\n", "").replace("\"GET\"", "\"POST\"");
    var problem = assertThrows(Problem.class, () -> parse(text));
    assertTrue(problem.getMessage().contains("observe is required"));
  }

  @Test
  void plainHttpIsForLoopbackOrAnExplicitDecision() {
    parse(VALID.replace("https://api.example.test", "http://127.0.0.1:9000"));
    parse(
        VALID
            .replace("https://api.", "http://api.")
            .replace("\"realm\"", "\"allowHttp\": true, \"realm\""));
  }
}
