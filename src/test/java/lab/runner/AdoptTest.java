package lab.runner;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

import java.net.URLEncoder;
import java.nio.file.*;
import java.util.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.JsonNode;

/** The rules that keep secrets out of generated code. The example proves the whole flow. */
class AdoptTest {
  private static final String SECRET = "p\"a/s+s%w&rd-éè-0123456789";
  private static final String LOCAL =
      "{\"local\": {\"passphrase\": {\"env\": \"STATE_PASSPHRASE\"}}}";
  private static final String GOOGLE =
      """
      {"gcp": {"project": "p1", "location": "europe-west3", "bucket": "b1", "keyRing": "r1",
               "key": "k1", "prefix": "keycloak/acme", "people": ["ada@example.test"]}}""";
  @TempDir private Path dir;

  private static Adoption adoption(String state) {
    return adoption(state, "{\"env\": \"READER\"}");
  }

  private static Adoption adoption(String state, String secret) {
    String text =
        """
        {"keycloak": "https://sso.example.test", "realm": "acme", "keycloakVersion": "26.8.4",
         "credential": {"grant": "client_credentials", "client": "reader", "secret": %s},
         "state": %s}"""
            .formatted(secret, state);
    return Adoption.parse("adopt.json", text, name -> null);
  }

  private static JsonNode json(String text) {
    return Settings.JSON.readTree(text);
  }

  private void project(Adoption adoption) throws Exception {
    Files.writeString(dir.resolve("versions.tf"), Project.versions());
    Files.writeString(dir.resolve("provider.tf"), Project.provider(adoption));
    Files.writeString(dir.resolve("encryption.tf"), Project.encryption(adoption));
  }

  private void refused(Adoption adoption, Map<String, String> environment) {
    var problem = assertThrows(Problem.class, () -> Project.check(dir, adoption, environment));
    assertEquals(2, problem.status);
  }

  @Test
  void configurationNeverHoldsASecret() {
    var problem = assertThrows(Problem.class, () -> adoption(LOCAL, "\"a-literal-secret-value\""));
    assertFalse(problem.getMessage().contains("a-literal-secret-value"));
    assertThrows(
        Problem.class, () -> adoption("{\"local\": {\"passphrase\": \"typed-into-the-file\"}}"));
  }

  @Test
  void googleStateBelongsToPeople() {
    assertEquals(
        "projects/p1/locations/europe-west3/keyRings/r1/cryptoKeys/k1",
        adoption(GOOGLE).google().keyId());
    String robot = GOOGLE.replace("ada@example.test", "ci@p1.iam.gserviceaccount.com");
    assertThrows(Problem.class, () -> adoption(robot));
    assertThrows(Problem.class, () -> adoption(GOOGLE.replace("\"ada@example.test\"", "")));
    assertThrows(Problem.class, () -> adoption("{}"));
  }

  @Test
  void encryptionHasNoWayAround() throws Exception {
    for (var state : List.of(LOCAL, GOOGLE)) {
      String code = Project.encryption(adoption(state));
      assertEquals(2, code.split("enforced = true", -1).length - 1);
      assertFalse(code.contains("fallback {") || code.contains("unencrypted\""));
      project(adoption(state));
      Project.check(dir, adoption(state), Map.of());
    }
  }

  @Test
  void alteredEncryptionIsRefused() throws Exception {
    var adoption = adoption(GOOGLE);
    project(adoption);
    var file = dir.resolve("encryption.tf");
    String good = Files.readString(file);
    for (var bad :
        List.of(
            good.replace("enforced = true", "enforced = false"),
            good.replace("cryptoKeys/k1", "cryptoKeys/k2"),
            good.replace("bucket = \"b1\"", "bucket = \"b2\""),
            Project.encryption(adoption(LOCAL)),
            "")) {
      Files.writeString(file, bad);
      refused(adoption, Map.of());
    }
    Files.delete(file);
    refused(adoption, Map.of());
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "a.tofu",
        "a.tofu.json",
        "a.tf.json",
        "override.tf",
        "a_override.tf",
        "terraform.tfvars",
        "a.auto.tfvars.json"
      })
  void filesThatCouldOverrideAreRefused(String name) throws Exception {
    project(adoption(LOCAL));
    Files.writeString(dir.resolve(name), "");
    refused(adoption(LOCAL), Map.of());
  }

  @Test
  void onlyRealBlocksCount() throws Exception {
    project(adoption(LOCAL));
    var extra = dir.resolve("extra.tf");
    Files.writeString(
        extra, "# encryption {\nresource \"x\" \"y\" {\n  text = \"the backend \\\"z\\\" {\"\n}\n");
    Project.check(dir, adoption(LOCAL), Map.of("PATH", "/bin"));
    for (var code : List.of("encryption {}", "backend \"http\" {}", "cloud {}")) {
      Files.writeString(extra, "terraform {\n  " + code + "\n}\n");
      refused(adoption(LOCAL), Map.of());
    }
    Files.delete(extra);
    refused(adoption(LOCAL), Map.of("TF_ENCRYPTION", "{}"));
    refused(adoption(LOCAL), Map.of("TF_CLI_ARGS_plan", "-lock=false"));
  }

  @Test
  void unencryptedOutputIsDeleted() throws Exception {
    var state = dir.resolve("terraform.tfstate");
    Files.writeString(state, "{\"meta\":{},\"encrypted_data\":\"eA==\"}");
    Project.checkEncrypted(state);
    Files.writeString(state, "{\"version\":4,\"resources\":[]}");
    assertThrows(Problem.class, () -> Project.checkEncrypted(state));
    assertFalse(Files.exists(state));
  }

  @Test
  void secretsAreRecognisedInEveryEncoding() {
    var redactor = new Redactor();
    redactor.learn(json("{\"config\": {\"clientSecret\": [%s]}}".formatted(Hcl.quote(SECRET))));
    var bytes = SECRET.getBytes(UTF_8);
    var base64 = Base64.getEncoder();
    for (var form :
        List.of(
            SECRET,
            Settings.JSON.writeValueAsString(SECRET),
            URLEncoder.encode(SECRET, UTF_8),
            HexFormat.of().formatHex(bytes),
            base64.encodeToString(bytes),
            base64.encodeToString(("a:" + SECRET).getBytes(UTF_8)),
            base64.encodeToString(("ab:" + SECRET).getBytes(UTF_8)))) {
      assertTrue(redactor.found("before " + form + " after"), form);
      assertFalse(redactor.clean(form).contains(form));
    }
    assertEquals("harmless", redactor.clean("harmless"));
  }

  @Test
  void settingsAboutSecretsAreNotSecrets() {
    for (var name :
        List.of(
            "clientSecret",
            "smtpPassword",
            "bindCredential",
            "privateKey",
            "secret.key",
            "saml.signing.private.key",
            "apiToken")) assertTrue(Redactor.secret(name, json("\"value-of-it\"")), name);
    for (var name :
        List.of(
            "passwordPolicy",
            "webAuthnPolicyPasswordlessRpEntityName",
            "tokenUrl",
            "access.token.signed.response.alg"))
      assertFalse(Redactor.secret(name, json("\"value-of-it\"")), name);
    assertFalse(Redactor.secret("client.secret.creation.time", json("\"1766500000\"")));
    var redactor = new Redactor();
    redactor.learn(json("{\"clientSecret\": \"**********\"}"));
    assertFalse(redactor.found("**********"));
  }

  @Test
  void valuesCannotBecomeExpressions() {
    assertEquals("\"$${file(\\\"x\\\")} %%{ if a }\"", Hcl.quote("${file(\"x\")} %{ if a }"));
  }

  @Test
  void widerCredentialsAreNamed() {
    String roles = "{\"resource_access\": {\"realm-management\": {\"roles\": [%s]}}}";
    assertEquals(
        Set.of(), Adopt.excess(json(roles.formatted("\"view-realm\", \"query-users\"")), "acme"));
    assertEquals(
        Set.of("manage-clients"),
        Adopt.excess(json(roles.formatted("\"view-realm\", \"manage-clients\"")), "acme"));
    assertFalse(Adopt.excess(json("{\"iss\": \"https://x/realms/master\"}"), "acme").isEmpty());
  }

  @Test
  void differencesAreCopiedAndSecretsAreNot() throws Exception {
    var adoption = adoption(LOCAL);
    var redactor = new Redactor();
    var discovery = new Discovery(adoption, null, () -> "", redactor, json("{}"), json("{}"));
    var item = new Item("clients.tf", "keycloak_openid_client", "shop", "acme/1", "client shop");
    discovery.items.put(item.address(), item.with("client_id", "shop"));
    var schema =
        json(
            """
            {"keycloak_openid_client": {"block": {"attributes": {
              "realm_id": {"optional": true, "computed": true}, "client_id": {"required": true},
              "description": {"optional": true}, "other_secret": {"optional": true, "sensitive": true},
              "valid_redirect_uris": {"optional": true, "computed": true},
              "client_secret": {"optional": true, "computed": true, "sensitive": true}}}}}""");
    var generator = new Generator(discovery, adoption, schema, redactor);
    var plan =
        json(
            """
            {"resource_changes": [{"address": "keycloak_openid_client.shop", "change": {
              "importing": {"id": "acme/1"}, "actions": ["update"],
              "before": {"id": "1", "client_id": "shop", "description": "Shop", "client_secret": "s-1",
                         "other_secret": "s-2", "valid_redirect_uris": ["https://shop.example.test"]},
              "before_sensitive": {"client_secret": true, "other_secret": true},
              "after": {"id": "1", "client_id": "shop", "description": "", "client_secret": "s-1",
                        "valid_redirect_uris": ["https://shop.example.test"]}}}]}""");
    assertFalse(generator.settle(plan));
    generator.write(dir);
    String code = Files.readString(dir.resolve("clients.tf"));
    assertTrue(code.contains("description = \"Shop\""), code);
    // The provider would accept any address here, so the code has to say which one is right.
    assertTrue(code.contains("https://shop.example.test"), code);
    assertTrue(code.contains("ignore_changes = [other_secret]"), code);
    assertFalse(code.contains("s-1") || code.contains("s-2"), code);
  }
}
