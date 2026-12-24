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
    return adoption(state, secret, "");
  }

  private static Adoption adoption(String state, String secret, String notSecret) {
    String text =
        """
        {"keycloak": "https://sso.example.test", "realm": "acme", "keycloakVersion": "26.8.4",
         "credential": {"grant": "client_credentials", "client": "reader", "secret": %s},
         "state": %s, "notSecret": [%s]}"""
            .formatted(secret, state, notSecret);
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
    var discovery = new Discovery(adoption, null, () -> "", redactor, json("{}"));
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
    var generator = new Generator(discovery, adoption, schema, redactor, json("{}"), json("{}"));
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

  private static final String RANDOM = HexFormat.of().formatHex(random(20));
  private static final String SHOP =
      """
      {"keycloak_openid_client": {"block": {"attributes": {
        "realm_id": {"required": true}, "client_id": {"required": true},
        "base_url": {"optional": true}, "description": {"optional": true},
        "extra_config": {"optional": true, "type": ["map", "string"]}}}},
       "keycloak_custom_identity_provider_mapper": {"block": {"attributes": {
        "realm": {"required": true}, "name": {"required": true},
        "extra_config": {"optional": true, "type": ["map", "string"]}}}}}""";
  private static final String MODELLED =
      """
      {"client": ["clientId", "description", "baseUrl"],
       "suppressed": {"keycloak_openid_client": ["base_url"]}}""";

  private static byte[] random(int count) {
    var bytes = new byte[count];
    new java.security.SecureRandom().nextBytes(bytes);
    return bytes;
  }

  /** Lets the provider answer with state until the plan is clean. Returns code and report. */
  private String generate(Adoption adoption, Item item, String state) throws Exception {
    var redactor = new Redactor();
    redactor.learn(item.source);
    var discovery = new Discovery(adoption, null, () -> "", redactor, json("{}"));
    discovery.items.put(item.address(), item);
    var generator =
        new Generator(discovery, adoption, json(SHOP), redactor, json(MODELLED), json("{}"));
    var plan =
        json(
            """
            {"resource_changes": [{"address": "%s", "change": {"importing": {"id": "1"},
              "actions": ["no-op"], "before": %s, "after": %s}}]}"""
                .formatted(item.address(), state, state));
    for (int i = 0; !generator.settle(plan); i++) assertTrue(i < 8, "no end");
    generator.write(dir);
    return Files.readString(dir.resolve(item.file)) + generator.report("Plan", Set.of());
  }

  private static Item shop(String source) {
    return new Item("clients.tf", "keycloak_openid_client", "shop", "acme/1", "client shop")
        .with("client_id", "shop")
        .from("client", json(source));
  }

  @Test
  void secretsByValueAreNamedAndLeftOut() throws Exception {
    var item =
        shop(
            """
            {"clientId": "shop", "baseUrl": "https://shop.example.test/?token=%s",
             "attributes": {"legacy": "%s", "color": "turquoise"}}"""
                .formatted(RANDOM, RANDOM + "0"));
    String text =
        generate(
            adoption(LOCAL),
            item,
            "{\"client_id\": \"shop\", \"base_url\": \"https://shop.example.test/?token=%s\"}"
                .formatted(RANDOM));
    assertFalse(text.contains(RANDOM), "a secret was written");
    assertTrue(text.contains("ignore_changes = [base_url"), text);
    assertTrue(text.contains("\"color\" = \"turquoise\""), text);
    assertTrue(text.contains("client shop: base_url ("), text);
    assertTrue(text.contains("Its value is in the encrypted state only"), text);
    assertTrue(text.contains("client shop: attributes[\"legacy\"] ("), text);
    assertTrue(text.contains("Its value is in neither the code nor the state"), text);
  }

  @Test
  void anExceptionCoversOneSettingAndNothingElse() throws Exception {
    String source = "{\"clientId\": \"shop\", \"attributes\": {\"release\": \"%s\"}}";
    String state = "{\"client_id\": \"shop\"}";
    String reader = "{\"env\": \"READER\"}";
    String entry = "\"client shop: attributes[\\\"release\\\"]\"";
    String text = generate(adoption(LOCAL, reader, entry), shop(source.formatted(RANDOM)), state);
    assertTrue(text.contains("\"release\" = \"" + RANDOM + "\""), text);
    String other = entry.replace("shop", "till");
    text = generate(adoption(LOCAL, reader, other), shop(source.formatted(RANDOM)), state);
    assertFalse(text.contains(RANDOM), text);
    for (var bad : List.of("*", "client shop: *", "release", RANDOM, "client shop: " + RANDOM)) {
      var problem =
          assertThrows(
              Problem.class, () -> adoption(LOCAL, reader, Settings.JSON.writeValueAsString(bad)));
      assertFalse(problem.getMessage().contains(RANDOM), problem.getMessage());
    }
  }

  @Test
  void anUpdateThatCouldEraseSettingsIsBlocked() throws Exception {
    var item =
        new Item("identity.tf", "keycloak_custom_identity_provider_mapper", "site", "1", "mapper")
            .with("name", "site")
            .from(
                "idpMapper",
                json("{\"name\": \"site\", \"config\": {\"attribute.value\": \"north\"}}"));
    String text = generate(adoption(LOCAL), item, "{\"name\": \"site\"}");
    assertTrue(text.contains("ignore_changes = all"), text);
    assertTrue(text.contains("\"attribute.value\" = \"north\""), text);
    assertTrue(text.contains("_mapper.site`: config[\"attribute.value\"]"), text);
    // Clients keep what an update does not mention, so they need no such protection.
    text = generate(adoption(LOCAL), shop("{\"clientId\": \"shop\"}"), "{\"client_id\": \"shop\"}");
    assertFalse(text.contains("ignore_changes"), text);
  }

  @Test
  void protectedObjectsAreNamedUntilTakenOver() throws Exception {
    String code =
        """
        resource "keycloak_realm" "realm" {
          # ignore_changes = all
          lifecycle {
            ignore_changes = %s
          }
        }
        resource "keycloak_role" "clerk" {
          description = "ignore_changes = all"
          lifecycle {
            ignore_changes = [description]
          }
        }
        """;
    Files.writeString(dir.resolve("realm.tf"), code.formatted("all"));
    assertEquals(Set.of("keycloak_realm.realm"), Project.untouchable(dir));
    Files.writeString(dir.resolve("realm.tf"), code.formatted("[smtp_server]"));
    assertEquals(Set.of(), Project.untouchable(dir));
  }

  @Test
  void longStringsInTheCodeAreSkippedWhole() {
    String text = "x\\n\\\"y".repeat(50_000);
    assertEquals(
        "a = \"\"\nb = \"\" \nc = \"open\nbackend \"\" {",
        Project.withoutStrings(
            "a = \"" + text + "\"\nb = \"#\" # note\nc = \"open\nbackend \"local\" {"));
  }
}
