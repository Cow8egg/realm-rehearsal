package lab.runner;

import java.util.*;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;

/**
 * Accounts for every setting Keycloak returned. The provider reads less than it writes, so a clean
 * import can still hide settings, and a later update can overwrite them with nothing.
 */
final class Coverage {
  /** One setting with a value. path is how REPORT.md names it. parent is the map it lives in. */
  record Leaf(String path, String parent, String name, JsonNode value) {}

  // Ids, positions and parts that are objects of their own with their own lines in the report.
  private static final Set<String> STRUCTURE =
      Set.of(
          "id",
          "internalId",
          "containerId",
          "parentId",
          "access",
          "path",
          "subGroups",
          "subGroupCount",
          "protocolMappers",
          "defaultClientScopes",
          "optionalClientScopes",
          "defaultGroups",
          "defaultRole",
          "clientPolicies",
          "clientProfiles",
          "composite",
          "composites",
          "clientRole",
          "clientRoles",
          "notBefore",
          "realmRoles",
          "authenticationExecutions");
  private static final Set<String> REALM =
      Set.of(
          "eventsEnabled",
          "eventsExpiration",
          "eventsListeners",
          "enabledEventTypes",
          "adminEventsEnabled",
          "adminEventsDetailsEnabled");
  private static final Set<String> STEP =
      Set.of(
          "index",
          "level",
          "flowId",
          "authenticationConfig",
          "configurable",
          "requirementChoices",
          "providerId",
          "displayName",
          "authenticationFlow");
  private static final Set<String> FLOW = Set.of("topLevel", "builtIn");

  /** Provider names that cannot be derived from Keycloak's. A star means the value differs too. */
  private static final Map<String, String> ALIASES = new HashMap<>();

  static {
    String table =
        """
        publicClient *access_type
        bearerOnly *access_type
        dpop.bound.access.tokens require_dpop_bound_tokens
        client_credentials.use_refresh_token use_refresh_tokens_client_credentials
        backchannel.logout.revoke.offline.tokens backchannel_logout_revoke_offline_sessions
        standard.token.exchange.enableRefreshRequestedTokenType *allow_refresh_token_in_standard_token_exchange
        saml.assertion.signature sign_assertions
        saml.server.signature sign_documents
        saml.client.signature client_signature_required
        saml.encrypt encrypt_assertions
        saml.authnstatement include_authn_statement
        saml_name_id_format name_id_format
        saml_signature_canonicalization_method *canonicalization_method
        saml.server.signature.keyinfo.xmlSigKeyInfoKeyNameTransformer signature_key_name
        saml_assertion_consumer_url_post assertion_consumer_post_url
        saml_assertion_consumer_url_redirect assertion_consumer_redirect_url
        saml_single_logout_service_url_post logout_service_post_binding_url
        saml_single_logout_service_url_redirect logout_service_redirect_binding_url
        webAuthnPolicyRpEntityName relying_party_entity_name
        webAuthnPolicyRpId relying_party_id
        webAuthnPolicyPasswordlessRpEntityName relying_party_entity_name
        webAuthnPolicyPasswordlessRpId relying_party_id
        internationalizationEnabled *supported_locales
        nameIDPolicyFormat *name_id_policy_format
        xmlSigKeyInfoKeyNameTransformer xml_sign_key_info_key_name_transformer
        kc.org.domain org_domain
        kc.org.broker.redirect.mode.email org_redirect_mode_email_matches
        defaultScope default_scopes
        disableTypeClaimCheck disable_type_claim_check
        searchScope *search_scope
        useTruststoreSpi use_truststore_spi
        auth *auth
        user username
        adminUrl master_saml_processing_url
        offlineAccess request_refresh_token
        userIp use_user_ip_param
        useJwksUrl *jwks_url
        authType *bind_dn
        connectionTimeout *connection_timeout
        readTimeout *read_timeout
        """;
    for (var line : table.strip().split("\n")) {
      var pair = line.strip().split(" ");
      ALIASES.put(pair[0], pair[1]);
    }
  }

  private static final Pattern DURATION = Pattern.compile("(?:([0-9]+)h)?(?:([0-9]+)m)?([0-9]+)s");

  private Coverage() {}

  /** Every setting that has a value, with the entries of maps one by one. */
  static List<Leaf> leaves(String kind, JsonNode source) {
    var all = new ArrayList<Leaf>();
    for (var key : source.propertyNames()) {
      if (STRUCTURE.contains(key)
          || (kind.equals("realm") && REALM.contains(key))
          || (kind.equals("step") && STEP.contains(key))
          || (kind.equals("flow") && FLOW.contains(key))) continue;
      collect(key, "", key, source.get(key), all);
    }
    return all;
  }

  private static void collect(
      String path, String parent, String name, JsonNode value, List<Leaf> all) {
    if (empty(value)) return;
    if (value.isObject()) {
      for (var key : value.propertyNames())
        collect(path + "[" + Hcl.quote(key) + "]", path, key, value.get(key), all);
      return;
    }
    if (value.isArray() && value.get(0).isObject()) {
      for (var each : value)
        for (var key : each.propertyNames())
          collect(path + "[" + Hcl.quote(key) + "]", path, key, each.get(key), all);
      return;
    }
    // Component settings are lists with one value.
    boolean single = value.isArray() && value.size() == 1;
    if (single && empty(value.get(0))) return;
    all.add(new Leaf(path, parent, name, single ? value.get(0) : value));
  }

  static boolean empty(JsonNode value) {
    return value == null
        || value.isNull()
        || value.isMissingNode()
        || (value.isContainer() && value.isEmpty())
        || (value.isString() && value.asString().isEmpty());
  }

  /** Whether the provider read this setting, judged by its name and its value. */
  static boolean covered(Leaf leaf, JsonNode state) {
    return covered(leaf, "", state);
  }

  private static boolean covered(Leaf leaf, String path, JsonNode state) {
    for (var key : state.propertyNames()) {
      var value = state.get(key);
      if (empty(value)) continue;
      // The presence of a whole block can be the setting.
      if (("*" + key).equals(ALIASES.get(leaf.name()))) return true;
      String here = path + plain(key);
      if (value.isObject()) {
        // Entries of a map keep Keycloak's names.
        if (value.has(leaf.name()) && same(leaf.value(), value.get(leaf.name()))) return true;
        if (covered(leaf, here, value)) return true;
      } else if (value.isArray() && value.get(0).isObject()) {
        for (var each : value) if (covered(leaf, here, each)) return true;
      } else if (named(leaf, key, here, value)) {
        return true;
      }
    }
    return false;
  }

  private static boolean named(Leaf leaf, String key, String path, JsonNode value) {
    String alias = ALIASES.get(leaf.name());
    if (alias != null && alias.startsWith("*")) return key.equals(alias.substring(1));
    if (!same(leaf.value(), value)) return false;
    if (key.equals(alias)) return true;
    String wanted = plain(leaf.name());
    String given = plain(key);
    return alike(wanted, given) || alike(wanted, path);
  }

  /** The same name, or one inside the other with little around it. */
  private static boolean alike(String left, String right) {
    String small = left.length() < right.length() ? left : right;
    String large = small.equals(left) ? right : left;
    return small.equals(large)
        || (small.length() >= 6 && large.contains(small) && small.length() >= 0.7 * large.length());
  }

  private static String plain(String name) {
    return name.toLowerCase(Locale.ROOT)
        .replaceAll("[^a-z0-9]", "")
        .replace("policypasswordless", "passwordlesspolicy");
  }

  /** The provider attribute for a setting, if its value can be written there as it is. */
  static String attribute(Leaf leaf, JsonNode attributes) {
    String alias = ALIASES.get(leaf.name());
    if (alias != null && alias.startsWith("*")) return null;
    if (alias != null && attributes.has(alias)) return alias;
    String wanted = plain(leaf.name());
    for (var key : attributes.propertyNames()) if (plain(key).equals(wanted)) return key;
    return null;
  }

  static boolean same(JsonNode left, JsonNode right) {
    return values(left).equals(values(right));
  }

  /** Lists arrive as arrays, as text joined with ## or as JSON in a text. Order has no meaning. */
  private static Set<String> values(JsonNode node) {
    var values = new TreeSet<String>();
    if (node.isArray()) {
      node.forEach(each -> values.addAll(values(each)));
      return values;
    }
    String text = node.isString() ? node.asString() : node.toString();
    if (text.startsWith("[")) {
      try {
        return values(Settings.JSON.readTree(text));
      } catch (tools.jackson.core.JacksonException e) {
        // An ordinary text.
      }
    }
    var time = DURATION.matcher(text);
    if (time.matches()) {
      long seconds = 0;
      for (int i = 1; i <= 3; i++)
        seconds = seconds * 60 + (time.group(i) == null ? 0 : Long.parseLong(time.group(i)));
      return Set.of(Long.toString(seconds));
    }
    for (var part : text.split("##")) values.add(part.strip().toLowerCase(Locale.ROOT));
    return values;
  }

  /** Settings that follow from the type of the object or that only Keycloak writes. */
  private static final Map<String, Set<String>> FIXED =
      Map.of(
          "client", Set.of("protocol", "nodeReRegistrationTimeout", "surrogateAuthRequired"),
          "samlClient",
              Set.of(
                  "protocol", "nodeReRegistrationTimeout", "surrogateAuthRequired", "bearerOnly"),
          "scope", Set.of("protocol"),
          "idp", Set.of("types"),
          "ldap", Set.of("providerId", "providerType"),
          "ldapMapper", Set.of("providerType"),
          "action", Set.of("providerId"),
          "step", Set.of("alias"),
          "defaultRole", Set.of("name"));

  /** Whether losing this setting would change nothing: a default, or set by Keycloak itself. */
  static boolean standard(String kind, Leaf leaf, JsonNode source, JsonNode defaults) {
    if (leaf.name().matches("client\\.secret\\.(creation|expiration)\\.time|realm_client"))
      return true;
    if (leaf.parent().isEmpty() && FIXED.getOrDefault(kind, Set.of()).contains(leaf.name()))
      return true;
    boolean off = leaf.value().asString("").equals("false");
    if (off && Set.of("consentRequired", "auth", "autoRedirect").contains(leaf.name())) return true;
    // The name of a text in Keycloak's own translations.
    if (leaf.value().asString("").startsWith("${role_")) return true;
    // Keycloak lists some realm settings a second time among the attributes.
    if (kind.equals("realm")
        && leaf.parent().equals("attributes")
        && source.has(leaf.name())
        && same(leaf.value(), source.get(leaf.name()))
        && (empty(defaults.path(leaf.name())) || same(leaf.value(), defaults.path(leaf.name()))))
      return true;
    var node = leaf.parent().isEmpty() ? defaults : defaults.path(leaf.parent());
    var expected = node.path(leaf.name());
    if (empty(expected)) return false;
    return same(leaf.value(), expected);
  }
}
