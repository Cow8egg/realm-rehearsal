package lab.runner;

import java.util.*;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/** Brute force and header settings of a realm. The provider writes them but never imports them. */
final class Defences {
  private static final Map<String, String> BRUTE_FORCE =
      Map.of(
          "bruteForceStrategy", "brute_force_strategy",
          "failureFactor", "max_login_failures",
          "waitIncrementSeconds", "wait_increment_seconds",
          "quickLoginCheckMilliSeconds", "quick_login_check_milli_seconds",
          "minimumQuickLoginWaitSeconds", "minimum_quick_login_wait_seconds",
          "maxFailureWaitSeconds", "max_failure_wait_seconds",
          "maxDeltaTimeSeconds", "failure_reset_time_seconds",
          "permanentLockout", "permanent_lockout",
          "maxTemporaryLockouts", "max_temporary_lockouts",
          "maxSecondaryAuthFailures", "max_secondary_auth_failures");
  private static final Map<String, String> HEADERS =
      Map.of(
          "contentSecurityPolicy", "content_security_policy",
          "contentSecurityPolicyReportOnly", "content_security_policy_report_only",
          "referrerPolicy", "referrer_policy",
          "strictTransportSecurity", "strict_transport_security",
          "xContentTypeOptions", "x_content_type_options",
          "xFrameOptions", "x_frame_options",
          "xRobotsTag", "x_robots_tag",
          "xXSSProtection", "x_xss_protection");

  private Defences() {}

  static boolean owns(String name) {
    return name.equals("bruteForceProtected")
        || BRUTE_FORCE.containsKey(name)
        || HEADERS.containsKey(name);
  }

  /** Whether the block below carries this setting. Limits of a switched off check have no place. */
  static boolean writes(String name, JsonNode realm) {
    return HEADERS.containsKey(name) || realm.path("bruteForceProtected").asBoolean(false);
  }

  /** Builds the block security_defenses from the realm as Keycloak returned it. */
  static ObjectNode block(JsonNode realm) {
    var all = Settings.JSON.createObjectNode();
    if (realm.path("bruteForceProtected").asBoolean(false))
      copy(BRUTE_FORCE, realm, all.putArray("brute_force_detection").addObject());
    var headers = realm.path("browserSecurityHeaders");
    if (!headers.isEmpty()) copy(HEADERS, headers, all.putArray("headers").addObject());
    return all;
  }

  private static void copy(Map<String, String> names, JsonNode from, ObjectNode to) {
    for (var name : new TreeMap<>(names).entrySet())
      if (!Coverage.empty(from.path(name.getKey())))
        to.set(name.getValue(), from.get(name.getKey()));
  }
}
