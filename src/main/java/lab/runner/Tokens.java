package lab.runner;

import static java.nio.charset.StandardCharsets.UTF_8;

import java.math.BigInteger;
import java.net.URLEncoder;
import java.security.*;
import java.security.spec.RSAPublicKeySpec;
import java.time.Instant;
import java.util.*;
import java.util.function.UnaryOperator;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import lab.runner.Surface.Caller;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/** Requests genuine tokens and derives forged ones from them. Token values never leave memory. */
final class Tokens {
  private static final int LONGEST_WAIT = 90;
  private final Surface surface;
  private final Http http;
  private final UnaryOperator<String> environment;
  private final Map<String, String> reusable = new HashMap<>();

  Tokens(Surface surface, Http http, UnaryOperator<String> environment) {
    this.surface = surface;
    this.http = http;
    this.environment = environment;
  }

  /** Reads every credential once so a missing one fails before the first request. */
  void checkCredentials() {
    var all = new ArrayList<>(surface.callers().values());
    if (surface.admin() != null) all.add(surface.admin());
    for (var caller : all) {
      if (caller.secret() != null) caller.secret().read(environment);
      if (caller.credential() != null) caller.credential().read(environment);
    }
  }

  /** The signed issuer decides which realm a token is from, so confirm it before trusting a 401. */
  void checkIssuer() throws Exception {
    String base = surface.keycloak() + "/realms/" + surface.realm();
    var reply = http.send(base + "/.well-known/openid-configuration", "GET", null, null, null);
    Problem.require(
        reply.status() == 200,
        "Realm " + surface.realm() + " answered HTTP " + reply.status() + " at " + base);
    String issuer = Settings.JSON.readTree(reply.body()).path("issuer").asString("");
    Problem.require(
        issuer.equals(surface.issuer()),
        "Keycloak reports issuer " + issuer + ". Set \"issuer\" if that is the right server");
  }

  /** A new token for each call, or null for a caller without one. */
  String issue(Caller caller) throws Exception {
    if (caller.attack()) return forge(caller);
    if (caller.grant().equals("none")) return null;
    String token =
        caller.grant().equals("bearer")
            ? caller.credential().read(environment)
            : request(surface.keycloak(), caller, http, environment);
    if (caller.audience() != null) {
      var audience = new HashSet<String>();
      var claim = claims(token).path("aud");
      if (claim.isString()) audience.add(claim.asString());
      claim.forEach(entry -> audience.add(entry.asString()));
      boolean foreign = !caller.audience().equals(surface.audience());
      Problem.require(
          audience.contains(caller.audience())
              && !(foreign && audience.contains(surface.audience())),
          "Token for " + caller.name() + " has audience " + audience);
    }
    return token;
  }

  /** Observation and set-up calls may share a token while it has enough time left. */
  synchronized String reuse(Caller caller) throws Exception {
    String token = reusable.get(caller.name());
    if (token == null
        || claims(token).path("exp").asLong(0) < Instant.now().getEpochSecond() + 20) {
      token = issue(caller);
      reusable.put(caller.name(), token);
    }
    return token;
  }

  static String request(
      String keycloak, Caller caller, Http http, UnaryOperator<String> environment)
      throws Exception {
    if (caller.grant().equals("bearer")) return caller.credential().read(environment);
    var form = new LinkedHashMap<String, String>();
    form.put("grant_type", caller.grant());
    form.put("client_id", caller.client());
    if (caller.secret() != null) form.put("client_secret", caller.secret().read(environment));
    if (caller.user() != null) {
      form.put("username", caller.user());
      form.put("password", caller.credential().read(environment));
    }
    if (caller.scope() != null) form.put("scope", caller.scope());
    var body = new StringJoiner("&");
    form.forEach((key, value) -> body.add(key + "=" + URLEncoder.encode(value, UTF_8)));
    var reply =
        http.send(
            keycloak + "/realms/" + caller.realm() + "/protocol/openid-connect/token",
            "POST",
            "application/x-www-form-urlencoded",
            body.toString(),
            null);
    if (reply.status() != 200) {
      throw new Problem(
          Problem.OPERATIONAL,
          "Keycloak refused a token for "
              + caller.name()
              + ": HTTP "
              + reply.status()
              + reason(reply.body()));
    }
    String token = Settings.JSON.readTree(reply.body()).path("access_token").asString("");
    Problem.require(!token.isBlank(), "Keycloak returned no access token for " + caller.name());
    return token;
  }

  private static String reason(String body) {
    try {
      var error = Settings.JSON.readTree(body);
      String text =
          error.path("error").asString("") + " " + error.path("error_description").asString("");
      return text.matches("[A-Za-z0-9_ .,:'-]{2,160}") ? " " + text.strip() : "";
    } catch (tools.jackson.core.JacksonException e) {
      return "";
    }
  }

  static JsonNode claims(String token) {
    try {
      return Settings.JSON.readTree(Base64.getUrlDecoder().decode(token.split("\\.")[1]));
    } catch (RuntimeException e) {
      throw new Problem(Problem.OPERATIONAL, "Expected a JWT access token");
    }
  }

  Set<String> roles(JsonNode claims) {
    var roles = new TreeSet<String>();
    (surface.apiClient() == null
            ? claims.path("realm_access")
            : claims.path("resource_access").path(surface.apiClient()))
        .path("roles")
        .forEach(role -> roles.add(role.asString()));
    roles.removeAll(builtIn(surface));
    return roles;
  }

  /** Realm roles Keycloak creates by itself. They never stand for a permission of the API. */
  static Set<String> builtIn(Surface surface) {
    return surface.apiClient() != null
        ? Set.of()
        : Set.of("offline_access", "uma_authorization", "default-roles-" + surface.realm());
  }

  /** Waits until a genuine token has really expired, including the API's allowed clock skew. */
  void awaitExpiry(String token) throws InterruptedException {
    long left = claims(token).path("exp").asLong(0) - Instant.now().getEpochSecond();
    Problem.require(
        left <= LONGEST_WAIT,
        "The expired attack would wait "
            + left
            + " s. Derive it from a client whose access tokens live at most "
            + LONGEST_WAIT
            + " s");
    Thread.sleep(Math.max(0, left + surface.clockSkewSeconds() + 1) * 1000);
  }

  private String forge(Caller attack) throws Exception {
    String genuine = issue(surface.callers().get(attack.from()));
    if (attack.grant().equals("expired")) return genuine;
    String[] part = genuine.split("\\.");
    Problem.require(part.length == 3, "Expected a signed JWT from " + attack.from());
    var header = (ObjectNode) Settings.JSON.readTree(Base64.getUrlDecoder().decode(part[0]));
    return switch (attack.grant()) {
      case "bad-signature" -> {
        byte[] signature = Base64.getUrlDecoder().decode(part[2]);
        signature[0] ^= 1;
        yield part[0] + "." + part[1] + "." + encode(signature);
      }
      case "edited-claims" -> {
        var claims = (ObjectNode) claims(genuine);
        merge(claims, attack.claims());
        yield part[0] + "." + encode(claims.toString().getBytes(UTF_8)) + "." + part[2];
      }
      case "alg-none" -> {
        header.put("alg", "none");
        yield encode(header.toString().getBytes(UTF_8)) + "." + part[1] + ".";
      }
      case "self-signed" -> {
        header.put("alg", "RS256");
        var generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        String input = encode(header.toString().getBytes(UTF_8)) + "." + part[1];
        var signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(generator.generateKeyPair().getPrivate());
        signer.update(input.getBytes(UTF_8));
        yield input + "." + encode(signer.sign());
      }
      case "hs256-key" -> {
        // A verifier that trusts the header would use its public key as the shared secret.
        byte[] key = publicKey(header.path("kid").asString("")).getBytes(UTF_8);
        header.put("alg", "HS256");
        String input = encode(header.toString().getBytes(UTF_8)) + "." + part[1];
        var mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        yield input + "." + encode(mac.doFinal(input.getBytes(UTF_8)));
      }
      default -> throw new IllegalStateException();
    };
  }

  private String publicKey(String kid) throws Exception {
    var reply =
        http.send(
            surface.keycloak() + "/realms/" + surface.realm() + "/protocol/openid-connect/certs",
            "GET",
            null,
            null,
            null);
    Problem.require(reply.status() == 200, "Cannot read the realm's public keys");
    for (var key : Settings.JSON.readTree(reply.body()).path("keys")) {
      if (!key.path("kid").asString("").equals(kid)) continue;
      Problem.require(
          key.path("kty").asString("").equals("RSA"), "hs256-key needs an RSA realm key");
      var decoder = Base64.getUrlDecoder();
      var rsa =
          new RSAPublicKeySpec(
              new BigInteger(1, decoder.decode(key.path("n").asString())),
              new BigInteger(1, decoder.decode(key.path("e").asString())));
      return "-----BEGIN PUBLIC KEY-----\n"
          + Base64.getMimeEncoder(64, new byte[] {'\n'})
              .encodeToString(KeyFactory.getInstance("RSA").generatePublic(rsa).getEncoded())
          + "\n-----END PUBLIC KEY-----\n";
    }
    throw new Problem(Problem.OPERATIONAL, "The realm does not publish the key of its own token");
  }

  private static void merge(ObjectNode target, JsonNode changes) {
    for (var name : changes.propertyNames()) {
      if (changes.get(name).isObject() && target.path(name).isObject())
        merge((ObjectNode) target.get(name), changes.get(name));
      else target.set(name, changes.get(name));
    }
  }

  private static String encode(byte[] data) {
    return Base64.getUrlEncoder().withoutPadding().encodeToString(data);
  }
}
