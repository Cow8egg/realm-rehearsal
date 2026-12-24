package lab.runner;

import java.io.IOException;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.*;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/** Turns a live realm into an OpenTofu project that imports it and changes nothing. */
final class Adopt {
  static final String USAGE =
      """
      Usage: ./lab adopt --config FILE --out DIR
             ./lab tofu DIR plan
             ./lab tofu DIR apply [--allow-changes]
        adopt  Read the realm with GET requests and write DIR, which must not exist. Needs no
               Google login. Succeeds only if the plan imports and changes nothing.
        plan   Check the encryption settings and your login, then write an encrypted plan.
        apply  Apply that plan. Anything beyond imports needs --allow-changes.
      Exits 0 on success, 2 for wrong input or refused settings, 4 if a server, login or tool
      failed. tofu plan exits 1 if the realm or the code differs.""";

  private static final int MOST_ROUNDS = 8;
  private static final Set<String> READ_ONLY = Set.of("view-", "query-");

  private final Map<String, String> environment;
  private final Http http = new Http();
  private final Redactor redactor = new Redactor();

  /** Keycloak differs from the last state in something the code does not manage. */
  private boolean changesOnlySeen;

  private Adopt(Map<String, String> environment) {
    this.environment = environment;
  }

  static int main(String[] args) {
    var run = new Adopt(System.getenv());
    try {
      if (args[0].equals("adopt")
          && args.length == 5
          && args[1].equals("--config")
          && args[3].equals("--out")) {
        run.adopt(Path.of(args[2]), Path.of(args[4]));
        return 0;
      }
      if (args.length == 4 && args[1].equals("--baseline")) {
        baseline(Path.of(args[2]), Path.of(args[3]));
        return 0;
      }
      if (args[0].equals("tofu") && args.length == 3 && args[2].equals("plan"))
        return run.plan(Path.of(args[1]));
      if (args[0].equals("tofu") && args.length >= 3 && args[2].equals("apply")) {
        boolean changes = args.length == 4 && args[3].equals("--allow-changes");
        if (args.length == 3 || changes) return run.apply(Path.of(args[1]), changes);
      }
      throw Problem.input(USAGE);
    } catch (Problem e) {
      System.err.println(run.redactor.clean(e.getMessage()));
      return e.status;
    } catch (Exception e) {
      // The message could quote a response, so name only the type.
      System.err.println("Failed: " + e.getClass().getSimpleName());
      return Problem.OPERATIONAL;
    }
  }

  private Adoption load(Path file) {
    return Adoption.load(file, environment::get);
  }

  /** Requests a new access token. The credential itself never reaches OpenTofu. */
  private String login(Adoption adoption) throws Exception {
    return login(adoption, adoption.credential());
  }

  private String login(Adoption adoption, Surface.Caller caller) throws Exception {
    for (var secret : Arrays.asList(caller.secret(), caller.credential()))
      if (secret != null) redactor.add(secret.read(environment::get));
    String token = Tokens.request(adoption.keycloak(), caller, http, environment::get);
    redactor.add(token);
    return token;
  }

  private Tofu tofu(Adoption adoption, Path directory, String passphrase) throws Exception {
    var variables = new HashMap<String, String>();
    variables.put("KEYCLOAK_ACCESS_TOKEN", login(adoption));
    if (passphrase != null) variables.put("TF_VAR_state_passphrase", passphrase);
    var cache = Files.createDirectories(Path.of(System.getProperty("lab.cache", "target/tofu")));
    variables.put("TF_PLUGIN_CACHE_DIR", cache.toAbsolutePath().toString());
    return new Tofu(directory, variables);
  }

  private String resource(String name) throws IOException {
    try (var stream = Adopt.class.getResourceAsStream("/adopt/" + name)) {
      return new String(stream.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
    }
  }

  private void adopt(Path config, Path out) throws Exception {
    var adoption = load(config);
    if (Files.exists(out, LinkOption.NOFOLLOW_LINKS))
      throw Problem.input(out + " already exists. Choose a new directory");
    Tofu.require();
    var baseline = Settings.JSON.readTree(resource("baseline.json"));
    var modelled = Settings.JSON.readTree(resource("modelled.json"));
    var excess = excess(Tokens.claims(login(adoption)), adoption.realm());
    if (!excess.isEmpty())
      System.err.println(
          "Warning: this credential can do more than read: "
              + String.join(", ", excess)
              + ". Adoption needs only view-realm, view-clients, view-users,"
              + " view-identity-providers, view-events and view-organizations");
    var last = new long[1];
    var bearer = new String[1];
    var discovery =
        new Discovery(
            adoption,
            http,
            () -> {
              if (System.nanoTime() - last[0] > 20_000_000_000L || bearer[0] == null) {
                bearer[0] = login(adoption);
                last[0] = System.nanoTime();
              }
              return bearer[0];
            },
            redactor,
            baseline);
    System.err.println("Reading realm " + adoption.realm());
    discovery.run();

    // The working copy is encrypted too, with a key that ends with this process.
    var parent = out.toAbsolutePath().getParent();
    var owner = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"));
    var work = Files.createTempDirectory(parent, ".adopt-", owner);
    var running = new Tofu[1];
    var cleanup =
        new Thread(
            () -> {
              if (running[0] != null) running[0].stop();
              remove(work);
            });
    Runtime.getRuntime().addShutdownHook(cleanup);
    try {
      var random = new byte[32];
      new java.security.SecureRandom().nextBytes(random);
      String passphrase = HexFormat.of().formatHex(random);
      var local =
          new Adoption(
              "",
              adoption.keycloak(),
              adoption.realm(),
              adoption.version(),
              adoption.credential(),
              adoption.credential(),
              null,
              new Surface.Secret("env", "none"),
              Set.of());
      write(work.resolve("versions.tf"), Project.versions());
      write(work.resolve("provider.tf"), Project.provider(adoption));
      write(work.resolve("encryption.tf"), Project.encryption(local));
      write(work.resolve(".terraform.lock.hcl"), resource("providers.lock.hcl"));
      running[0] = tofu(adoption, work, passphrase);
      succeed(running[0].run("init", "-input=false", "-no-color"), "tofu init");
      var schema = schema(running[0]);
      var project =
          new Generator(discovery, adoption, schema, redactor, modelled, baseline.path("defaults"));
      String summary = null;
      for (int round = 1; summary == null; round++) {
        if (round > MOST_ROUNDS) project.giveUp();
        project.write(work);
        running[0] = tofu(adoption, work, passphrase);
        System.err.println("Plan " + round + " for " + project.size() + " objects");
        var result =
            running[0].run(
                "plan", "-input=false", "-json", "-parallelism=8", "-out=" + Project.PLAN);
        if (result.status() != 0) {
          project.refused(result.output());
          continue;
        }
        Project.checkEncrypted(work.resolve(Project.PLAN));
        var shown = running[0].run("show", "-json", Project.PLAN);
        succeed(shown, "tofu show");
        if (project.settle(Settings.JSON.readTree(shown.output())))
          summary = "Plan: " + project.size() + " to import, 0 to add, 0 to change, 0 to destroy";
      }
      succeed(running[0].run("fmt", "-no-color"), "tofu fmt");
      for (var leftover : List.of(Project.PLAN, ".terraform")) remove(work.resolve(leftover));
      write(work.resolve("encryption.tf"), Project.encryption(adoption));
      write(work.resolve(Project.MANIFEST), adoption.text());
      write(work.resolve("REPORT.md"), project.report(summary, excess));
      if (adoption.google() != null) {
        Files.createDirectory(work.resolve("bootstrap"));
        write(work.resolve("bootstrap/main.tf"), Project.bootstrap(adoption.google()));
      }
      inspect(work);
      Files.move(work, out, StandardCopyOption.ATOMIC_MOVE);
      System.out.println(summary);
      System.out.println(
          discovery.leftOut.size()
              + " built-in objects left out, "
              + discovery.unsupported.size()
              + " things not adopted. See "
              + out.resolve("REPORT.md"));
      project.notices().forEach(line -> System.out.println("  " + line));
    } finally {
      remove(work);
      Runtime.getRuntime().removeShutdownHook(cleanup);
    }
  }

  private void write(Path file, String text) throws IOException {
    if (redactor.found(text))
      throw new Problem(
          Problem.OPERATIONAL,
          "A secret would have appeared in " + file.getFileName() + ". Nothing was written");
    Files.writeString(file, text);
  }

  /** Reads back every file, because tofu fmt rewrote them. */
  private void inspect(Path directory) throws IOException {
    try (var files = Files.walk(directory)) {
      for (var file : files.filter(Files::isRegularFile).toList())
        if (redactor.found(Files.readString(file)))
          throw new Problem(Problem.OPERATIONAL, "A secret was found in " + file.getFileName());
    }
  }

  private static void remove(Path path) {
    if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) return;
    try (var files = Files.walk(path)) {
      for (var file : files.sorted(Comparator.reverseOrder()).toList()) Files.deleteIfExists(file);
    } catch (IOException | java.io.UncheckedIOException e) {
      System.err.println("Remove " + path + " by hand. Its state and plan are encrypted");
    }
  }

  private void succeed(Tofu.Result result, String what) {
    if (result.status() != 0)
      throw new Problem(
          Problem.OPERATIONAL, what + " failed: " + redactor.clean(result.errors().strip()));
  }

  private static JsonNode schema(Tofu tofu) throws Exception {
    var result = tofu.run("providers", "schema", "-json");
    Problem.require(result.status() == 0, "Cannot read the provider schema");
    return Settings.JSON
        .readTree(result.output())
        .path("provider_schemas")
        .path("registry.opentofu.org/keycloak/keycloak")
        .path("resource_schemas");
  }

  /** Admin roles in the token that allow more than looking. */
  static SortedSet<String> excess(JsonNode claims, String realm) {
    var excess = new TreeSet<String>();
    for (var client : List.of("realm-management", realm + "-realm", "master-realm"))
      for (var role : claims.path("resource_access").path(client).path("roles"))
        if (READ_ONLY.stream().noneMatch(role.asString()::startsWith)) excess.add(role.asString());
    if (claims.path("iss").asString("").endsWith("/realms/master")) {
      for (var role : claims.path("realm_access").path("roles"))
        if (Set.of("admin", "create-realm").contains(role.asString())) excess.add(role.asString());
      // The admin console client sends a token without roles, so its account decides.
      if (!claims.has("resource_access") && !claims.has("realm_access"))
        excess.add("admin (likely)");
    }
    return excess;
  }

  private record Session(Adoption adoption, Tofu tofu, Map<String, String> variables) {}

  /** Everything that must hold before OpenTofu may touch the real state. */
  private Session open(Path directory) throws Exception {
    var adoption = load(directory.resolve(Project.MANIFEST));
    Tofu.require();
    Project.check(directory, adoption, environment);
    var variables = new HashMap<String, String>();
    // Values for write-only arguments, for example TF_VAR_portal_secret.
    environment.forEach(
        (name, value) -> {
          if (!name.startsWith("TF_VAR_")) return;
          redactor.add(value);
          variables.put(name, value);
        });
    if (adoption.google() != null) {
      String token = GoogleLogin.token(environment);
      redactor.add(token);
      variables.put("GOOGLE_OAUTH_ACCESS_TOKEN", token);
    } else {
      String passphrase = adoption.passphrase().read(environment::get);
      redactor.add(passphrase);
      variables.put("TF_VAR_state_passphrase", passphrase);
    }
    variables.put("KEYCLOAK_ACCESS_TOKEN", login(adoption));
    var cache = Files.createDirectories(Path.of(System.getProperty("lab.cache", "target/tofu")));
    variables.put("TF_PLUGIN_CACHE_DIR", cache.toAbsolutePath().toString());
    var tofu = interruptible(directory, variables);
    succeed(tofu.run("init", "-input=false", "-no-color", "-lockfile=readonly"), "tofu init");
    return new Session(adoption, tofu, variables);
  }

  private static Tofu interruptible(Path directory, Map<String, String> variables) {
    var tofu = new Tofu(directory, variables);
    Runtime.getRuntime().addShutdownHook(new Thread(tofu::interrupt));
    return tofu;
  }

  private int plan(Path directory) throws Exception {
    var tofu = open(directory).tofu();
    Files.deleteIfExists(directory.resolve(Project.PLAN));
    succeed(
        tofu.run("plan", "-input=false", "-no-color", "-parallelism=8", "-out=" + Project.PLAN),
        "tofu plan");
    Project.checkEncrypted(directory.resolve(Project.PLAN));
    return describe(directory, tofu) || changesOnlySeen ? 1 : 0;
  }

  /** Prints addresses and attribute names, never values. Returns whether anything would change. */
  private boolean describe(Path directory, Tofu tofu) throws Exception {
    var shown = tofu.run("show", "-json", Project.PLAN);
    succeed(shown, "tofu show");
    int imports = 0;
    var count = new TreeMap<String, Integer>();
    var named = new HashSet<String>();
    var plan = Settings.JSON.readTree(shown.output());
    // An error message of the provider could quote any of these values later.
    redactor.learn(plan);
    for (var each : plan.path("resource_changes")) {
      var change = each.path("change");
      var actions = new ArrayList<String>();
      change.path("actions").forEach(action -> actions.add(action.asString()));
      if (change.has("importing")) imports++;
      if (actions.equals(List.of("no-op")) || actions.equals(List.of("read"))) continue;
      String action = String.join("+", actions);
      count.merge(action, 1, Integer::sum);
      named.add(each.path("address").asString());
      var changed = new TreeSet<String>();
      var before = change.path("before");
      var after = change.path("after");
      if (before.isObject() && after.isObject())
        for (var key : after.propertyNames())
          if (!after.get(key).equals(before.path(key))) changed.add(key);
      System.out.println(
          "  "
              + action
              + " "
              + each.path("address").asString()
              + (changed.isEmpty() ? "" : ": " + String.join(", ", changed)));
    }
    boolean outside = false;
    var types = plan.path("resource_drift").isEmpty() ? null : schema(tofu);
    // ignore_changes hides these from the plan, but not from this comparison with the last state.
    for (var each : plan.path("resource_drift")) {
      if (named.contains(each.path("address").asString())) continue;
      var names = new TreeSet<String>();
      var before = each.path("change").path("before");
      var after = each.path("change").path("after");
      var block = types.path(each.path("type").asString()).path("block");
      for (var key : after.propertyNames()) {
        var kind = block.path("attributes").path(key);
        boolean settable =
            block.path("block_types").has(key)
                || kind.path("optional").asBoolean()
                || kind.path("required").asBoolean();
        boolean nothing = Coverage.empty(after.get(key)) && Coverage.empty(before.path(key));
        if (settable && !nothing && !after.get(key).equals(before.path(key))) names.add(key);
      }
      if (names.isEmpty()) continue;
      outside = true;
      System.out.println(
          "  changed outside OpenTofu "
              + each.path("address").asString()
              + ": "
              + String.join(", ", names));
    }
    System.out.printf(
        "Plan: %d to import, %d to add, %d to change, %d to destroy, %d to replace%n",
        imports,
        count.getOrDefault("create", 0),
        count.getOrDefault("update", 0),
        count.getOrDefault("delete", 0),
        count.getOrDefault("delete+create", 0) + count.getOrDefault("create+delete", 0));
    var fixed = Project.untouchable(directory);
    if (!fixed.isEmpty())
      System.out.println(
          redactor.shown(
              fixed.size()
                  + (fixed.size() == 1 ? " protected object ignores" : " protected objects ignore")
                  + " edits in the code until taken over, see REPORT.md: "
                  + String.join(", ", fixed)));
    changesOnlySeen = outside && count.isEmpty();
    return !count.isEmpty();
  }

  private int apply(Path directory, boolean changes) throws Exception {
    var session = open(directory);
    var plan = directory.resolve(Project.PLAN);
    if (!Files.exists(plan)) throw Problem.input("Run ./lab tofu " + directory + " plan first");
    Project.checkEncrypted(plan);
    boolean differs = describe(directory, session.tofu());
    if (differs && !changes)
      throw Problem.input(
          "This plan changes the realm. Repeat with --allow-changes if you mean it");
    var tofu = session.tofu();
    if (differs) {
      // The plan was made by an account that cannot read secrets, so it holds none. This one
      // may write. It only carries out the plan and reads nothing into the state first.
      var variables = session.variables();
      variables.put(
          "KEYCLOAK_ACCESS_TOKEN", login(session.adoption(), session.adoption().applyCredential()));
      tofu = interruptible(directory, variables);
    }
    succeed(
        tofu.run("apply", "-input=false", "-no-color", "-parallelism=8", Project.PLAN),
        "tofu apply");
    Files.deleteIfExists(plan);
    if (session.adoption().google() == null)
      Project.checkEncrypted(directory.resolve("terraform.tfstate"));
    System.out.println("Applied. The state is encrypted");
    return 0;
  }

  /** Adds what a fresh realm looks like to FILE. For maintainers, after a Keycloak upgrade. */
  static void baseline(Path config, Path file) throws Exception {
    var run = new Adopt(System.getenv());
    var adoption = run.load(config);
    var empty = Settings.JSON.readTree("{\"objects\":{}}");
    var discovery =
        new Discovery(adoption, run.http, () -> run.login(adoption), run.redactor, empty);
    discovery.run();
    var all =
        Files.exists(file)
            ? (ObjectNode) Settings.JSON.readTree(Files.readString(file))
            : Settings.JSON.createObjectNode();
    all.put("keycloak", adoption.version());
    var objects = all.withObject("/objects");
    for (var name : discovery.seen.propertyNames()) {
      var known = new TreeSet<String>();
      objects.path(name).forEach(print -> known.add(print.asString()));
      known.add(discovery.seen.get(name).asString());
      var prints = objects.putArray(name);
      known.forEach(prints::add);
    }
    if (!all.has("defaults")) all.set("defaults", Discovery.defaults(discovery.samples));
    Files.writeString(
        file, Settings.JSON.writerWithDefaultPrettyPrinter().writeValueAsString(all) + "\n");
  }
}
