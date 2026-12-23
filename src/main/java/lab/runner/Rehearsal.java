package lab.runner;

import static lab.runner.Settings.JSON;

import java.io.IOException;
import java.nio.file.*;
import java.util.*;
import java.util.function.UnaryOperator;
import tools.jackson.databind.JsonNode;

/** Local-only verification CLI. Runs each failure drill against new disposable infrastructure. */
public final class Rehearsal {
  private final Lab lab;
  private final String password = UUID.randomUUID().toString() + UUID.randomUUID();
  private final String people = UUID.randomUUID().toString();
  private final Map<String, Fault> faults;
  private final Command terraform;
  private Admin admin;
  private boolean closed;

  Rehearsal(Lab lab) throws IOException {
    this.lab = lab;
    // Read every declaration before starting anything. Ports and credentials follow later.
    var surface = surface(name -> "http://127.0.0.1:1");
    expectations(surface);
    faults = Fault.parse(Files.readString(Path.of("faults.json")), surface);
    terraform =
        new Command(
            lab.dir,
            Map.of(
                "KEYCLOAK_PASSWORD",
                password,
                "TF_VAR_user_password",
                people,
                "TF_VAR_port",
                "" + lab.port,
                "CHECKPOINT_DISABLE",
                "1",
                "TF_CLI_CONFIG_FILE",
                lab.dir.resolve("empty.tfrc").toString()));
    Files.createFile(lab.dir.resolve("empty.tfrc"));
    for (var file : List.of("main.tf", ".terraform.lock.hcl"))
      Files.copy(Path.of("terraform", file), lab.dir.resolve(file));
    Files.createDirectories(lab.dir.resolve(".terraform"));
    Files.createSymbolicLink(
        lab.dir.resolve(".terraform/providers"),
        Path.of("terraform/.terraform/providers").toRealPath());
  }

  static void check(boolean ok, String message) {
    if (!ok) throw new Problem(Problem.VIOLATION, message);
  }

  private static Surface surface(UnaryOperator<String> environment) {
    return Surface.load(Path.of("surface.json"), environment);
  }

  private static List<Contract> expectations(Surface surface) throws IOException {
    return Contract.parse("contract.csv", Files.readAllLines(surface.contract()), surface);
  }

  static void checkRepair(JsonNode plan, JsonNode outputs) {
    var changes = new ArrayList<JsonNode>();
    for (var resource : plan.required("resource_changes")) {
      if (!resource.at("/change/actions").equals(JSON.readTree("[\"no-op\"]")))
        changes.add(resource);
    }
    check(changes.size() == 1, "Expected exactly one proposed repair");
    var change = changes.getFirst();
    var after = change.at("/change/after");
    check(
        change
                .path("address")
                .asString("")
                .equals("keycloak_openid_client_service_account_role.grant[\"operator_close\"]")
            && change.at("/change/actions").equals(JSON.readTree("[\"create\"]"))
            && after.path("role").asString("").equals("close")
            && after.required("client_id").equals(outputs.at("/api_id/value"))
            && after.required("service_account_user_id").equals(outputs.at("/operator_id/value"))
            && after.path("realm_id").asString("").equals("tickets"),
        "Unexpected repair target");
  }

  private void guard() throws Exception {
    lab.guard();
    admin.token();
  }

  private void apply(Fault fault) throws Exception {
    guard();
    terraform.run(
        "terraform",
        "apply",
        "-input=false",
        "-auto-approve",
        "-parallelism=6",
        "-var=fault=" + fault.name());
  }

  private JsonNode outputs() throws Exception {
    return JSON.readTree(terraform.run("terraform", "output", "-json"));
  }

  /** Credentials exist only in this process. The names match those in surface.json. */
  private Map<String, String> environment(JsonNode outputs) {
    var values = new HashMap<String, String>();
    values.put("KEYCLOAK_URL", admin.origin);
    values.put("API_URL", admin.api);
    values.put("ADMIN_PASSWORD", password);
    values.put("PEOPLE_PASSWORD", people);
    var clients = outputs.at("/clients/value");
    for (var name : clients.propertyNames())
      values.put(name.toUpperCase(Locale.ROOT) + "_SECRET", clients.get(name).asString());
    return values;
  }

  private void stage(String title, Fault declared, int expected, Fault outcome) throws Exception {
    guard();
    var result =
        terraform.execute(
            new byte[0],
            "terraform",
            "plan",
            "-input=false",
            "-parallelism=6",
            "-detailed-exitcode",
            "-out=repair.tfplan",
            "-var=fault=" + declared.name());
    check(result.status() != 1, "Terraform plan error");
    check(result.status() == expected, "Unexpected drift during " + title);
    var outputs = outputs();
    if (expected == 2)
      checkRepair(
          JSON.readTree(terraform.run("terraform", "show", "-json", "repair.tfplan")), outputs);
    guard();
    var environment = environment(outputs);
    var surface = surface(environment::get);
    var http = new Http();
    var tokens = new Tokens(surface, http, environment::get);
    tokens.checkIssuer();
    var trace = new Trace(surface, http, tokens);
    trace.coverage();
    var observed = new Matrix(surface, http, tokens, true, 8).run(expectations(surface));
    var report = new Report(surface, tokens, trace);
    var findings = report.findings(observed);
    System.out.printf("%n### %s · plan %d%n%n", title, result.status());
    System.out.print(report.matrix(observed));
    System.out.println(
        findings.isEmpty()
            ? "\nContract: PASS"
            : "\nContract: FAIL\n\n```text" + Report.text(findings) + "```");
    var paths = paths(findings);
    boolean exact =
        observed.skipped() == 0
            && Set.copyOf(observed.deviations()).equals(outcome.deviations())
            && findings.isEmpty() == outcome.deviations().isEmpty()
            && paths.equals(outcome.paths());
    if (!exact)
      System.err.println(
          "Wanted " + outcome.deviations() + " through " + new TreeSet<>(outcome.paths()));
    check(exact, "Unexpected contract outcome during " + title);
  }

  private static Set<String> paths(Map<String, List<String>> findings) {
    var paths = new HashSet<String>();
    for (var lines : findings.values())
      for (var line : lines) if (line.startsWith("  ")) paths.add(line.strip());
    return paths;
  }

  private void execute(boolean drill) throws Exception {
    lab.start();
    lab.provision(password);
    admin = new Admin(lab.port, lab.apiPort, password);
    admin.ready();
    apply(Fault.NONE);
    stage("Baseline", Fault.NONE, 0, Fault.NONE);
    if (!drill) return;
    var drift = Objects.requireNonNull(faults.get("drift"));
    guard();
    admin.removeClose(outputs());
    stage(drift.title(), Fault.NONE, 2, drift);
    guard();
    terraform.run("terraform", "apply", "-input=false", "repair.tfplan");
    stage("Mapping restored", Fault.NONE, 0, Fault.NONE);
    for (var fault : faults.values()) {
      if (fault == drift) continue;
      apply(fault);
      stage(fault.title(), fault, 0, fault);
      apply(Fault.NONE);
      stage("Reverted: " + fault.name(), Fault.NONE, 0, Fault.NONE);
    }
  }

  private synchronized void close() throws Exception {
    if (closed) return;
    lab.cleanup();
    try (var files = Files.walk(lab.dir)) {
      for (var file : files.sorted(Comparator.reverseOrder()).toList()) Files.delete(file);
    }
    closed = true;
  }

  /**
   * Runs the local deployment, or with --config checks existing servers and starts nothing. The lab
   * prints sanitized HTTP observations to stdout. Exits 0 on the exact requested outcome, 1 on
   * operational or contract failure, 2 on bad usage.
   *
   * @param args verify or drill, optionally followed by kind, or verify --config FILE
   */
  public static void main(String[] args) {
    if (args.length > 1 && args[0].equals("verify") && args[1].startsWith("--"))
      System.exit(Verify.main(Arrays.copyOfRange(args, 1, args.length)));
    if (args.length > 0 && Set.of("adopt", "tofu").contains(args[0])) System.exit(Adopt.main(args));
    if (args.length < 1
        || args.length > 2
        || !Set.of("verify", "drill").contains(args[0])
        || (args.length == 2 && !args[1].equals("kind"))) {
      System.err.println("Usage: Rehearsal verify|drill [kind]");
      System.exit(Arrays.equals(args, new String[] {"--help"}) ? 0 : 2);
    }
    try {
      check(
          System.getenv().getOrDefault("DOCKER_HOST", "").startsWith("unix://"),
          "Expected local Docker");
      var id = "rr-" + UUID.randomUUID().toString().replace("-", "").substring(0, 24);
      System.err.println("Disposable project " + id);
      var dir =
          Files.createDirectory(
              Path.of("target", id).toAbsolutePath(),
              java.nio.file.attribute.PosixFilePermissions.asFileAttribute(
                  java.nio.file.attribute.PosixFilePermissions.fromString("rwx------")));
      Lab lab = args.length == 2 ? new Cluster(id, dir) : new Compose(id, dir);
      var run = new Rehearsal(lab);
      Runtime.getRuntime()
          .addShutdownHook(
              new Thread(
                  () -> {
                    try {
                      run.close();
                    } catch (Exception e) {
                      System.err.println("Use documented cleanup for " + id);
                    }
                  }));
      try {
        run.execute(args[0].equals("drill"));
      } finally {
        run.close();
      }
    } catch (Problem e) {
      System.err.println(e.getMessage());
      System.exit(1);
    } catch (Exception e) {
      System.err.println(
          "Check failed. Verify Docker resources and run ./lab prepare. "
              + "Diagnostic: "
              + e.getClass().getSimpleName()
              + " at "
              + Arrays.stream(e.getStackTrace())
                  .filter(s -> s.getClassName().startsWith("lab."))
                  .findFirst()
                  .orElse(null));
      System.exit(1);
    }
  }
}
