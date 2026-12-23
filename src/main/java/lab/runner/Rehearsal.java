package lab.runner;

import static lab.runner.Matrix.JSON;

import java.io.IOException;
import java.nio.file.*;
import java.util.*;
import tools.jackson.databind.JsonNode;

/** Local-only verification CLI. Runs each failure drill against new disposable infrastructure. */
public final class Rehearsal {
  private final Lab lab;
  private final String password = UUID.randomUUID().toString() + UUID.randomUUID();
  private final List<Contract> contract =
      Contract.parse(Files.readAllLines(Path.of("contract.csv")));
  private final Command terraform;
  private Matrix matrix;
  private boolean closed;

  Rehearsal(Lab lab) throws IOException {
    this.lab = lab;
    terraform =
        new Command(
            lab.dir,
            Map.of(
                "KEYCLOAK_PASSWORD",
                password,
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

  private static final class CheckFailure extends IllegalStateException {
    private static final long serialVersionUID = 1L;

    CheckFailure(String message) {
      super(message);
    }
  }

  static void check(boolean ok, String message) {
    if (!ok) throw new CheckFailure(message);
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
    matrix.admin(password);
  }

  private void apply(boolean faulty) throws Exception {
    guard();
    terraform.run(
        "terraform",
        "apply",
        "-input=false",
        "-auto-approve",
        "-parallelism=2",
        "-var=bad_grant=" + faulty);
  }

  private void stage(String name, boolean faulty, int expected, List<Contract> failures)
      throws Exception {
    guard();
    var result =
        terraform.execute(
            new byte[0],
            "terraform",
            "plan",
            "-input=false",
            "-parallelism=2",
            "-detailed-exitcode",
            "-out=repair.tfplan",
            "-var=bad_grant=" + faulty);
    check(result.status() != 1, "Terraform plan error");
    check(result.status() == expected, "Unexpected drift during " + name);
    var outputs = JSON.readTree(terraform.run("terraform", "output", "-json"));
    if (expected == 2)
      checkRepair(
          JSON.readTree(terraform.run("terraform", "show", "-json", "repair.tfplan")), outputs);
    System.out.printf("%n### %s · plan %d%n%n", name, result.status());
    System.out.println(
        "| Caller | Expected GET/POST/state | Observed GET/POST/state | Contract |\n|---|---|---|---|");
    guard();
    check(
        matrix.verify(contract, outputs).equals(failures),
        "Unexpected contract outcome during " + name);
  }

  private void execute(boolean drill) throws Exception {
    lab.start();
    lab.provision(password);
    matrix = new Matrix(lab.port, lab.apiPort);
    matrix.ready();
    apply(false);
    stage("Baseline", false, 0, List.of());
    if (!drill) return;
    guard();
    matrix.removeClose(
        matrix.admin(password), JSON.readTree(terraform.run("terraform", "output", "-json")));
    stage(
        "Operator mapping removed", false, 2, List.of(new Contract("operator", 200, 403, "open")));
    guard();
    terraform.run("terraform", "apply", "-input=false", "repair.tfplan");
    stage("Mapping restored", false, 0, List.of());
    apply(true);
    stage("Viewer overgrant", true, 0, List.of(new Contract("viewer", 200, 204, "closed")));
    apply(false);
    stage("Grant reverted", false, 0, List.of());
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
   * Runs the local deployment and prints sanitized HTTP observations to stdout. Exits 0 on the
   * exact requested outcome, 1 on operational or contract failure, 2 on bad usage.
   *
   * @param args verify or drill, optionally followed by kind
   */
  public static void main(String[] args) {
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
    } catch (CheckFailure e) {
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
