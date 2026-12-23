package lab.runner;

import java.io.IOException;
import java.net.URI;
import java.nio.file.*;
import java.util.*;

/** Checks a contract against servers that already run. Sends nothing but the calls it announces. */
final class Verify {
  static final String USAGE =
      """
      Usage: ./lab verify --config FILE [--plan] [--allow-state-changes API_HOST]
        --plan                 Validate the files, list every call and send nothing.
        --allow-state-changes  Also send probes that can change data. API_HOST must be
                               the host[:port] of "api", so a wrong file cannot do harm.
      Exits 0 if every row passed, 1 on a violated contract, 2 for wrong input or a gap in
      the declarations, 3 if rows were not sent, 4 if a server or credential failed.""";
  private static final int PARTIAL = 3;

  private Verify() {}

  static int main(String[] args) {
    try {
      Path file = null;
      String allowed = null;
      boolean plan = false;
      for (int i = 0; i < args.length; i++) {
        switch (args[i]) {
          case "--plan" -> plan = true;
          case "--config" -> file = Path.of(value(args, ++i));
          case "--allow-state-changes" -> allowed = value(args, ++i);
          default -> throw Problem.input(USAGE);
        }
      }
      if (file == null) throw Problem.input(USAGE);
      return run(file, allowed, plan);
    } catch (Problem e) {
      System.err.println(e.getMessage());
      return e.status;
    } catch (IOException e) {
      System.err.println("Connection failed: " + e.getClass().getSimpleName());
      return Problem.OPERATIONAL;
    } catch (Exception e) {
      // Messages of unforeseen exceptions could quote a response, so name only the type.
      System.err.println("Unexpected " + e.getClass().getSimpleName());
      return Problem.OPERATIONAL;
    }
  }

  private static String value(String[] args, int i) {
    if (i >= args.length) throw Problem.input(USAGE);
    return args[i];
  }

  private static int run(Path file, String allowed, boolean plan) throws Exception {
    var surface = Surface.load(file, System::getenv);
    List<String> lines;
    try {
      lines = Files.readAllLines(surface.contract());
    } catch (IOException e) {
      throw Problem.input("Cannot read contract " + surface.contract());
    }
    var contract = Contract.parse(surface.contract().getFileName().toString(), lines, surface);
    String host = URI.create(surface.api()).getAuthority();
    if (allowed != null && !allowed.equals(host))
      throw Problem.input("--allow-state-changes names " + allowed + ", but the API is " + host);
    var http = new Http();
    var tokens = new Tokens(surface, http, System::getenv);
    var matrix = new Matrix(surface, http, tokens, allowed != null, 1);
    announce(surface, contract, matrix, allowed != null, plan);
    if (plan) return 0;

    tokens.checkCredentials();
    tokens.checkIssuer();
    Trace trace = null;
    if (surface.admin() != null) {
      trace = new Trace(surface, http, tokens);
      trace.coverage();
    }
    var result = matrix.run(contract);
    var report = new Report(surface, tokens, trace);
    var findings = report.findings(result);
    System.out.println("\n" + report.matrix(result));
    long sent = contract.size() - result.skipped();
    System.out.printf(
        "%d of %d rows sent, %d deviate%n", sent, contract.size(), result.deviations().size());
    if (!surface.untestedRoles().isEmpty())
      System.out.println("Roles declared untested: " + String.join(", ", surface.untestedRoles()));
    if (trace == null)
      System.out.println("Live roles not compared and role paths not traced: no admin caller");
    if (!findings.isEmpty()) {
      System.out.print("Contract: FAIL\n" + Report.text(findings));
      return Problem.VIOLATION;
    }
    if (result.skipped() > 0) {
      System.out.println(
          "Contract: INCOMPLETE. Rows marked \"not sent\" need --allow-state-changes " + host);
      return PARTIAL;
    }
    System.out.println("Contract: PASS");
    return 0;
  }

  private static void announce(
      Surface surface, List<Contract> contract, Matrix matrix, boolean changes, boolean every) {
    System.out.println("Keycloak  " + surface.keycloak() + ", realm " + surface.realm());
    System.out.println("API       " + surface.api());
    System.out.println(
        "Admin     "
            + (surface.admin() == null ? "none" : "read-only lookups of users, groups and roles"));
    System.out.println("Changes   " + (changes ? "ALLOWED" : "off, only GET and HEAD are sent"));
    var resource = surface.resource();
    if (changes && resource != null && resource.create() != null) {
      System.out.println("Resource  one per probe: " + describe(resource.create()));
      System.out.println(
          "Clean-up  "
              + (resource.delete() == null ? "NONE CONFIGURED" : describe(resource.delete())));
    }
    for (var route : surface.routes()) {
      var rows = contract.stream().filter(row -> row.route().equals(route.key())).toList();
      System.out.printf(
          "%-9s %s x%d%n", matrix.sends(route) ? "Send" : "Skip", route.key(), rows.size());
      if (every || matrix.sends(route)) {
        for (var step : route.before()) System.out.println("            first " + describe(step));
      }
      if (!every) continue;
      for (var row : rows)
        System.out.println("            " + row.caller() + " expects " + row.summary());
    }
    if (surface.observe() != null)
      System.out.println("Observe   " + describe(surface.observe().call()) + ", around each probe");
  }

  private static String describe(Surface.Step step) {
    return step.method() + " " + step.path() + " as " + step.caller();
  }
}
