package lab.runner;

import java.util.*;
import lab.runner.Matrix.*;
import lab.runner.Surface.Caller;

/** Turns outcomes into a matrix and, for every wrong caller, the role path behind it. */
final class Report {
  private final Surface surface;
  private final Tokens tokens;
  private final Trace trace;

  /** trace is null when no admin caller is configured. */
  Report(Surface surface, Tokens tokens, Trace trace) {
    this.surface = surface;
    this.tokens = tokens;
    this.trace = trace;
  }

  /** One row per caller. A bold cell states what was expected instead. */
  String matrix(Result result) {
    var text = new StringBuilder("| Caller |");
    surface.routes().forEach(route -> text.append(" `").append(route.key()).append("` |"));
    text.append("\n|---|").append("---|".repeat(surface.routes().size()));
    String caller = null;
    for (var outcome : result.outcomes()) {
      if (!outcome.want().caller().equals(caller)) {
        caller = outcome.want().caller();
        text.append("\n| ").append(caller).append(" |");
      }
      text.append(' ').append(cell(outcome)).append(" |");
    }
    return text.append('\n').toString();
  }

  private static String cell(Outcome outcome) {
    if (outcome.skipped()) return "not sent";
    if (outcome.passed()) return outcome.want().summary();
    return "**" + outcome.seen().summary() + "**, expected " + outcome.want().summary();
  }

  /** What went wrong for each caller, or an empty map. Keys are caller names. */
  Map<String, List<String>> findings(Result result) throws Exception {
    var findings = new LinkedHashMap<String, List<String>>();
    for (var caller : surface.callers().values()) {
      var lines = new ArrayList<String>();
      for (var outcome : result.outcomes()) {
        if (!outcome.want().caller().equals(caller.name()) || outcome.skipped() || outcome.passed())
          continue;
        lines.add(
            outcome.want().route()
                + " gave "
                + outcome.seen().summary()
                + ", expected "
                + outcome.want().summary());
      }
      lines.addAll(roles(caller, result, !lines.isEmpty()));
      if (!lines.isEmpty()) findings.put(caller.name(), lines);
    }
    return findings;
  }

  private List<String> roles(Caller caller, Result result, boolean failed) throws Exception {
    var claims = result.claims().get(caller.name());
    if (claims == null) {
      if (!failed) return List.of();
      return List.of(
          caller.attack()
              ? "the API did not reject " + caller.grant() + " derived from " + caller.from()
              : "the API treats a request without a token differently than declared");
    }
    var lines = new ArrayList<String>();
    var carried = tokens.roles(claims);
    if (caller.roles() == null) {
      if (failed)
        lines.add("token carries " + list(carried) + ". Declare roles to see which is wrong");
      return lines;
    }
    var extra = new TreeSet<>(carried);
    extra.removeAll(caller.roles());
    var absent = new TreeSet<>(caller.roles());
    absent.removeAll(carried);
    for (String role : extra) {
      lines.add("token carries " + role + ", which is not declared for " + caller.name());
      if (local(caller)) {
        trace.grants(claims, role).forEach(path -> lines.add("  granted: " + path));
        trace.passes(claims, role).forEach(path -> lines.add("  let through: " + path));
      }
    }
    for (String role : absent) {
      lines.add("token lacks " + role + ", which is declared for " + caller.name());
      if (local(caller)) {
        var paths = trace.grants(claims, role);
        if (paths.isEmpty()) lines.add("  no assignment, group or composite grants it");
        else if (trace.passes(claims, role).isEmpty())
          lines.add("  granted, but client " + caller.client() + " has no scope for it");
        paths.forEach(path -> lines.add("  granted: " + path));
      }
    }
    if (failed && extra.isEmpty() && absent.isEmpty())
      lines.add("token roles are exactly as declared, so the API itself decided this");
    return lines;
  }

  private boolean local(Caller caller) {
    return trace != null && caller.realm().equals(surface.realm());
  }

  private static String list(Collection<String> names) {
    return names.isEmpty() ? "no roles" : String.join(", ", names);
  }

  static String text(Map<String, List<String>> findings) {
    var text = new StringBuilder();
    findings.forEach(
        (caller, lines) -> {
          text.append("\n").append(caller).append('\n');
          lines.forEach(line -> text.append("  ").append(line).append('\n'));
        });
    return text.toString();
  }
}
