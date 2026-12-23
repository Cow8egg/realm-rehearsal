package lab.runner;

import java.util.*;
import java.util.concurrent.*;
import lab.runner.Surface.*;
import tools.jackson.databind.JsonNode;

/** Sends one probe per contract row and reads the effect back through a separate caller. */
final class Matrix {
  /** What a row really did. A skipped row was not sent. */
  record Outcome(Contract want, int status, String effect, boolean skipped) {
    boolean passed() {
      return !skipped && status == want.status() && effect.equals(want.effect());
    }

    Contract seen() {
      return new Contract(want.caller(), want.route(), status, effect);
    }
  }

  /** Outcomes in contract order and the claims of one genuine token per caller. */
  record Result(List<Outcome> outcomes, Map<String, JsonNode> claims) {
    List<Contract> deviations() {
      return outcomes.stream().filter(o -> !o.skipped() && !o.passed()).map(Outcome::seen).toList();
    }

    long skipped() {
      return outcomes.stream().filter(Outcome::skipped).count();
    }
  }

  private final Surface surface;
  private final Http http;
  private final Tokens tokens;
  private final boolean changes;
  private final int workers;

  /** workers above 1 suit a server that the caller owns. Each probe has its own resource. */
  Matrix(Surface surface, Http http, Tokens tokens, boolean changes, int workers) {
    this.surface = surface;
    this.http = http;
    this.tokens = tokens;
    this.changes = changes;
    this.workers = workers;
    var resource = surface.resource();
    if (changes && resource != null && !resource.fresh() && resource.create() == null)
      throw Problem.input(
          "State-changing probes need resource.create, so that each one gets its own resource");
  }

  /** Whether this run would send the row at all. */
  boolean sends(Route route) {
    var resource = surface.resource();
    return changes
        || (route.safe() && (resource == null || resource.fresh() || resource.id() != null));
  }

  Result run(List<Contract> contract) throws Exception {
    var claims = new LinkedHashMap<String, JsonNode>();
    var expiring = new HashMap<String, String>();
    for (var caller : surface.callers().values()) {
      if (caller.grant().equals("none") || (caller.attack() && !caller.grant().equals("expired")))
        continue;
      String token = tokens.issue(caller);
      if (caller.attack()) expiring.put(caller.name(), token);
      else claims.put(caller.name(), Tokens.claims(token));
    }
    var routes = new HashMap<String, Route>();
    surface.routes().forEach(route -> routes.put(route.key(), route));
    var outcomes = new ArrayList<Future<Outcome>>();
    // Real expiry takes seconds. Everything else runs while those tokens age.
    var last = new HashMap<Integer, Callable<Outcome>>();
    try (var pool = Executors.newFixedThreadPool(workers)) {
      try {
        for (var row : contract) {
          var route = routes.get(row.route());
          String token = expiring.get(row.caller());
          if (!sends(route)) {
            outcomes.add(CompletableFuture.completedFuture(new Outcome(row, 0, "", true)));
          } else if (token == null) {
            outcomes.add(pool.submit(() -> probe(row, route, null)));
          } else {
            last.put(outcomes.size(), () -> probe(row, route, token));
            outcomes.add(null);
          }
        }
        for (var each : outcomes) if (each != null) each.get();
        if (!last.isEmpty()) for (var token : expiring.values()) tokens.awaitExpiry(token);
        for (var each : last.entrySet()) outcomes.set(each.getKey(), pool.submit(each.getValue()));
        var done = new ArrayList<Outcome>();
        for (var each : outcomes) done.add(each.get());
        return new Result(List.copyOf(done), claims);
      } catch (ExecutionException e) {
        // One failed call makes the whole run inconclusive, so stop the queued probes.
        pool.shutdownNow();
        throw e.getCause() instanceof Exception cause ? cause : e;
      }
    }
  }

  private Outcome probe(Contract row, Route route, String prepared) throws Exception {
    String id = acquire();
    try {
      for (var step : route.before()) {
        int status = call(step, id, tokens.reuse(caller(step))).status();
        Problem.require(
            status / 100 == 2,
            "Set-up call " + step.method() + " " + step.path() + " got " + status);
      }
      var before = observe(id);
      Problem.require(
          surface.observe() == null || before != null, "The resource is missing before the probe");
      String token =
          prepared != null ? prepared : tokens.issue(surface.callers().get(row.caller()));
      int status = call(route.call(), id, token).status();
      String effect =
          surface.observe() == null ? "unobserved" : Contract.effect(before, observe(id));
      return new Outcome(row, status, effect, false);
    } finally {
      release(id);
    }
  }

  private Caller caller(Step step) {
    return surface.callers().get(step.caller());
  }

  private Http.Reply call(Step step, String id, String token) throws Exception {
    String path = fill(step.path(), id);
    return http.send(
        surface.api() + path,
        step.method(),
        "application/json",
        step.body() == null ? null : fill(step.body().toString(), id),
        token);
  }

  private static String fill(String template, String id) {
    String text = id == null ? template : template.replace("{id}", id);
    return text.replace("{uuid}", UUID.randomUUID().toString());
  }

  private String acquire() throws Exception {
    var resource = surface.resource();
    if (resource == null) return null;
    if (resource.fresh()) return UUID.randomUUID().toString();
    if (!changes) return resource.id();
    var reply = call(resource.create(), null, tokens.reuse(caller(resource.create())));
    Problem.require(reply.status() / 100 == 2, "resource.create got HTTP " + reply.status());
    String id;
    if (resource.idFrom().equals("header:Location")) {
      id = reply.location().substring(reply.location().lastIndexOf('/') + 1);
    } else {
      id = Settings.JSON.readTree(reply.body()).at(resource.idFrom()).asString("");
    }
    Problem.require(Http.segment(id), "resource.create returned no usable id");
    return id;
  }

  private void release(String id) throws Exception {
    var resource = surface.resource();
    if (!changes || resource == null || resource.delete() == null) return;
    int status = call(resource.delete(), id, tokens.reuse(caller(resource.delete()))).status();
    if (status / 100 != 2 && status != 404 && status != 410)
      System.err.println("Could not remove test resource " + id + ": HTTP " + status);
  }

  private SortedMap<String, String> observe(String id) throws Exception {
    var observe = surface.observe();
    if (observe == null) return null;
    var reply = call(observe.call(), id, tokens.reuse(caller(observe.call())));
    if (reply.status() == 404 || reply.status() == 410) return null;
    Problem.require(
        reply.status() == 200,
        "Observer " + observe.call().caller() + " got HTTP " + reply.status());
    var body = Settings.JSON.readTree(reply.body());
    var state = new TreeMap<String, String>();
    observe
        .fields()
        .forEach(
            (name, pointer) -> {
              var value = body.at(pointer);
              Problem.require(!value.isMissingNode(), "Observed field " + pointer + " is missing");
              state.put(name, value.isValueNode() ? value.asString() : value.toString());
            });
    return state;
  }
}
