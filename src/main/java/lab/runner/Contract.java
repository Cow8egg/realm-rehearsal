package lab.runner;

import java.util.*;

/**
 * One reviewed expectation. effect is the exact change a separate reader must see: none, absent, a
 * list such as state=closed;comments=1, or unobserved when nothing reads state.
 */
record Contract(String caller, String route, int status, String effect) {
  private static final String HEADER = "caller,method,path,status,effect";

  /** Reads the whole file, reports every defect at once and refuses any gap in the matrix. */
  static List<Contract> parse(String file, List<String> lines, Surface surface) {
    var errors = new ArrayList<String>();
    var rows = new LinkedHashMap<String, Contract>();
    boolean header = false;
    for (int i = 0; i < lines.size(); i++) {
      String line = lines.get(i).strip();
      if (line.isEmpty() || line.startsWith("#")) continue;
      String at = file + ":" + (i + 1) + ": ";
      if (!header) {
        header = true;
        if (!line.equals(HEADER)) {
          throw Problem.input(at + "expected the header " + HEADER);
        }
        continue;
      }
      String[] cell = line.split(",", -1);
      if (cell.length != 5) {
        errors.add(at + "expected 5 columns, found " + cell.length);
        continue;
      }
      var known = errors.size();
      if (!surface.callers().containsKey(cell[0]))
        errors.add(at + "caller \"" + cell[0] + "\" is not declared");
      if (!cell[3].matches("[1-5][0-9][0-9]"))
        errors.add(at + "status must be 100 to 599, found \"" + cell[3] + "\"");
      String effect = effect(cell[4], surface);
      if (effect == null) errors.add(at + "effect \"" + cell[4] + "\" is not " + allowed(surface));
      boolean blanket = cell[1].equals("*") && cell[2].equals("*");
      var routes =
          surface.routes().stream()
              .map(Surface.Route::key)
              .filter(key -> blanket || key.equals(cell[1] + " " + cell[2]))
              .toList();
      if (routes.isEmpty())
        errors.add(at + "route \"" + cell[1] + " " + cell[2] + "\" is not declared");
      if (blanket && !(cell[3].matches("40[13]") && Set.of("none", "unobserved").contains(cell[4])))
        errors.add(at + "a row for every route can only deny: 401 or 403 without effect");
      if (errors.size() > known) continue;
      for (String route : routes) {
        var row = new Contract(cell[0], route, Integer.parseInt(cell[3]), effect);
        if (rows.putIfAbsent(cell[0] + " " + route, row) != null)
          errors.add(at + "second expectation for " + cell[0] + " " + route);
      }
    }
    if (!header) errors.add(file + ": empty contract");
    var ordered = new ArrayList<Contract>();
    if (errors.isEmpty()) {
      for (String caller : surface.callers().keySet()) {
        for (var route : surface.routes()) {
          var row = rows.get(caller + " " + route.key());
          if (row == null) errors.add(file + ": no expectation for " + caller + " " + route.key());
          else ordered.add(row);
        }
      }
      for (var attack : surface.callers().values()) {
        if (attack.attack()
            && ordered.stream()
                .noneMatch(r -> r.caller().equals(attack.from()) && r.status() / 100 == 2))
          errors.add(
              file
                  + ": "
                  + attack.name()
                  + " proves nothing, because "
                  + attack.from()
                  + " is never accepted either");
      }
    }
    if (!errors.isEmpty()) throw Problem.input(String.join("\n", errors));
    return List.copyOf(ordered);
  }

  private static String allowed(Surface surface) {
    return surface.observe() == null
        ? "unobserved, the only value possible without observe"
        : "none, absent or field=value with fields " + surface.observe().fields().keySet();
  }

  static String effect(String text, Surface surface) {
    if (surface.observe() == null) return text.equals("unobserved") ? text : null;
    if (Set.of("none", "absent").contains(text)) return text;
    var fields = new TreeMap<String, String>();
    for (String part : text.split(";", -1)) {
      int split = part.indexOf('=');
      if (split < 1
          || split == part.length() - 1
          || !surface.observe().fields().containsKey(part.substring(0, split))
          || fields.put(part.substring(0, split), part.substring(split + 1)) != null) return null;
    }
    return join(fields);
  }

  /** Names exactly what changed since the first reading. A null reading means it is gone. */
  static String effect(SortedMap<String, String> before, SortedMap<String, String> after) {
    if (after == null) return "absent";
    if (before.equals(after)) return "none";
    var changed = new TreeMap<>(after);
    changed.entrySet().removeIf(e -> e.getValue().equals(before.get(e.getKey())));
    return join(changed);
  }

  private static String join(SortedMap<String, String> fields) {
    var parts = new ArrayList<String>();
    fields.forEach((name, value) -> parts.add(name + "=" + value));
    return String.join(";", parts);
  }

  String summary() {
    return status + (Set.of("none", "unobserved").contains(effect) ? "" : " " + effect);
  }
}
