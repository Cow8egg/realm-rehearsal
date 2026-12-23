package lab.runner;

import java.util.*;

/**
 * A mistake the lab injects, with the exact deviations and role paths it must produce. Anything
 * more, less or different fails the drill.
 */
record Fault(String name, String title, Set<Contract> deviations, Set<String> paths) {
  static final Fault NONE = new Fault("none", "", Set.of(), Set.of());

  static Map<String, Fault> parse(String text, Surface surface) {
    var faults = new LinkedHashMap<String, Fault>();
    Settings.parse("faults.json", text)
        .entries()
        .forEach(
            entry -> {
              var item = entry.getValue().object("title", "deviations", "paths");
              if (!entry.getKey().matches("[a-z][a-z-]*") || entry.getKey().equals("none"))
                throw item.error("unsupported fault name");
              var deviations = new HashSet<Contract>();
              for (var each : item.list("deviations")) {
                var cell = each.string().split(" ");
                if (cell.length != 5
                    || !surface.callers().containsKey(cell[0])
                    || surface.routes().stream()
                        .noneMatch(r -> r.key().equals(cell[1] + " " + cell[2]))
                    || !cell[3].matches("[1-5][0-9][0-9]")
                    || Contract.effect(cell[4], surface) == null)
                  throw each.error("expected: caller method path status effect");
                deviations.add(
                    new Contract(
                        cell[0],
                        cell[1] + " " + cell[2],
                        Integer.parseInt(cell[3]),
                        Contract.effect(cell[4], surface)));
              }
              if (deviations.isEmpty()) throw item.error("a fault must break the contract");
              faults.put(
                  entry.getKey(),
                  new Fault(entry.getKey(), item.string("title"), deviations, item.names("paths")));
            });
    return faults;
  }
}
