package lab.runner;

import java.util.*;

record Contract(String caller, int read, int close, String state) {
  static List<Contract> parse(List<String> lines) {
    var required = new HashSet<>(List.of("missing", "wrong-audience", "viewer", "operator"));
    if (lines.size() != 5 || !lines.getFirst().equals("caller,read,close,state"))
      throw new IllegalArgumentException();
    var rows = new ArrayList<Contract>();
    for (String line : lines.subList(1, 5)) {
      String[] parts = line.split(",", -1);
      if (parts.length != 4
          || !required.remove(parts[0])
          || !parts[1].matches("200|401|403")
          || !parts[2].matches("204|401|403")
          || !parts[3].matches("open|closed")) throw new IllegalArgumentException();
      rows.add(
          new Contract(parts[0], Integer.parseInt(parts[1]), Integer.parseInt(parts[2]), parts[3]));
    }
    return List.copyOf(rows);
  }

  String summary() {
    return read + "/" + close + "/" + state;
  }
}
