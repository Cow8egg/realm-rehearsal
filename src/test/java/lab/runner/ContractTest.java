package lab.runner;

import static lab.runner.Settings.JSON;
import static org.junit.jupiter.api.Assertions.*;

import java.nio.file.*;
import java.util.*;
import org.junit.jupiter.api.Test;

class ContractTest {
  private static Surface surface() {
    return Surface.load(Path.of("surface.json"), name -> "http://127.0.0.1:1");
  }

  private static List<Contract> parse(List<String> lines) {
    return Contract.parse("c.csv", lines, surface());
  }

  private static void refused(List<String> lines, String... messages) {
    var problem = assertThrows(Problem.class, () -> parse(lines));
    assertEquals(Problem.INPUT, problem.status);
    for (var message : messages)
      assertTrue(problem.getMessage().contains(message), problem.getMessage());
  }

  private static List<String> lines() throws Exception {
    return new ArrayList<>(Files.readAllLines(Path.of("contract.csv")));
  }

  @Test
  void entireMatrixIsRequired() throws Exception {
    var rows = parse(lines());
    var surface = surface();
    assertEquals(surface.callers().size() * surface.routes().size(), rows.size());
    assertTrue(rows.contains(new Contract("viewer", "POST /tickets/{id}/close", 403, "none")));
    assertTrue(
        rows.contains(new Contract("operator", "POST /tickets/{id}/close", 204, "state=closed")));
    for (int i = 0; i < lines().size(); i++) {
      if (lines().get(i).isBlank() || lines().get(i).matches("(#|caller,).*")) continue;
      var gap = lines();
      String removed = gap.remove(i);
      refused(gap, "no expectation for " + removed.split(",")[0]);
    }
  }

  @Test
  void aNewCallerOrRouteIsUntestedUntilTheContractNamesIt() throws Exception {
    var text = Files.readString(Path.of("surface.json"));
    var route = "\"routes\": [{\"method\": \"PATCH\", \"path\": \"/tickets/{id}\"},";
    var wider =
        Surface.parse(
            Path.of("s.json"), text.replace("\"routes\": [", route), n -> "http://127.0.0.1:1");
    var problem = assertThrows(Problem.class, () -> Contract.parse("c.csv", lines(), wider));
    assertTrue(problem.getMessage().contains("no expectation for viewer PATCH /tickets/{id}"));
    var caller = "\"callers\": {\"intern\": {\"grant\": \"none\"},";
    var longer =
        Surface.parse(
            Path.of("s.json"), text.replace("\"callers\": {", caller), n -> "http://127.0.0.1:1");
    problem = assertThrows(Problem.class, () -> Contract.parse("c.csv", lines(), longer));
    assertTrue(problem.getMessage().contains("no expectation for intern GET /tickets/{id}"));
  }

  @Test
  void everyDefectIsReportedWithItsLine() throws Exception {
    var lines = lines();
    int end = lines.size();
    lines.add("ghost,GET,/tickets/{id},200,none");
    lines.add("viewer,GET,/tickets/{id},2o0,none");
    lines.add("viewer,GET,/tickets,200,none");
    lines.add("viewer,GET,/tickets/{id},200,colour=red");
    lines.add("viewer,GET,/tickets/{id},200");
    lines.add("viewer,GET,/tickets/{id},403,none");
    lines.add("lead,*,*,200,none");
    refused(
        lines,
        "c.csv:" + (end + 1) + ": caller \"ghost\" is not declared",
        "c.csv:" + (end + 2) + ": status must be 100 to 599",
        "c.csv:" + (end + 3) + ": route \"GET /tickets\" is not declared",
        "c.csv:" + (end + 4) + ": effect \"colour=red\"",
        "c.csv:" + (end + 5) + ": expected 5 columns, found 4",
        "c.csv:" + (end + 6) + ": second expectation for viewer GET /tickets/{id}",
        "c.csv:" + (end + 7) + ": a row for every route can only deny");
    refused(List.of("caller,read"), "expected the header");
    refused(List.of(), "empty contract");
  }

  @Test
  void anAttackNeedsAGenuineTokenThatWorks() throws Exception {
    var lines = lines();
    lines.replaceAll(line -> line.replaceAll("^(operator,.*),20[04],.*", "$1,403,none"));
    refused(lines, "expired proves nothing, because operator is never accepted either");
  }

  @Test
  void effectsNameExactlyWhatChanged() {
    var before = new TreeMap<>(Map.of("state", "open", "comments", "0"));
    var after = new TreeMap<>(Map.of("state", "closed", "comments", "1"));
    assertEquals("none", Contract.effect(before, new TreeMap<>(before)));
    assertEquals("comments=1;state=closed", Contract.effect(before, after));
    assertEquals("comments=1;state=closed", Contract.effect("state=closed;comments=1", surface()));
    assertEquals("absent", Contract.effect(before, null));
    assertNull(Contract.effect("state=a;state=b", surface()));
  }

  @Test
  void driftRepairCannotTouchOtherResources() {
    var outputs =
        JSON.readTree(
            """
    {"operator_id":{"value":"operator"},"api_id":{"value":"api"}}
    """);
    String change =
        """
    {"address":"keycloak_openid_client_service_account_role.grant[\\"operator_close\\"]",
     "change":{"actions":["create"],"after":{"role":"close","realm_id":"tickets",
     "client_id":"api","service_account_user_id":"operator"}}}
    """;
    String plan = "{\"resource_changes\":[" + change + "]}";
    Rehearsal.checkRepair(JSON.readTree(plan), outputs);
    for (String broken :
        List.of(
            plan.replace("operator\"", "viewer\""),
            plan.replace("create", "delete"),
            plan.replace(change, change + "," + change),
            plan.replace("operator_close", "viewer_close"),
            plan.replace("create", "update"),
            plan.replace("\"create\"", "\"delete\",\"create\""),
            plan.replace("\"role\":\"close\"", "\"role\":\"delete\""),
            plan.replace("tickets", "partner"),
            plan.replace("\"client_id\":\"api\"", "\"client_id\":\"other\""),
            plan.replace(change, ""))) {
      assertThrows(
          IllegalStateException.class, () -> Rehearsal.checkRepair(JSON.readTree(broken), outputs));
    }
  }
}
