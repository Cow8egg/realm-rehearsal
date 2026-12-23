package lab.runner;

import static lab.runner.Matrix.JSON;
import static org.junit.jupiter.api.Assertions.*;

import java.nio.file.*;
import java.util.*;
import org.junit.jupiter.api.Test;

class ContractTest {
  @Test
  void entireMatrixIsRequired() throws Exception {
    var lines = Files.readAllLines(Path.of("contract.csv"));
    assertEquals(
        List.of(
            new Contract("missing", 401, 401, "open"),
            new Contract("wrong-audience", 401, 401, "open"),
            new Contract("viewer", 200, 403, "open"),
            new Contract("operator", 200, 204, "closed")),
        Contract.parse(lines));
    lines.set(3, lines.get(4));
    assertThrows(IllegalArgumentException.class, () -> Contract.parse(lines));
    lines.removeLast();
    assertThrows(IllegalArgumentException.class, () -> Contract.parse(lines));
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
            plan.replace("operator_close", "viewer_close"))) {
      assertThrows(
          IllegalStateException.class, () -> Rehearsal.checkRepair(JSON.readTree(broken), outputs));
    }
  }
}
