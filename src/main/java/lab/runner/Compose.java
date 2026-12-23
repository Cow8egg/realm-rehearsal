package lab.runner;

import static lab.runner.Rehearsal.check;

import java.nio.file.Path;
import java.util.*;

final class Compose extends Lab {
  Compose(String id, Path dir) throws Exception {
    super(id, dir);
  }

  String compose(String... args) throws Exception {
    var command = new ArrayList<>(List.of("docker", "compose", "-p", id, "-f", "compose.yaml"));
    command.addAll(List.of(args));
    return host.run(command.toArray(String[]::new));
  }

  @Override
  void start() throws Exception {
    compose("up", "-d", "--pull", "never");
    String published = compose("port", "tickets", "8080");
    check(published.matches("127\\.0\\.0\\.1:[0-9]+"), "Unexpected API binding");
    apiPort = Integer.parseInt(published.split(":")[1]);
  }

  String container(String service) throws Exception {
    var cid = compose("ps", "-q", service);
    check(cid.matches("[0-9a-f]{12,64}"), "Missing " + service + " container");
    String tag =
        host.run(
            "docker", "inspect", "--format", "{{index .Config.Labels \"lab.rehearsal.id\"}}", cid);
    check(tag.equals(id), "Unrecognized container");
    return cid;
  }

  @Override
  void guard() throws Exception {
    for (var service : List.of("identity", "tickets")) {
      int expected = service.equals("identity") ? port : apiPort;
      check(
          host.run("docker", "port", container(service), "8080/tcp")
              .equals("127.0.0.1:" + expected),
          "Wrong demo binding");
    }
  }

  @Override
  void feed(String service, byte[] data, String command) throws Exception {
    host.execute(data, "docker", "exec", "-i", container(service), "/bin/sh", "-ec", command)
        .require("Install " + service);
  }

  @Override
  void cleanup() throws Exception {
    compose("down", "-v", "-t", "3");
  }
}
