package lab.runner;

import static lab.runner.Rehearsal.check;

import java.net.*;
import java.nio.file.*;
import java.util.*;

abstract class Lab {
  final String id;
  final Path dir;
  final int port;
  int apiPort;
  final Command host;

  Lab(String id, Path dir) throws Exception {
    this.id = id;
    this.dir = dir;
    port = freePort();
    host =
        new Command(
            Path.of("."),
            Map.of(
                "RUN_ID",
                id,
                "ISSUER_PORT",
                "" + port,
                "KUBECONFIG",
                dir.resolve("config").toString()));
  }

  static int freePort() throws Exception {
    try (var socket = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
      return socket.getLocalPort();
    }
  }

  abstract void start() throws Exception;

  abstract void guard() throws Exception;

  abstract void cleanup() throws Exception;

  abstract void feed(String service, byte[] data, String command) throws Exception;

  void provision(String password) throws Exception {
    guard();
    bootstrap(password);
  }

  void bootstrap(String password) throws Exception {
    feed(
        "identity",
        (password + "\n").getBytes(java.nio.charset.StandardCharsets.UTF_8),
        "umask 077; cat > /dev/shm/start && touch /dev/shm/go");
  }

  void checkNode() throws Exception {
    check(id.matches("rr-[0-9a-f]{24}"), "Invalid project name");
    check(
        host.run(
                "docker",
                "inspect",
                "--format",
                "{{index .Config.Labels \"io.x-k8s.kind.cluster\"}}",
                id + "-control-plane")
            .equals(id),
        "Wrong kind node");
  }
}
