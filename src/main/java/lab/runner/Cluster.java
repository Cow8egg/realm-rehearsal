package lab.runner;

import static lab.runner.Rehearsal.check;

import java.nio.file.*;
import java.util.*;

final class Cluster extends Lab {
  static final String NODE =
      "kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5";
  private final String image;
  private final List<Process> forwards = new ArrayList<>();
  private boolean tagged;

  Cluster(String id, Path dir) throws Exception {
    super(id, dir);
    image = "realm-rehearsal-identity:" + id;
  }

  private void context() throws Exception {
    checkNode();
    check(host.run("kubectl", "config", "current-context").equals("kind-" + id), "Wrong cluster");
    check(
        host.run(
                "kubectl",
                "config",
                "view",
                "--minify",
                "-o",
                "jsonpath={.clusters[0].cluster.server}")
            .matches("https://127\\.0\\.0\\.1:[0-9]+"),
        "Unexpected API server");
  }

  @Override
  void guard() throws Exception {
    check(
        forwards.size() == 2 && forwards.stream().allMatch(Process::isAlive), "Lost port-forward");
    checkPods();
  }

  private void checkPods() throws Exception {
    context();
    for (String name : List.of("identity", "tickets")) {
      check(
          host.run("kubectl", "get", "pod", name, "-o", "jsonpath={.metadata.labels.demo}")
              .equals(id),
          "Wrong Pod label");
    }
  }

  @Override
  void start() throws Exception {
    String keycloak =
        Files.readAllLines(Path.of("compose.yaml")).stream()
            .map(String::trim)
            .filter(line -> line.startsWith("image: quay.io/keycloak/"))
            .findFirst()
            .orElseThrow()
            .substring(7);
    check(
        keycloak.matches("quay.io/keycloak/keycloak:[0-9.]+@sha256:[a-f0-9]{64}"),
        "Expected pinned identity image");
    host.run("docker", "tag", keycloak, image);
    tagged = true;
    host.run(
        "kind",
        "create",
        "cluster",
        "--name",
        id,
        "--image",
        NODE,
        "--kubeconfig",
        dir.resolve("config").toString(),
        "--wait",
        "100s");
    context();
    // A multi-arch index can reference layers missing from the local daemon.
    String platform =
        host.run(
            "docker",
            "image",
            "inspect",
            "--format",
            "{{.Os}}/{{.Architecture}}",
            "realm-rehearsal:demo");
    check(platform.matches("linux/(amd64|arm64)"), "Unsupported platform");
    var archive = dir.resolve("images.tar");
    host.run(
        "docker",
        "save",
        "--platform",
        platform,
        "-o",
        archive.toString(),
        image,
        "realm-rehearsal:demo");
    context();
    host.run("kind", "load", "image-archive", "--name", id, archive.toString());
    Files.delete(archive);
    context();
    var yaml =
        Files.readString(Path.of("k8s/lab.yaml"))
            .replace("RUN_ID", id)
            .replace("ISSUER_PORT", "" + port);
    host.execute(
            yaml.getBytes(java.nio.charset.StandardCharsets.UTF_8), "kubectl", "create", "-f", "-")
        .require("Create Pods");
    host.run(
        "kubectl",
        "wait",
        "pod/identity",
        "pod/tickets",
        "--for=jsonpath={.status.phase}=Running",
        "--timeout=90s");
  }

  @Override
  void provision(String password) throws Exception {
    bootstrap(password);
    host.run(
        "kubectl",
        "wait",
        "pod/identity",
        "pod/tickets",
        "--for=condition=Ready",
        "--timeout=120s");
    apiPort = freePort();
    while (apiPort == port) apiPort = freePort();
    forward("identity", port);
    forward("tickets", apiPort);
  }

  private void forward(String pod, int local) throws Exception {
    context();
    var p =
        host.start("kubectl", "port-forward", "--address=127.0.0.1", "pod/" + pod, local + ":8080");
    forwards.add(p);
    for (int i = 0; i < 100 && p.isAlive(); i++) {
      if (p.getInputStream().available() > 0) {
        check(
            p.inputReader().readLine().contains("127.0.0.1:" + local),
            "Unexpected forwarding address");
        return;
      }
      Thread.sleep(100);
    }
    throw new IllegalStateException("Port forwarding failed");
  }

  @Override
  void feed(String service, byte[] data, String command) throws Exception {
    checkPods();
    host.execute(data, "kubectl", "exec", "-i", service, "--", "/bin/sh", "-ec", command)
        .require("Install " + service);
  }

  @Override
  void cleanup() throws Exception {
    forwards.forEach(Process::destroy);
    if (host.run("kind", "get", "clusters").lines().anyMatch(id::equals)) {
      checkNode();
      host.run("kind", "delete", "cluster", "--name", id);
    }
    if (tagged) {
      host.run("docker", "image", "rm", image);
      tagged = false;
    }
  }
}
