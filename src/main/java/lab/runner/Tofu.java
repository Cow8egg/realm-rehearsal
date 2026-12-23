package lab.runner;

import static java.nio.charset.StandardCharsets.UTF_8;

import java.io.IOException;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.*;

/** Runs OpenTofu. Output is captured, because some of it is decrypted state. */
final class Tofu {
  record Result(int status, String output, String errors) {}

  private static final Set<String> KEPT = Set.of("PATH", "HOME", "TMPDIR", "SSL_CERT_FILE");
  private final Path directory;
  private final Map<String, String> environment;
  private Process running;

  Tofu(Path directory, Map<String, String> environment) {
    this.directory = directory;
    this.environment = environment;
  }

  /** Terraform has no state encryption. OpenTofu before 1.11 has no write-only arguments. */
  static void require() throws Exception {
    Result result;
    try {
      result = new Tofu(Path.of("."), Map.of()).run("version");
    } catch (IOException e) {
      throw Problem.input("OpenTofu 1.11 or later is required. No tofu was found in PATH");
    }
    var version =
        java.util.regex.Pattern.compile("^OpenTofu v([0-9]+)\\.([0-9]+)\\.")
            .matcher(result.output());
    if (!version.find())
      throw Problem.input("The tofu in PATH is not OpenTofu. Terraform cannot encrypt its state");
    int major = Integer.parseInt(version.group(1));
    int minor = Integer.parseInt(version.group(2));
    if (major < 1 || (major == 1 && minor < 11))
      throw Problem.input("OpenTofu 1.11 or later is required, found " + major + "." + minor);
  }

  Result run(String... args) throws Exception {
    var command = new ArrayList<>(List.of("tofu"));
    command.addAll(List.of(args));
    var builder = new ProcessBuilder(command).directory(directory.toFile());
    // Inherited TF_ variables could log values or replace the encryption settings.
    builder.environment().keySet().removeIf(key -> !KEPT.contains(key));
    builder.environment().putAll(environment);
    builder.environment().put("CHECKPOINT_DISABLE", "1");
    builder.environment().put("TF_IN_AUTOMATION", "1");
    var process = builder.start();
    synchronized (this) {
      running = process;
    }
    process.getOutputStream().close();
    try (var pool = Executors.newVirtualThreadPerTaskExecutor()) {
      var output = pool.submit(() -> process.getInputStream().readAllBytes());
      var errors = pool.submit(() -> process.getErrorStream().readAllBytes());
      if (!process.waitFor(15, TimeUnit.MINUTES)) {
        interrupt();
        throw new Problem(Problem.OPERATIONAL, "tofu " + args[0] + " timed out");
      }
      return new Result(
          process.exitValue(), new String(output.get(), UTF_8), new String(errors.get(), UTF_8));
    } finally {
      stop();
    }
  }

  /** Lets OpenTofu finish its current step and save the state before it is stopped. */
  void interrupt() {
    Process process;
    synchronized (this) {
      process = running;
    }
    if (process == null) return;
    try {
      // Ctrl+C reached OpenTofu too, and a second signal would make it give up at once.
      if (process.waitFor(3, TimeUnit.SECONDS)) return;
      process.destroy();
      process.waitFor(30, TimeUnit.SECONDS);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
    }
    stop();
  }

  synchronized void stop() {
    if (running == null || !running.isAlive()) return;
    running.descendants().forEach(ProcessHandle::destroyForcibly);
    running.destroyForcibly();
  }
}
