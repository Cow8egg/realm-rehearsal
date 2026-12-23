package lab.runner;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.*;
import java.util.concurrent.TimeUnit;

/** Bounded, quiet subprocesses. Terraform JSON and all diagnostics stay private. */
record Command(Path directory, Map<String, String> environment) {
  record Result(int status, String output) {
    String require(String operation) throws IOException {
      if (status != 0) {
        System.err.println(operation + " failed (" + status + ")");
        throw new IOException(operation + " failed (" + status + ")");
      }
      return output;
    }
  }

  Process start(String... args) throws IOException {
    var pb =
        new ProcessBuilder(args)
            .directory(directory.toFile())
            .redirectError(ProcessBuilder.Redirect.DISCARD);
    pb.environment()
        .keySet()
        .removeIf(
            k ->
                !Set.of("PATH", "HOME", "TMPDIR", "DOCKER_HOST", "DOCKER_CONFIG", "XDG_RUNTIME_DIR")
                    .contains(k));
    pb.environment().putAll(environment);
    return pb.start();
  }

  String run(String... args) throws Exception {
    return execute(new byte[0], args).require(args[0] + " " + args[1]);
  }

  Result execute(byte[] input, String... args) throws Exception {
    if (args[0].equals("kind")) System.err.println("kind " + args[1]);
    var process = start(args);
    try (var pool = java.util.concurrent.Executors.newVirtualThreadPerTaskExecutor()) {
      var read = pool.submit(() -> process.getInputStream().readNBytes(8 * 1024 * 1024));
      var write =
          pool.submit(
              () -> {
                try (var stream = process.getOutputStream()) {
                  stream.write(input);
                }
                return true;
              });
      try {
        if (!process.waitFor(180, TimeUnit.SECONDS)) throw new IOException(args[0] + " timed out");
        write.get(3, TimeUnit.SECONDS);
        var bytes = read.get(3, TimeUnit.SECONDS);
        if (bytes.length >= 8 * 1024 * 1024) throw new IOException("Excessive command output");
        return new Result(process.exitValue(), new String(bytes, StandardCharsets.UTF_8).trim());
      } finally {
        if (process.isAlive()) {
          process.descendants().forEach(ProcessHandle::destroyForcibly);
          process.destroyForcibly();
        }
      }
    }
  }
}
