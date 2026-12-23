package lab.runner;

import static java.nio.charset.StandardCharsets.UTF_8;

import java.io.IOException;
import java.util.*;
import java.util.concurrent.TimeUnit;

/** Borrows the short-lived token of the person logged in to gcloud. Key files are refused. */
final class GoogleLogin {
  private GoogleLogin() {}

  static String token(Map<String, String> environment) throws Exception {
    for (var name :
        List.of(
            "GOOGLE_APPLICATION_CREDENTIALS", "GOOGLE_CREDENTIALS", "GOOGLE_BACKEND_CREDENTIALS")) {
      if (!environment.getOrDefault(name, "").isEmpty())
        throw Problem.input(name + " is set. Unset it and use your own login: gcloud auth login");
    }
    String account = gcloud("auth", "list", "--filter=status:ACTIVE", "--format=value(account)");
    if (account.isEmpty()) throw notLoggedIn();
    if (account.endsWith("gserviceaccount.com"))
      throw Problem.input(
          "gcloud is using a service account. Use your own login: gcloud auth login");
    String token = gcloud("auth", "print-access-token");
    if (token.isEmpty()) throw notLoggedIn();
    return token;
  }

  private static Problem notLoggedIn() {
    return Problem.input(
        "Not logged in to Google, so the encrypted state cannot be opened. Run: gcloud auth login");
  }

  private static String gcloud(String... args) throws Exception {
    var command = new ArrayList<>(List.of("gcloud"));
    command.addAll(List.of(args));
    Process process;
    try {
      process = new ProcessBuilder(command).redirectError(ProcessBuilder.Redirect.DISCARD).start();
    } catch (IOException e) {
      throw Problem.input("gcloud was not found in PATH. Install it, then run: gcloud auth login");
    }
    process.getOutputStream().close();
    String output = new String(process.getInputStream().readNBytes(65536), UTF_8).strip();
    if (!process.waitFor(60, TimeUnit.SECONDS)) process.destroyForcibly();
    if (process.waitFor() != 0) throw notLoggedIn();
    return output;
  }
}
