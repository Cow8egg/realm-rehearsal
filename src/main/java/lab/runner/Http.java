package lab.runner;

import java.net.URI;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.time.Duration;

/** Bounded HTTP. Redirects and proxies are off, so a credential reaches only the named origin. */
final class Http {
  record Reply(int status, String body, String location) {}

  // One page of a large realm can be several megabytes.
  private static final int LIMIT = 16 * 1024 * 1024;
  private final HttpClient client =
      HttpClient.newBuilder()
          .connectTimeout(Duration.ofSeconds(5))
          .followRedirects(HttpClient.Redirect.NEVER)
          .proxy(HttpClient.Builder.NO_PROXY)
          .build();

  static boolean segment(String id) {
    return id.matches("[A-Za-z0-9._~-]{1,200}") && !id.matches("\\.+");
  }

  Reply send(String url, String method, String type, String data, String token) throws Exception {
    return send(url, method, type, data, token, null);
  }

  Reply send(String url, String method, String type, String data, String token, String accept)
      throws Exception {
    var request = HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(15));
    if (token != null) request.header("Authorization", "Bearer " + token);
    if (data != null) request.header("Content-Type", type);
    if (accept != null) request.header("Accept", accept);
    var response =
        client.send(
            request
                .method(
                    method,
                    data == null
                        ? HttpRequest.BodyPublishers.noBody()
                        : HttpRequest.BodyPublishers.ofString(data))
                .build(),
            HttpResponse.BodyHandlers.ofInputStream());
    try (var stream = response.body()) {
      var bytes = stream.readNBytes(LIMIT);
      Problem.require(bytes.length < LIMIT, "Response over 16 MiB");
      return new Reply(
          response.statusCode(),
          new String(bytes, StandardCharsets.UTF_8),
          response.headers().firstValue("Location").orElse(""));
    }
  }
}
