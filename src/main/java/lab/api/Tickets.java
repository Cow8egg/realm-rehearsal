package lab.api;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.source.JWKSourceBuilder;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jose.util.DefaultResourceRetriever;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import java.net.URI;
import java.time.Duration;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.UnaryOperator;
import java.util.stream.Collectors;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.*;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

/** Stateless bearer authentication for a bounded, in-memory fixture store. */
@SpringBootApplication
@RestController
public class Tickets {
  private static final Set<String> PERMISSIONS =
      Set.of("read", "comment", "close", "reopen", "delete", "export");
  private static final Ticket UNTOUCHED = new Ticket("open", 0);
  private final Map<UUID, Ticket> tickets = new ConcurrentHashMap<>();

  /**
   * Visible ticket state. Every UUID nobody has written to is an open ticket without comments.
   *
   * @param state open, closed or deleted
   * @param comments number of comments
   */
  public record Ticket(String state, int comments) {}

  /** Creates an empty fixture store. */
  public Tickets() {}

  /**
   * Starts the API. Startup requires an issuer and a trusted JWKS endpoint.
   *
   * @param args Spring Boot arguments
   */
  public static void main(String[] args) {
    SpringApplication.run(Tickets.class, args);
  }

  @Bean
  JwtDecoder decoder(@Value("${issuer}") String issuer, @Value("${keys}") String keys)
      throws java.net.MalformedURLException {
    var source =
        JWKSourceBuilder.<SecurityContext>create(
                URI.create(keys).toURL(), new DefaultResourceRetriever(2000, 3000, 128000))
            .cache(60000, 3000)
            .build();
    var processor = new DefaultJWTProcessor<SecurityContext>();
    processor.setJWSKeySelector(new JWSVerificationKeySelector<>(JWSAlgorithm.RS256, source));
    var decoder = new NimbusJwtDecoder(processor);
    var time = new JwtTimestampValidator(Duration.ZERO);
    time.setAllowEmptyExpiryClaim(false);
    decoder.setJwtValidator(
        new DelegatingOAuth2TokenValidator<>(
            new JwtIssuerValidator(issuer),
            time,
            new JwtClaimValidator<List<String>>(
                "aud", aud -> aud != null && aud.contains("ticket-api"))));
    return token -> {
      try {
        return decoder.decode(token);
      } catch (JwtException e) {
        // Keep key retrieval errors and validation details outside HTTP challenges.
        throw new BadJwtException("Token verification failed");
      }
    };
  }

  static List<SimpleGrantedAuthority> permissions(Jwt jwt) {
    if (jwt.getClaims().get("resource_access") instanceof Map<?, ?> clients
        && clients.get("ticket-api") instanceof Map<?, ?> api
        && api.get("roles") instanceof Collection<?> roles) {
      return roles.stream()
          .filter(PERMISSIONS::contains)
          .map(r -> new SimpleGrantedAuthority((String) r))
          .toList();
    }
    return List.of();
  }

  @Bean
  SecurityFilterChain security(HttpSecurity http) throws Exception {
    var converter =
        new org.springframework.security.oauth2.server.resource.authentication
            .JwtAuthenticationConverter();
    converter.setJwtGrantedAuthoritiesConverter(jwt -> List.copyOf(permissions(jwt)));
    return http.csrf(csrf -> csrf.disable())
        .sessionManagement(
            session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
        .authorizeHttpRequests(
            auth ->
                auth.requestMatchers(HttpMethod.GET, "/tickets/*")
                    .hasAuthority("read")
                    .requestMatchers(HttpMethod.POST, "/tickets/*/close")
                    .hasAuthority("close")
                    .requestMatchers(HttpMethod.POST, "/tickets/*/comments")
                    .hasAuthority("comment")
                    .requestMatchers(HttpMethod.POST, "/tickets/*/reopen")
                    .hasAuthority("reopen")
                    .requestMatchers(HttpMethod.DELETE, "/tickets/*")
                    .hasAuthority("delete")
                    .requestMatchers(HttpMethod.GET, "/reports/tickets")
                    .hasAuthority("export")
                    .anyRequest()
                    .denyAll())
        .oauth2ResourceServer(
            resource -> resource.jwt(jwt -> jwt.jwtAuthenticationConverter(converter)))
        .build();
  }

  // Written directly. A forwarded /error would meet denyAll and turn every 404 into a 403.
  @ExceptionHandler(ResponseStatusException.class)
  ResponseEntity<Void> refuse(ResponseStatusException e) {
    return ResponseEntity.status(e.getStatusCode()).build();
  }

  @GetMapping("/tickets/{id}")
  Ticket read(@PathVariable UUID id) {
    var ticket = tickets.getOrDefault(id, UNTOUCHED);
    if (ticket.state().equals("deleted")) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
    return ticket;
  }

  @GetMapping("/reports/tickets")
  Map<String, Long> report() {
    return tickets.values().stream()
        .collect(Collectors.groupingBy(Ticket::state, Collectors.counting()));
  }

  @PostMapping("/tickets/{id}/comments")
  @ResponseStatus(HttpStatus.CREATED)
  void comment(@PathVariable UUID id) {
    write(id, "open", old -> new Ticket("open", old.comments() + 1));
  }

  @PostMapping("/tickets/{id}/close")
  @ResponseStatus(HttpStatus.NO_CONTENT)
  void close(@PathVariable UUID id) {
    write(id, null, old -> new Ticket("closed", old.comments()));
  }

  @PostMapping("/tickets/{id}/reopen")
  @ResponseStatus(HttpStatus.NO_CONTENT)
  void reopen(@PathVariable UUID id) {
    write(id, "closed", old -> new Ticket("open", old.comments()));
  }

  @DeleteMapping("/tickets/{id}")
  @ResponseStatus(HttpStatus.NO_CONTENT)
  void delete(@PathVariable UUID id) {
    write(id, null, old -> new Ticket("deleted", 0));
  }

  private synchronized void write(UUID id, String required, UnaryOperator<Ticket> change) {
    var old = read(id);
    if (required != null && !old.state().equals(required)) {
      throw new ResponseStatusException(HttpStatus.CONFLICT);
    }
    if (tickets.size() >= 1024 && !tickets.containsKey(id)) {
      throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE);
    }
    tickets.put(id, change.apply(old));
  }
}
