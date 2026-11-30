package eu.wohlben.qits.egress.claude;

import eu.wohlben.qits.egress.store.ClaudeCredentialStore;
import io.quarkus.runtime.ShutdownEvent;
import io.quarkus.runtime.StartupEvent;
import io.vertx.core.Vertx;
import io.vertx.core.http.HttpClient;
import io.vertx.core.http.HttpClientOptions;
import jakarta.annotation.PostConstruct;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicBoolean;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.jboss.logging.Logger;

/**
 * <b>This replica's copy of the held Claude login</b> (epic qits-2525, qits-2664), what the proxy
 * swaps for the placeholder: the row is read at boot, every {@code qits.egress.claude.reread} (30 s),
 * at once after a store at the door and after this replica's own refresh. The refresh itself
 * ({@link ClaudeRefresher}) is checked every {@code qits.egress.claude.refresh-check} (5 m); only
 * the replica that takes the row lock calls.
 *
 * <p><b>Held is not always usable</b> (qits-2664): a login whose access token has expired and whose
 * last refresh failed is held still — {@code GET /egress/api/claude-credential} says {@code held:
 * true, usable: false} — but the Claude hosts are not intercepted for it ({@link #usable()}): a
 * tunnel would only carry a dead token. A successful refresh or a {@code replace} clears the error
 * and makes it usable again.
 *
 * <p>Nothing here gates readiness: with no login held, a placeholder request answers 503.
 */
@Singleton
public class ClaudeCredentials {

  private static final Logger LOG = Logger.getLogger(ClaudeCredentials.class);

  /** What a container holds instead of the login, as token and as refresh token. */
  public static final String PLACEHOLDER = "qits-egress-placeholder";

  /**
   * What the proxy needs of the held login: the two tokens (swapped in, and scrubbed back out), the
   * scopes (the synthetic refresh answer names them), and the expiry and last refresh error that
   * decide whether it is {@linkplain #usable(Instant) usable}.
   *
   * @param scopes space separated
   * @param lastRefreshError why the last refresh failed, null after a success or a new login
   */
  public record Held(
      String accessToken,
      String refreshToken,
      String scopes,
      Instant expiresAt,
      String lastRefreshError) {

    /** Whether the Claude hosts are intercepted for this login at {@code now}. */
    public boolean usable(Instant now) {
      return ClaudeCredentials.usable(expiresAt, lastRefreshError, now);
    }

    /** Never the tokens. */
    @Override
    public String toString() {
      return "Held[scopes=" + scopes + ", expiresAt=" + expiresAt + "]";
    }
  }

  /**
   * A held login is unusable only when its access token has expired AND its last refresh failed:
   * nothing it could still carry, nothing it could renew. An expired one not yet tried is usable —
   * the next refresh check settles it.
   */
  public static boolean usable(Instant expiresAt, String lastRefreshError, Instant now) {
    return lastRefreshError == null || expiresAt == null || expiresAt.isAfter(now);
  }

  @Inject Vertx vertx;

  @Inject ClaudeCredentialStore store;

  @ConfigProperty(
      name = "qits.egress.claude.token-url",
      defaultValue = "https://platform.claude.com/v1/oauth/token")
  String tokenUrl;

  @ConfigProperty(
      name = "qits.egress.claude.client-id",
      defaultValue = "9d1c250a-e61b-44d9-88ed-5944d1962f5e")
  String clientId;

  @ConfigProperty(name = "qits.egress.claude.refresh-check", defaultValue = "5m")
  Duration refreshCheck;

  @ConfigProperty(name = "qits.egress.claude.refresh-margin", defaultValue = "60m")
  Duration refreshMargin;

  @ConfigProperty(name = "qits.egress.claude.reread", defaultValue = "30s")
  Duration reread;

  @ConfigProperty(name = "qits.egress.claude.timeout", defaultValue = "30s")
  Duration timeout;

  private volatile Held current;

  private HttpClient client;

  private ClaudeRefresher refresher;

  private ClaudeTokenEndpoint endpoint;

  private final AtomicBoolean rereading = new AtomicBoolean();

  private final AtomicBoolean refreshing = new AtomicBoolean();

  private long rereadTimer = -1;

  private long refreshTimer = -1;

  @PostConstruct
  void build() {
    // A small client of its own, never the proxy's; TLS by the JVM trust store (quarkus.ssl.native).
    client = vertx.createHttpClient(new HttpClientOptions().setKeepAlive(false).setVerifyHost(true));
    endpoint = new ClaudeTokenEndpoint(client, tokenUrl, clientId, timeout.toMillis());
    refresher = new ClaudeRefresher(store, endpoint, refreshMargin, Clock.systemUTC());
  }

  /** The login this replica holds, or null. Never blocks. */
  public Held current() {
    return current;
  }

  /**
   * Whether the Claude hosts are intercepted now: a login is held AND it is {@linkplain
   * Held#usable(Instant) usable}. This replica's copy, never a store read. Never blocks.
   */
  public boolean usable() {
    Held held = current;
    return held != null && held.usable(Instant.now());
  }

  /** Less than this left, and a login is refreshed — by the check, and at the door before storing. */
  public Duration refreshMargin() {
    return refreshMargin;
  }

  /**
   * Refresh a login that is not stored yet — a hand-over or sign-in whose access token is spent or
   * nearly so — with the same request as the refresher (qits-2664). Stores nothing. Blocking.
   */
  public ClaudeTokenEndpoint.Outcome refreshUnstored(String refreshToken) {
    return endpoint.call(refreshToken, Instant.now());
  }

  /** Read the row again. Blocking. */
  public void reload() {
    current =
        store
            .held()
            .map(
                held ->
                    new Held(
                        held.accessToken(),
                        held.refreshToken(),
                        held.scopes(),
                        held.expiresAt(),
                        held.lastRefreshError()))
            .orElse(null);
  }

  /** Refresh when due, then read the row again. Blocking. */
  public void refreshIfDue() {
    refresher.refreshIfDue();
    reload();
  }

  void start(@Observes StartupEvent ignored) {
    try {
      reload();
    } catch (RuntimeException e) {
      LOG.warnf("could not read the claude credential at boot, retrying every %s: %s", reread, e);
    }
    rereadTimer = vertx.setPeriodic(reread.toMillis(), id -> blocking("re-read", rereading, this::reload));
    refreshTimer =
        vertx.setPeriodic(refreshCheck.toMillis(), id -> blocking("refresh", refreshing, this::refreshIfDue));
  }

  /** One blocking pass off the event loop; a database that hangs stacks no second one. */
  private void blocking(String what, AtomicBoolean busy, Runnable pass) {
    if (!busy.compareAndSet(false, true)) {
      return;
    }
    vertx
        .executeBlocking(
            () -> {
              pass.run();
              return null;
            },
            false)
        .onComplete(done -> busy.set(false))
        .onFailure(e -> LOG.warnf("could not %s the claude credential: %s", what, e.toString()));
  }

  void stop(@Observes ShutdownEvent ignored) {
    if (rereadTimer >= 0) {
      vertx.cancelTimer(rereadTimer);
    }
    if (refreshTimer >= 0) {
      vertx.cancelTimer(refreshTimer);
    }
    if (client != null) {
      client.close();
    }
  }
}
