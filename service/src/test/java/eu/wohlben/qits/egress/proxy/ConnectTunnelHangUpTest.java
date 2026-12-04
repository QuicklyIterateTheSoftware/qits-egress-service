package eu.wohlben.qits.egress.proxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.vertx.core.Future;
import io.vertx.core.Handler;
import io.vertx.core.Vertx;
import io.vertx.core.http.HttpServer;
import io.vertx.core.http.HttpServerRequest;
import io.vertx.core.http.impl.HttpServerRequestInternal;
import io.vertx.core.http.impl.HttpServerRequestWrapper;
import io.vertx.core.net.NetServer;
import io.vertx.core.net.NetSocket;
import io.vertx.core.net.SocketAddress;
import java.io.OutputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.function.BiConsumer;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * <b>A caller that hangs up while its tunnel is dialled leaks nothing</b> (qits-3169). Before the
 * fix {@code toNetSocket()} threw {@code NoSuchElementException: httpDecoder} on the torn-down
 * connection, the exception escaped the dial's handler, and the outbound socket, the exchange and
 * an intercepted tunnel's {@link Interception} entry were held for good.
 *
 * <p>A real {@link ConnectTunnel} on a plain Vert.x: a {@code CONNECT} arrives on a server of the
 * test's own, and the tunnel is opened only once the caller's connection has closed — the state the
 * dial's success meets after a hang-up, with no race to win. Its exchange is opened at that moment
 * too, so no handler of {@link InFlight} can settle it: only the tunnel's cleanup does. The second
 * pair keeps the caller connected and makes {@code toNetSocket()} throw as it did, for the throw
 * that the close has not reported yet. Each proves the dial target sees its connection closed, the
 * exchange settled (the count back to zero), no {@link Interception} entry left, and no ERROR.
 */
class ConnectTunnelHangUpTest {

  static final long WAIT_S = 10;

  Vertx vertx;

  NetServer target;

  HttpServer proxy;

  volatile Handler<HttpServerRequest> onConnect;

  final CompletableFuture<NetSocket> targetAccepted = new CompletableFuture<>();

  final CompletableFuture<Void> targetClosed = new CompletableFuture<>();

  final InFlight inFlight = new InFlight();

  final Interception interception = new Interception();

  final CompletableFuture<Void> settled = new CompletableFuture<>();

  final List<LogRecord> logged = new CopyOnWriteArrayList<>();

  final java.util.logging.Handler capture =
      new java.util.logging.Handler() {
        @Override
        public void publish(LogRecord record) {
          logged.add(record);
        }

        @Override
        public void flush() {}

        @Override
        public void close() {}
      };

  Logger tunnelLog;

  Level tunnelLevel;

  ConnectTunnel tunnels;

  @BeforeEach
  void listen() throws Exception {
    tunnelLog = Logger.getLogger(ConnectTunnel.class.getName());
    tunnelLevel = tunnelLog.getLevel();
    tunnelLog.setLevel(Level.ALL);
    capture.setLevel(Level.ALL);
    tunnelLog.addHandler(capture);

    vertx = Vertx.vertx();
    tunnels = new ConnectTunnel(vertx);
    target =
        await(
            vertx
                .createNetServer()
                .connectHandler(
                    socket -> {
                      socket.closeHandler(v -> targetClosed.complete(null));
                      targetAccepted.complete(socket);
                    })
                .listen(0, ConnectTunnel.LOOPBACK));
    proxy =
        await(
            vertx
                .createHttpServer()
                .requestHandler(request -> onConnect.handle(request))
                .listen(0, ConnectTunnel.LOOPBACK));
  }

  @AfterEach
  void close() throws Exception {
    tunnelLog.removeHandler(capture);
    tunnelLog.setLevel(tunnelLevel);
    vertx.close().toCompletionStage().toCompletableFuture().get(WAIT_S, TimeUnit.SECONDS);
  }

  @Test
  void anInterceptedTunnelWhoseCallerHungUpLeaksNothing() throws Exception {
    hangUpDuringTheDial(
        (request, exchange) ->
            tunnels.open(
                request, target.actualPort(), interception, tunnel(), exchange, audit()));
    assertNothingHeld();
  }

  @Test
  void aPassthroughTunnelWhoseCallerHungUpLeaksNothing() throws Exception {
    hangUpDuringTheDial(
        (request, exchange) ->
            tunnels.blind(
                request,
                SocketAddress.inetSocketAddress(target.actualPort(), ConnectTunnel.LOOPBACK),
                authority(),
                exchange,
                audit()));
    assertNothingHeld();
  }

  @Test
  void anInterceptedTunnelWhoseTakeoverThrowsLeaksNothing() throws Exception {
    try (Socket caller = connect()) {
      takeoverThrows(
          (request, exchange) ->
              tunnels.open(
                  request, target.actualPort(), interception, tunnel(), exchange, audit()));
      assertNothingHeld();
    }
  }

  @Test
  void aPassthroughTunnelWhoseTakeoverThrowsLeaksNothing() throws Exception {
    try (Socket caller = connect()) {
      takeoverThrows(
          (request, exchange) ->
              tunnels.blind(
                  request,
                  SocketAddress.inetSocketAddress(target.actualPort(), ConnectTunnel.LOOPBACK),
                  authority(),
                  exchange,
                  audit()));
      assertNothingHeld();
    }
  }

  /**
   * A {@code CONNECT} whose caller closes before the tunnel's dial is answered: the tunnel is opened
   * from the connection's close handler, its exchange with it.
   */
  private void hangUpDuringTheDial(BiConsumer<HttpServerRequest, InFlight.Exchange> tunnel)
      throws Exception {
    CompletableFuture<Void> arrived = new CompletableFuture<>();
    onConnect =
        request -> {
          request.pause();
          request
              .connection()
              .closeHandler(
                  v -> tunnel.accept(request, inFlight.open(request, () -> settled.complete(null))));
          arrived.complete(null);
        };
    try (Socket caller = connect()) {
      arrived.get(WAIT_S, TimeUnit.SECONDS);
    }
  }

  /**
   * A {@code CONNECT} whose caller stays, but whose {@code toNetSocket()} throws as a torn-down
   * connection's does.
   */
  private void takeoverThrows(BiConsumer<HttpServerRequest, InFlight.Exchange> tunnel) {
    onConnect =
        request -> {
          request.pause();
          InFlight.Exchange exchange = inFlight.open(request, () -> settled.complete(null));
          tunnel.accept(
              new HttpServerRequestWrapper((HttpServerRequestInternal) request) {
                @Override
                public Future<NetSocket> toNetSocket() {
                  throw new NoSuchElementException("httpDecoder");
                }
              },
              exchange);
        };
  }

  private void assertNothingHeld() throws Exception {
    targetAccepted.get(WAIT_S, TimeUnit.SECONDS);
    targetClosed.get(WAIT_S, TimeUnit.SECONDS);
    settled.get(WAIT_S, TimeUnit.SECONDS);
    assertEquals(0, inFlight.count(), "exchanges in flight");
    assertEquals(0, interception.open(), "interception entries");
    assertTrue(
        logged.stream().noneMatch(r -> r.getLevel().intValue() >= Level.SEVERE.intValue()),
        () -> "an ERROR was logged: " + logged.stream().map(LogRecord::getMessage).toList());
    assertTrue(
        logged.stream().anyMatch(r -> String.valueOf(r.getMessage()).contains("hung up")),
        () -> "the hang-up was not logged: " + logged.stream().map(LogRecord::getMessage).toList());
  }

  private Socket connect() throws Exception {
    Socket caller = new Socket(ConnectTunnel.LOOPBACK, proxy.actualPort());
    OutputStream out = caller.getOutputStream();
    out.write(
        "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n"
            .getBytes(StandardCharsets.US_ASCII));
    out.flush();
    return caller;
  }

  private static ConnectTunnel.Authority authority() {
    return ConnectTunnel.Authority.parse("example.test:443");
  }

  private static Interception.Tunnel tunnel() {
    return new Interception.Tunnel(null, authority(), "example", false, null);
  }

  private static AuditLine audit() {
    return new AuditLine("CONNECT", "/").allow();
  }

  private static <T> T await(Future<T> future) throws Exception {
    return future.toCompletionStage().toCompletableFuture().get(WAIT_S, TimeUnit.SECONDS);
  }
}
