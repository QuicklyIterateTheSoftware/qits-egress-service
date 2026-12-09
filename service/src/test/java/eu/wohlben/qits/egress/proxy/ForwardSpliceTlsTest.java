package eu.wohlben.qits.egress.proxy;

import static org.junit.jupiter.api.Assertions.assertTrue;

import io.vertx.core.http.ServerWebSocket;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * {@link ForwardDoor#splice} with a slow reader over TLS and a busy event loop (qits-3605): the
 * listener's bytes back to a forward client that reads slower than the listener answers.
 */
class ForwardSpliceTlsTest {

  /**
   * What the splice may hold between the listener and the reader: its own {@link
   * BoundedPump#IN_FLIGHT} and one read, plus the small kernel buffers on both sockets, with room to
   * spare. Without the bound the splice holds tens of megabytes here.
   */
  private static final long BOUND = 4L << 20;

  @Test
  @DisplayName("a slow reader over TLS behind a busy event loop: the splice holds a bounded amount")
  void aSlowTlsReaderHoldsABound() throws Exception {
    try (SlowTlsPipe pipe = new SlowTlsPipe()) {
      CompletableFuture<Void> spliced = new CompletableFuture<>();
      int port =
          pipe.listenWebSocket(
              (ServerWebSocket socket) ->
                  pipe.connectSource(
                      (listener, go) -> {
                        ForwardDoor.splice(socket, listener, () -> {});
                        go.run();
                        spliced.complete(null);
                      }));
      CompletableFuture<SlowTlsPipe.Read> read =
          CompletableFuture.supplyAsync(
              () -> {
                try {
                  return pipe.readSlowly(port, true, Duration.ofSeconds(3));
                } catch (Exception e) {
                  throw new IllegalStateException(e);
                }
              });
      spliced.get(10, TimeUnit.SECONDS);
      SlowTlsPipe.Read result = read.get(20, TimeUnit.SECONDS);
      assertTrue(result.received() > 1L << 20, "the reader got only " + result.received() + " bytes");
      assertTrue(
          result.maxHeld() < BOUND,
          "the splice held " + result.maxHeld() + " bytes for a slow reader, over " + BOUND);
    }
  }
}
