package eu.wohlben.qits.egress.proxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;

import io.vertx.core.Context;
import io.vertx.core.Future;
import io.vertx.core.Promise;
import io.vertx.core.Vertx;
import io.vertx.core.VertxOptions;
import io.vertx.core.buffer.Buffer;
import io.vertx.core.http.HttpServerOptions;
import io.vertx.core.http.ServerWebSocket;
import io.vertx.core.impl.ContextInternal;
import io.vertx.core.impl.VertxInternal;
import io.vertx.core.net.NetClientOptions;
import io.vertx.core.net.NetServerOptions;
import io.vertx.core.net.NetSocket;
import io.vertx.core.net.PfxOptions;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import java.util.function.Supplier;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * A pipe under test between a fast plain source and a slow reader over TLS (qits-3605).
 *
 * <p>Three event loops: the source's, the pipe's reading side's (its plain socket to the source),
 * and the pipe's writing side's (the TLS socket to the slow reader). The writing loop is kept busy
 * — 40 ms of every 50 spinning, as TLS for many connections keeps it on the live service — so the
 * writes the reading loop hands it wait as tasks in its queue, where Netty's writability does not
 * count them. The source counts the bytes its writes completed, the reader the bytes it read; their
 * difference is what the pipe holds, plus the kernel's socket buffers, which are kept small.
 */
final class SlowTlsPipe implements AutoCloseable {

  /** What the reader reads per call, and its pause after each: about 4 MB/s. */
  private static final int READ = 16 * 1024;

  private static final long READ_PAUSE_MS = 4;

  private static final int SOCKET_BUFFER = 64 * 1024;

  final Vertx vertx;
  final Context reading;
  final Context writing;
  private final Context sourcing;
  private final AtomicLong sent = new AtomicLong();
  private final AtomicBoolean stopped = new AtomicBoolean();
  private int sourcePort;

  SlowTlsPipe() throws Exception {
    vertx = Vertx.vertx(new VertxOptions().setEventLoopPoolSize(3));
    // Each new event loop context takes the next loop: three in a row, three loops.
    VertxInternal internal = (VertxInternal) vertx;
    sourcing = internal.createEventLoopContext();
    reading = internal.createEventLoopContext();
    writing = internal.createEventLoopContext();
    assertNotSame(loop(sourcing), loop(reading));
    assertNotSame(loop(reading), loop(writing));
    assertNotSame(loop(sourcing), loop(writing));
    sourcePort = await(onContext(sourcing, this::listenSource));
    writing.runOnContext(
        v ->
            vertx.setPeriodic(
                50,
                id -> {
                  long until = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(40);
                  while (System.nanoTime() < until && !stopped.get()) {
                    Thread.onSpinWait();
                  }
                }));
  }

  private static Object loop(Context context) {
    return ((ContextInternal) context).nettyEventLoop();
  }

  /**
   * The source: once its client sends a byte, writes 64 KiB chunks as fast as its own socket takes
   * them, with its own back-pressure, until the test ends.
   */
  private Future<Integer> listenSource() {
    Buffer chunk = Buffer.buffer(new byte[64 * 1024]);
    return vertx
        .createNetServer(new NetServerOptions().setSendBufferSize(SOCKET_BUFFER))
        .connectHandler(
            socket ->
                socket.handler(
                    go -> {
                      socket.handler(null);
                      flood(socket, chunk);
                    }))
        .listen(0, "127.0.0.1")
        .map(server -> server.actualPort());
  }

  private void flood(NetSocket socket, Buffer chunk) {
    while (!stopped.get() && !socket.writeQueueFull()) {
      socket.write(chunk).onSuccess(v -> sent.addAndGet(chunk.length()));
    }
    if (!stopped.get()) {
      socket.drainHandler(v -> flood(socket, chunk));
    }
  }

  /** A plain connection to the source, made on the reading loop; it starts the flood. */
  void connectSource(BiConsumer<NetSocket, Runnable> wire) {
    reading.runOnContext(
        v ->
            vertx
                .createNetClient(new NetClientOptions().setReceiveBufferSize(SOCKET_BUFFER))
                .connect(sourcePort, "127.0.0.1")
                .onSuccess(socket -> wire.accept(socket, () -> socket.write("go"))));
  }

  /** A TLS websocket server on the writing loop; each upgraded socket goes to {@code onSocket}. */
  int listenWebSocket(Consumer<ServerWebSocket> onSocket) throws Exception {
    PfxOptions key = selfSigned();
    return await(
        onContext(
            writing,
            () ->
                vertx
                    .createHttpServer(
                        new HttpServerOptions()
                            .setSsl(true)
                            .setKeyCertOptions(key)
                            .setSendBufferSize(SOCKET_BUFFER))
                    .requestHandler(request -> request.toWebSocket().onSuccess(onSocket::accept))
                    .listen(0, "127.0.0.1")
                    .map(server -> server.actualPort())));
  }

  /** The outcome of one slow read: bytes read, and the most the pipe held at any point. */
  record Read(long received, long maxHeld) {}

  /**
   * Connects over TLS, upgrades to a websocket when asked, and reads slowly for {@code duration}.
   * Frame headers count as received, which only makes the held figure smaller than the truth by a
   * few bytes per frame.
   */
  Read readSlowly(int port, boolean websocket, Duration duration) throws Exception {
    SSLContext tls = SSLContext.getInstance("TLS");
    tls.init(null, new TrustManager[] {new TrustAll()}, new SecureRandom());
    try (SSLSocket socket = (SSLSocket) tls.getSocketFactory().createSocket()) {
      socket.setReceiveBufferSize(SOCKET_BUFFER);
      socket.connect(new InetSocketAddress("127.0.0.1", port), 5_000);
      socket.setSoTimeout(5_000);
      InputStream in = socket.getInputStream();
      OutputStream out = socket.getOutputStream();
      if (websocket) {
        out.write(
            ("GET /stream HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n"
                    + "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                    + "Sec-WebSocket-Version: 13\r\n\r\n")
                .getBytes(StandardCharsets.US_ASCII));
        out.flush();
        String head = head(in);
        assertEquals("HTTP/1.1 101", head.substring(0, 12), head);
      } else {
        socket.startHandshake();
      }
      byte[] buffer = new byte[READ];
      long received = 0;
      long maxHeld = 0;
      long deadline = System.nanoTime() + duration.toNanos();
      while (System.nanoTime() < deadline) {
        int n = in.read(buffer);
        if (n < 0) {
          break;
        }
        received += n;
        maxHeld = Math.max(maxHeld, sent.get() - received);
        Thread.sleep(READ_PAUSE_MS);
      }
      return new Read(received, maxHeld);
    }
  }

  private static String head(InputStream in) throws Exception {
    StringBuilder head = new StringBuilder();
    while (!head.toString().endsWith("\r\n\r\n")) {
      int c = in.read();
      if (c < 0) {
        break;
      }
      head.append((char) c);
    }
    return head.toString();
  }

  private <T> Future<T> onContext(Context context, Supplier<Future<T>> body) {
    Promise<T> promise = Promise.promise();
    context.runOnContext(v -> body.get().onComplete(promise));
    return promise.future();
  }

  private static <T> T await(Future<T> future) throws Exception {
    return future.toCompletionStage().toCompletableFuture().get(10, TimeUnit.SECONDS);
  }

  @Override
  public void close() throws Exception {
    stopped.set(true);
    vertx.close().toCompletionStage().toCompletableFuture().get(30, TimeUnit.SECONDS);
  }

  /** A throwaway key and certificate from the JDK's own keytool: no extra library. */
  private static PfxOptions selfSigned() throws Exception {
    Path store = Files.createTempFile("slow-tls-pipe", ".p12");
    Files.delete(store);
    store.toFile().deleteOnExit();
    Process keytool =
        new ProcessBuilder(
                Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
                "-genkeypair",
                "-alias",
                "server",
                "-keyalg",
                "EC",
                "-groupname",
                "secp256r1",
                "-dname",
                "CN=localhost",
                "-validity",
                "2",
                "-storetype",
                "PKCS12",
                "-keystore",
                store.toString(),
                "-storepass",
                "changeit",
                "-keypass",
                "changeit")
            .redirectErrorStream(true)
            .start();
    String said = new String(keytool.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    assertEquals(0, keytool.waitFor(), "keytool: " + said);
    return new PfxOptions().setPath(store.toString()).setPassword("changeit");
  }

  private static final class TrustAll implements X509TrustManager {
    @Override
    public void checkClientTrusted(X509Certificate[] chain, String authType) {}

    @Override
    public void checkServerTrusted(X509Certificate[] chain, String authType) {}

    @Override
    public X509Certificate[] getAcceptedIssuers() {
      return new X509Certificate[0];
    }
  }
}
