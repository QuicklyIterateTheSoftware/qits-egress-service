package eu.wohlben.qits.egress.proxy;

import static eu.wohlben.qits.egress.proxy.ProxyWire.agentToken;
import static eu.wohlben.qits.egress.proxy.ProxyWire.applicationToken;
import static eu.wohlben.qits.egress.proxy.ProxyWire.basic;
import static eu.wohlben.qits.egress.proxy.ProxyWire.projectToken;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import com.fasterxml.jackson.databind.ObjectMapper;
import eu.wohlben.qits.egress.api.GrantTableWire;
import eu.wohlben.qits.egress.grants.GrantIndex;
import eu.wohlben.qits.egress.ingress.SharedIdpProfile;
import eu.wohlben.qits.egress.store.GrantTableStore;
import eu.wohlben.qits.egress.testdb.SuiteIdp;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.vertx.core.Vertx;
import io.vertx.core.buffer.Buffer;
import io.vertx.core.http.UpgradeRejectedException;
import io.vertx.core.http.WebSocket;
import io.vertx.core.http.WebSocketClient;
import io.vertx.core.http.WebSocketClientOptions;
import io.vertx.core.http.WebSocketConnectOptions;
import io.vertx.core.net.NetServer;
import io.vertx.core.net.SocketAddress;
import jakarta.inject.Inject;
import java.io.ByteArrayOutputStream;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * <b>The forward through the ingress gate</b> (qits-3260): with {@code tls: wildcard} the gate
 * checks every request to the management listener before {@link ForwardDoor} sees it, on 8080 and
 * on 443. An upgrade with each credential a real caller sends must pass the gate, be accepted by the
 * forward API's own caller check and carry bytes both ways.
 *
 * <p>The gate and the forward API ask ONE idp ({@link SharedIdpProfile}): the gate's verdict on a
 * token is never tested against keys the service does not know, and a {@code qits_tok_} the gate
 * introspects arrives at the forward API as the JWT idp gave for it, as live.
 *
 * <p>The caller is {@code qits egress forward} (platform-access CLI, {@code EgressForward}): one
 * WebSocket per connection with {@code Authorization: Bearer <QITS_TOKEN or session>}, binary frames.
 * Today it dials the edge's name, and the edge hands on {@code Bearer <JWT>}; the other forms are
 * what reaches the service once callers dial it directly.
 */
@QuarkusTest
@TestProfile(SharedIdpProfile.class)
class ForwardThroughGateTest {

  static Vertx clientVertx;

  static NetServer echo;

  static io.vertx.core.http.HttpServer upstream;

  /** The X-Api-Key the granted route adds, as the upstream received it. */
  static final java.util.concurrent.BlockingQueue<String> KEYS =
      new java.util.concurrent.LinkedBlockingQueue<>();

  @TestHTTPResource(value = "/", tls = true)
  URL tls;

  @TestHTTPResource("/")
  URL plain;

  @Inject GrantTableStore store;

  @Inject GrantIndex index;

  @Inject ObjectMapper json;

  ProxyWire.Audit audit;

  @BeforeAll
  static void startTheEcho() throws Exception {
    clientVertx = Vertx.vertx();
    echo =
        clientVertx
            .createNetServer()
            .connectHandler(socket -> socket.handler(socket::write))
            .listen(0, "127.0.0.1")
            .toCompletionStage()
            .toCompletableFuture()
            .get(10, TimeUnit.SECONDS);
    upstream =
        clientVertx
            .createHttpServer()
            .requestHandler(
                request -> {
                  String key = request.getHeader("X-Api-Key");
                  KEYS.add(key == null ? "" : key);
                  request.response().putHeader("Content-Type", "text/plain").end("upstream answered");
                })
            .listen(0, "127.0.0.1")
            .toCompletionStage()
            .toCompletableFuture()
            .get(10, TimeUnit.SECONDS);
    PassthroughTest.names();
  }

  @AfterAll
  static void stopTheEcho() throws Exception {
    clientVertx.close().toCompletionStage().toCompletableFuture().get(10, TimeUnit.SECONDS);
  }

  @BeforeEach
  void listen() throws Exception {
    // A held table with one route of qits-edge's: the proxy serves nothing before it holds one,
    // and an application reaches only what it was granted.
    GrantTableWire.GrantTable table =
        new GrantTableWire.GrantTable(
            System.currentTimeMillis(),
            List.of(
                new GrantTableWire.Route(
                    "qits-edge",
                    "dev",
                    "2026.1201.101010",
                    "suite",
                    "http://127.0.0.1:" + upstream.actualPort() + "/base",
                    "SUITE_UPSTREAM",
                    "header:X-Api-Key",
                    List.of("GET"))),
            List.of());
    KEYS.clear();
    store.clear();
    store.store(table.version(), json.writeValueAsString(table), "application:qits-deployments");
    index.refresh();
    SuitePassthroughNetwork.DIALS.put(
        PassthroughTest.PUBLIC_ADDRESS + ":443",
        SocketAddress.inetSocketAddress(echo.actualPort(), "127.0.0.1"));
    audit = new ProxyWire.Audit();
  }

  @AfterEach
  void quiet() {
    audit.close();
    SuiteIdp.answer(404, "{\"error\":\"not_found\"}");
  }

  // --- the credentials --------------------------------------------------------------------------

  @Test
  void theEdgesNormalisedBearerOpensAForwardOnBothPorts() throws Exception {
    // What the edge hands on today: a workspace's token, already a JWT.
    for (boolean ssl : new boolean[] {true, false}) {
      carriesBothWays(ssl, "Bearer " + projectToken(), "project:qits");
    }
  }

  @Test
  void aServicesSystemBearerOpensAForwardOnBothPorts() throws Exception {
    // A service holds no passthrough, only its granted routes: a GET on its route goes out with the
    // route's secret, and the upstream's answer comes back.
    for (boolean ssl : new boolean[] {true, false}) {
      String where = ssl ? "443" : "8080";
      Stream stream = open(ssl, "Bearer " + applicationToken());
      try {
        stream.send(
            "GET http://127.0.0.1:" + upstream.actualPort() + "/base/v1 HTTP/1.1\r\n"
                + "Host: 127.0.0.1\r\n\r\n");
        String answer = stream.await(s -> s.contains("upstream answered"), where);
        assertTrue(answer.startsWith("HTTP/1.1 200"), where + ": " + answer);
      } finally {
        stream.close();
      }
      assertEquals("suite-upstream-secret-value", KEYS.poll(5, TimeUnit.SECONDS), where);
      String line = audit.await(l -> l.contains(" path=/base/v1 "));
      assertTrue(
          line.startsWith("egress decision=ALLOW principal=application:qits-edge route=suite "),
          where + line);
      assertTrue(line.endsWith(" via=forward"), where + line);
      String upgrade = audit.await(l -> l.contains(" path=/egress/api/forward "));
      assertTrue(
          upgrade.startsWith("egress decision=ALLOW principal=application:qits-edge "),
          where + upgrade);
      audit.lines.clear();
    }
  }

  @Test
  void aCommissionedTokenIsIntrospectedByTheGateAndJudgedByTheForward() throws Exception {
    // QITS_TOKEN as an agent container holds it, sent straight to the service: the gate spends it
    // at idp, and the forward API judges the JWT idp gave for it.
    SuiteIdp.answer(200, "{\"accessToken\":\"" + agentToken() + "\",\"expiresIn\":300}");
    for (boolean ssl : new boolean[] {true, false}) {
      int before = SuiteIdp.introspections();
      String token = "qits_tok_" + UUID.randomUUID();
      carriesBothWays(ssl, "Bearer " + token, "agent:developer");
      assertEquals(before + 1, SuiteIdp.introspections(), "the gate introspected the token once");
      String asked = SuiteIdp.lastAuthorization();
      assertTrue(asked.startsWith("Basic "), "the gate asks with its own client: " + asked);

      carriesBothWays(ssl, basic("qits_tok_" + UUID.randomUUID()), "agent:developer");
    }
  }

  @Test
  void aTokenIdpRefusesNeverReachesTheForward() throws Exception {
    SuiteIdp.answer(404, "{\"error\":\"not_found\"}");
    for (boolean ssl : new boolean[] {true, false}) {
      assertEquals(401, refusedWith(ssl, "Bearer qits_tok_" + UUID.randomUUID()));
    }
    assertEquals(0, audit.lines.stream().filter(l -> l.contains(" via=forward")).count());
  }

  // --- the wire ---------------------------------------------------------------------------------

  /** One forward: CONNECT through it, then bytes out and the echo back, then the audit line. */
  private void carriesBothWays(boolean ssl, String authorization, String principal)
      throws Exception {
    String where = (ssl ? "443 " : "8080 ") + authorization.substring(0, 12);
    Stream stream = open(ssl, authorization);
    try {
      stream.send(
          "CONNECT " + PassthroughTest.PUBLIC + ":443 HTTP/1.1\r\nHost: " + PassthroughTest.PUBLIC
              + ":443\r\n\r\n");
      String head = stream.await(s -> s.contains("\r\n\r\n"), where);
      assertTrue(head.startsWith("HTTP/1.1 200"), where + ": " + head);
      int mark = head.indexOf("\r\n\r\n") + 4;
      String payload = "both ways over " + where + "\n";
      stream.send(payload);
      String all = stream.await(s -> s.length() >= mark + payload.length(), where);
      assertEquals(payload, all.substring(mark), where);
    } finally {
      stream.close();
    }
    String upgrade =
        audit.await(l -> l.contains(" path=/egress/api/forward ") && l.contains(principal));
    assertTrue(
        upgrade.startsWith("egress decision=ALLOW principal=" + principal + " "), where + upgrade);
    assertTrue(upgrade.contains(" status=101 "), where + upgrade);
    String connect =
        audit.await(l -> l.contains(" method=CONNECT ") && l.contains(principal));
    assertTrue(connect.startsWith("egress decision=ALLOW principal=" + principal + " "), connect);
    audit.lines.clear();
  }

  /** The status an upgrade is refused with. */
  private int refusedWith(boolean ssl, String authorization) throws Exception {
    try {
      open(ssl, authorization).close();
    } catch (ExecutionException refused) {
      if (refused.getCause() instanceof UpgradeRejectedException rejected) {
        return rejected.getStatus();
      }
      throw refused;
    }
    fail("the upgrade was accepted");
    return 0;
  }

  private Stream open(boolean ssl, String authorization) throws Exception {
    URL base = ssl ? tls : plain;
    WebSocketClient client =
        clientVertx.createWebSocketClient(
            new WebSocketClientOptions().setSsl(ssl).setTrustAll(true).setVerifyHost(false));
    WebSocketConnectOptions options = new WebSocketConnectOptions();
    options.setHost(base.getHost());
    options.setPort(base.getPort());
    if (ssl) {
      // The name the caller dials on 443; the gate answers 421 to any other.
      options.addHeader("Host", SharedIdpProfile.HOST + ":" + base.getPort());
    }
    options.setSsl(ssl);
    options.setURI(ForwardDoor.PATH);
    options.addHeader("Authorization", authorization);
    try {
      WebSocket socket =
          client.connect(options).toCompletionStage().toCompletableFuture().get(10, TimeUnit.SECONDS);
      return new Stream(client, socket);
    } catch (Exception e) {
      client.close();
      throw e;
    }
  }

  /** A forward's WebSocket as text: every binary frame that arrives is appended. */
  private static final class Stream {

    private final WebSocketClient client;

    private final WebSocket socket;

    private final ByteArrayOutputStream arrived = new ByteArrayOutputStream();

    Stream(WebSocketClient client, WebSocket socket) {
      this.client = client;
      this.socket = socket;
      socket.binaryMessageHandler(
          data -> {
            synchronized (arrived) {
              arrived.writeBytes(data.getBytes());
            }
          });
    }

    void send(String text) throws Exception {
      socket
          .writeBinaryMessage(Buffer.buffer(text.getBytes(StandardCharsets.ISO_8859_1)))
          .toCompletionStage()
          .toCompletableFuture()
          .get(10, TimeUnit.SECONDS);
    }

    String await(Predicate<String> done, String where) throws InterruptedException {
      long deadline = System.currentTimeMillis() + 10_000;
      while (System.currentTimeMillis() < deadline) {
        String text;
        synchronized (arrived) {
          text = arrived.toString(StandardCharsets.ISO_8859_1);
        }
        if (done.test(text)) {
          return text;
        }
        Thread.sleep(20);
      }
      synchronized (arrived) {
        fail(where + ": the forward carried only " + arrived.toString(StandardCharsets.ISO_8859_1));
      }
      return null;
    }

    void close() throws Exception {
      socket.close().toCompletionStage().toCompletableFuture().get(10, TimeUnit.SECONDS);
      client.close();
    }
  }
}
