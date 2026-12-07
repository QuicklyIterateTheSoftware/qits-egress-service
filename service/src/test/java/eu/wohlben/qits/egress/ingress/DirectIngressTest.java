package eu.wohlben.qits.egress.ingress;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.anyOf;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import eu.wohlben.qits.egress.api.Roles;
import eu.wohlben.qits.egress.proxy.EgressProxy;
import eu.wohlben.qits.egress.support.ContractCallers;
import eu.wohlben.qits.servicemock.idp.MockIdp;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.vertx.core.Vertx;
import io.vertx.core.http.HttpClient;
import io.vertx.core.http.HttpClientOptions;
import io.vertx.core.http.HttpMethod;
import io.vertx.core.http.RequestOptions;
import io.vertx.core.net.SocketAddress;
import jakarta.inject.Inject;
import java.math.BigInteger;
import java.net.URI;
import java.net.URL;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * qits-egress with {@code tls: wildcard} (qits-3260): the management listener serves TLS on 443 from
 * the handed-over certificate, follows a renewal without a restart, and does what the edge did in
 * front of it. Every request needs a platform credential except health, on the TLS port and on the
 * plain port alike. The proxy listener keeps its own caller check and never sees the gate.
 */
@QuarkusTest
@TestProfile(DirectIngressProfile.class)
class DirectIngressTest {

  private static final String HOST = DirectIngressProfile.HOST;

  private static final String API = "/egress/api/grant-table";

  MockIdp idp;

  TlsFiles files;

  @Inject Vertx vertx;

  @Inject EgressProxy proxy;

  @TestHTTPResource(value = "/", tls = true)
  URL tls;

  @TestHTTPResource("/")
  URL plain;

  record Answer(int status, List<String> challenges, BigInteger serial) {}

  @BeforeEach
  void freshIdp() {
    idp.reset();
  }

  @Test
  void anAnonymousCallIsRefusedByTheGateOnBothPorts() throws Exception {
    for (boolean ssl : new boolean[] {true, false}) {
      for (String path : List.of(API, "/egress/api/claude-credential", "/egress/api/forward")) {
        Answer answer = get(ssl ? tls : plain, ssl, path, null);
        assertEquals(401, answer.status(), (ssl ? "TLS " : "plain ") + path);
        // The gate's challenge, as the edge sent it: Bearer, then Basic. The service's own
        // refusals (the forward's `Bearer realm="qits-egress"`) never offer Basic.
        String authority = HOST + ":" + (ssl ? tls : plain).getPort();
        assertEquals(
            List.of("Bearer realm=\"" + authority + "\"", "Basic realm=\"" + authority + "\""),
            answer.challenges(),
            (ssl ? "TLS " : "plain ") + path);
      }
    }
  }

  @Test
  void healthStaysOpenForTheDeployersProbe() {
    // The deployer probes http://localhost:8080/egress/q/health/ready with no credential.
    given().get("/egress/q/health/live").then().statusCode(200);
    given().get("/egress/q/health/ready").then().statusCode(anyOf(is(200), is(503)));
    given().get("/egress/q/metrics").then().statusCode(401);
  }

  @Test
  void aPlatformBearerReachesTheApi() {
    String jwt = idp.token().subject("dev-qits-deployments").audience("qits-platform").mint();
    Set<String> groups = Set.of("clients/dev-qits-deployments", Roles.SYSTEM);
    ContractCallers.bearer("Bearer " + jwt, "dev-qits-deployments", groups, groups);
    // Past the gate, the API answers: the held table, or 404 when none is held yet.
    given()
        .header("Authorization", "Bearer " + jwt)
        .get(API)
        .then()
        .statusCode(anyOf(is(200), is(404)));
    given()
        .header("Authorization", "Bearer " + idp.token().audience("dev-qits-ci").mint())
        .get(API)
        .then()
        .statusCode(401);
  }

  @Test
  void aCommissionedTokenIsIntrospectedByTheGate() {
    String jwt = idp.token().subject("tok-agent").audience("qits-platform").groups("qits:agent").mint();
    idp.service()
        .stub("POST", "/idp/api/tokens/introspect", Map.of("accessToken", jwt, "expiresIn", 300));
    ContractCallers.bearer("Bearer " + jwt, "tok-agent", Set.of(Roles.AGENT), Set.of(Roles.AGENT));
    given()
        .header("Authorization", basic("token:qits_tok_from-a-workspace"))
        .get(API)
        .then()
        .statusCode(anyOf(is(200), is(404)));
  }

  @Test
  void theLandingPagesPreflightIsAnswered() {
    given()
        .header("Origin", "https://qits." + DirectIngressProfile.DOMAIN)
        .header("Access-Control-Request-Method", "GET")
        .header("Access-Control-Request-Headers", "authorization")
        .options(API)
        .then()
        .statusCode(204)
        .header(
            "Access-Control-Allow-Origin", equalTo("https://qits." + DirectIngressProfile.DOMAIN))
        .header("Access-Control-Allow-Headers", containsString("authorization"));
  }

  @Test
  void aTlsRequestForAnotherNameIs421() throws Exception {
    assertEquals(200, get(tls, true, "/egress/q/health/live", null).status());
    assertEquals(421, get(tls, true, "/egress/q/health/live", "registry.qits.example.test").status());
    assertEquals(
        200, get(plain, false, "/egress/q/health/live", "registry.qits.example.test").status());
  }

  @Test
  void aRenewedCertificateIsServedWithoutARestart() throws Exception {
    BigInteger before = get(tls, true, "/egress/q/health/live", null).serial();
    BigInteger next = files.write(before.longValue() + 100);
    long deadline = System.currentTimeMillis() + 15_000;
    BigInteger served = before;
    while (System.currentTimeMillis() < deadline && !next.equals(served)) {
      Thread.sleep(250);
      served = get(tls, true, "/egress/q/health/live", null).serial();
    }
    assertEquals(next, served);
  }

  @Test
  void theProxyListenerKeepsItsOwnCallerCheck() throws Exception {
    // Not the gate's challenge: the proxy listener is a server of its own, untouched.
    HttpResponse<String> answer =
        java.net.http.HttpClient.newHttpClient()
            .send(
                HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + proxy.port() + "/suite/v1"))
                    .GET()
                    .build(),
                HttpResponse.BodyHandlers.ofString());
    assertEquals(401, answer.statusCode());
    assertEquals(
        List.of("Bearer realm=\"qits-egress\""), answer.headers().allValues("WWW-Authenticate"));
    assertTrue(answer.body().contains("error"), answer.body());
  }

  private Answer get(URL base, boolean ssl, String path, String host) throws Exception {
    HttpClient client =
        vertx.createHttpClient(
            new HttpClientOptions()
                .setSsl(ssl)
                .setTrustAll(true)
                .setVerifyHost(false)
                .setKeepAlive(false));
    try {
      RequestOptions options =
          new RequestOptions()
              .setMethod(HttpMethod.GET)
              .setServer(SocketAddress.inetSocketAddress(base.getPort(), base.getHost()))
              .setHost(host == null ? HOST : host)
              .setPort(base.getPort())
              .setURI(path);
      return client
          .request(options)
          .compose(
              request ->
                  request
                      .send()
                      .map(
                          response -> {
                            BigInteger serial = null;
                            if (ssl) {
                              try {
                                serial =
                                    ((X509Certificate)
                                            request.connection().peerCertificates().get(0))
                                        .getSerialNumber();
                              } catch (Exception e) {
                                throw new IllegalStateException(e);
                              }
                            }
                            return new Answer(
                                response.statusCode(),
                                response.headers().getAll("WWW-Authenticate"),
                                serial);
                          }))
          .toCompletionStage()
          .toCompletableFuture()
          .get(10, TimeUnit.SECONDS);
    } finally {
      client.close();
    }
  }

  private static String basic(String pair) {
    return "Basic " + Base64.getEncoder().encodeToString(pair.getBytes(StandardCharsets.UTF_8));
  }
}
