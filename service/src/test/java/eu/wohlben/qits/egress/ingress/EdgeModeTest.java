package eu.wohlben.qits.egress.ingress;

import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.quarkus.test.junit.QuarkusTest;
import org.eclipse.microprofile.config.ConfigProvider;
import org.junit.jupiter.api.Test;

/**
 * Without {@code tls: wildcard} the service runs exactly as behind the edge: plain HTTP only, no
 * gate, no CORS of its own, and no TLS port. The edge still does all of that in front of it.
 */
@QuarkusTest
class EdgeModeTest {

  @Test
  void nothingOfDirectIngressIsOn() {
    var config = ConfigProvider.getConfig();
    assertFalse(config.getValue("qits.ingress.auth.enabled", Boolean.class));
    assertFalse(config.getValue("qits.ingress.docker-realm", Boolean.class));
    assertFalse(config.getValue("qits.ingress.cors.enabled", Boolean.class));
    assertTrue(config.getOptionalValue("quarkus.http.tls-configuration-name", String.class).isEmpty());
    assertTrue(config.getOptionalValue("qits.ingress.hosts", String.class).isEmpty());
    assertTrue(config.getOptionalValue("qits.ingress.anonymous-paths", String.class).isEmpty());
  }

  @Test
  void anAnonymousCallAnswersAsToday() {
    given().get("/egress/q/health/live").then().statusCode(200);
    // Refused by the service's own @RolesAllowed, not by a gate: no gate challenge.
    String challenge =
        given().get("/egress/api/grant-table").then().statusCode(401).extract().header("WWW-Authenticate");
    assertFalse(challenge != null && challenge.startsWith("Basic"), String.valueOf(challenge));
    assertEquals(null, ConfigProvider.getConfig().getOptionalValue("QITS_TLS_CERT_FILE", String.class).orElse(null));
  }
}
