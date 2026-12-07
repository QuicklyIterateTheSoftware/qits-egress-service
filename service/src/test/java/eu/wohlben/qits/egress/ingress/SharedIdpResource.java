package eu.wohlben.qits.egress.ingress;

import eu.wohlben.qits.egress.testdb.SuiteIdp;
import eu.wohlben.qits.servicemock.idp.MockIdp;
import io.quarkus.test.common.QuarkusTestResourceLifecycleManager;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

/**
 * {@link DirectIngressResource} with ONE idp for the gate and the service: the gate dials the
 * suites' idp ({@link SuiteIdp}), whose keys and issuer are {@code MockIdp.ensureStarted()}'s, the
 * same idp the forward API's own caller check reads. So the token the gate accepts is the token the
 * forward API judges, as live, where both ask qits-idp.
 */
public class SharedIdpResource implements QuarkusTestResourceLifecycleManager {

  @Override
  public Map<String, String> start() {
    TlsFiles files;
    try {
      files = new TlsFiles(Files.createDirectories(Path.of("target", "shared-idp-tls")));
      files.write(1);
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
    return Map.of(
        "QITS_TLS_CERT_FILE", files.cert.toString(),
        "QITS_TLS_KEY_FILE", files.key.toString(),
        "QITS_SERVED_HOSTS", DirectIngressProfile.HOST,
        "QITS_DOMAIN", DirectIngressProfile.DOMAIN,
        "QITS_RESOURCE_IDP_CLIENT_ID", "dev-qits-egress",
        "QITS_RESOURCE_IDP_CLIENT_SECRET", "egress-secret",
        "qits.ingress.idp.url", SuiteIdp.ensureStarted(),
        "qits.ingress.idp.issuer", MockIdp.ensureStarted().issuer());
  }

  @Override
  public void stop() {}
}
