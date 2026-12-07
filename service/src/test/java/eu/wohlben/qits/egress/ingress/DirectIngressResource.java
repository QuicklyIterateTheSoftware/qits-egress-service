package eu.wohlben.qits.egress.ingress;

import eu.wohlben.qits.servicemock.idp.MockIdp;
import io.quarkus.test.common.QuarkusTestResourceLifecycleManager;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

/**
 * What the deployer hands a {@code tls: wildcard} service: a certificate pair written before the
 * service starts, the two variables that name it, the name it serves, the domain and the service's
 * own idp client ({@code resources: idp:client}). It also starts the mock idp the gate checks
 * against; there is no bypass.
 *
 * <p>Values from a test resource reach the running service only, never the build, as they do for a
 * deployed image.
 */
public class DirectIngressResource implements QuarkusTestResourceLifecycleManager {

  private MockIdp idp;

  private TlsFiles files;

  @Override
  public Map<String, String> start() {
    idp = MockIdp.start();
    try {
      files = new TlsFiles(Files.createDirectories(Path.of("target", "direct-ingress-tls")));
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
        "qits.ingress.idp.url", idp.baseUrl(),
        "qits.ingress.idp.issuer", idp.issuer());
  }

  @Override
  public void inject(TestInjector testInjector) {
    testInjector.injectIntoFields(idp, new TestInjector.MatchesType(MockIdp.class));
    testInjector.injectIntoFields(files, new TestInjector.MatchesType(TlsFiles.class));
  }

  @Override
  public void stop() {
    if (idp != null) {
      idp.close();
    }
  }
}
