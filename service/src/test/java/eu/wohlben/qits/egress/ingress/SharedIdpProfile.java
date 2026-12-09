package eu.wohlben.qits.egress.ingress;

import eu.wohlben.qits.certificates.client.FixedCertificatesAccess;
import io.quarkus.test.junit.QuarkusTestProfile;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** {@code tls: wildcard}, with the gate and the service asking one idp ({@link SharedIdpResource}). */
public class SharedIdpProfile implements QuarkusTestProfile {

  /** The name the deployer hands the service, the Host a caller on 443 sends. */
  public static final String HOST = DirectIngressProfile.HOST;

  /** The deployer's files chain to {@link TestCa}, as in {@link DirectIngressProfile} (qits-3258). */
  public SharedIdpProfile() {
    new DirectIngressProfile();
  }

  @Override
  public Set<Class<?>> getEnabledAlternatives() {
    return Set.of(FixedCertificatesAccess.class);
  }

  @Override
  public Map<String, String> getConfigOverrides() {
    return Map.of("qits.ingress.idp.retry-window", "1s");
  }

  @Override
  public List<TestResourceEntry> testResources() {
    return List.of(new TestResourceEntry(SharedIdpResource.class));
  }
}
