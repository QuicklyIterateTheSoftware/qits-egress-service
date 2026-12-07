package eu.wohlben.qits.egress.ingress;

import io.quarkus.test.junit.QuarkusTestProfile;
import java.util.List;
import java.util.Map;

/** {@code tls: wildcard}, with the gate and the service asking one idp ({@link SharedIdpResource}). */
public class SharedIdpProfile implements QuarkusTestProfile {

  /** The name the deployer hands the service, the Host a caller on 443 sends. */
  public static final String HOST = DirectIngressProfile.HOST;

  @Override
  public Map<String, String> getConfigOverrides() {
    return Map.of("qits.ingress.idp.retry-window", "1s");
  }

  @Override
  public List<TestResourceEntry> testResources() {
    return List.of(new TestResourceEntry(SharedIdpResource.class));
  }
}
