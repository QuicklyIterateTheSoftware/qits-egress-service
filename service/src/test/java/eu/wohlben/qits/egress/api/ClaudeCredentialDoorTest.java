package eu.wohlben.qits.egress.api;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.ObjectMapper;
import eu.wohlben.qits.egress.claude.ClaudeCredentials;
import eu.wohlben.qits.egress.contracts.ProviderStates;
import eu.wohlben.qits.egress.store.ClaudeCredentialStore;
import eu.wohlben.qits.egress.support.ContractCallers;
import eu.wohlben.qits.egress.testdb.SuiteIdp;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.Response;
import jakarta.inject.Inject;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * {@code PUT|GET /egress/api/claude-credential} (qits-2664): only the runner writes; adopt stores
 * only when nothing usable is held (a dead login is replaced), replace always; a placeholder is no login; a spent login is refreshed
 * before it is stored, and one that cannot be refreshed is not stored at all; the status names every
 * fact but a token — and no body any door writes carries either held token.
 */
@QuarkusTest
class ClaudeCredentialDoorTest {

  static final String PATH = "/egress/api/claude-credential";

  static final String ACCESS = "sk-ant-oat01-door-access-4b1c";

  static final String REFRESH = "sk-ant-ort01-door-refresh-9e2a";

  /** A comfortable expiry: 2030-01-01T00:00:00Z, never refreshed at the door. */
  static final long COMFORTABLE = 1893456000000L;

  @Inject ClaudeCredentialStore store;

  @Inject ClaudeCredentials credentials;

  @Inject ObjectMapper json;

  /** Every body a door answered in this test, swept for the tokens at the end. */
  private final List<String> bodies = new ArrayList<>();

  @BeforeEach
  void empty() {
    SuiteIdp.claudeTokenAnswer(200);
    store.clear();
    credentials.reload();
    ProviderStates.grantRunner();
  }

  @AfterEach
  void noTokenInAnyBody() {
    for (String body : bodies) {
      assertFalse(body.contains(ACCESS), "a door body carries the access token: " + body);
      assertFalse(body.contains(REFRESH), "a door body carries the refresh token: " + body);
      assertFalse(body.contains("door-access"), body);
      assertFalse(body.contains("door-refresh"), body);
      assertFalse(body.contains(SuiteIdp.CLAUDE_ROTATED_ACCESS), body);
      assertFalse(body.contains(SuiteIdp.CLAUDE_ROTATED_REFRESH), body);
    }
    SuiteIdp.claudeTokenAnswer(200);
    store.clear();
    credentials.reload();
  }

  private String login(String access, String refresh) throws Exception {
    return login(access, refresh, COMFORTABLE);
  }

  private String login(String access, String refresh, Long expiresAt) throws Exception {
    return json.writeValueAsString(
        new ClaudeCredentialWire.ClaudeAiOauth(
            access,
            refresh,
            expiresAt,
            null,
            List.of("user:inference", "user:profile"),
            "max",
            "tier-x"));
  }

  private Response put(String authorization, String mode, String body) {
    var request = given().contentType("application/json").body(body);
    if (authorization != null) {
      request = request.header("Authorization", authorization);
    }
    Response response =
        mode == null ? request.when().put(PATH) : request.when().put(PATH + "?mode=" + mode);
    bodies.add(response.asString());
    return response;
  }

  private Response get(String authorization) {
    var request = given();
    if (authorization != null) {
      request = request.header("Authorization", authorization);
    }
    Response response = request.when().get(PATH);
    bodies.add(response.asString());
    return response;
  }

  // --- who may write ----------------------------------------------------------------------------

  @Test
  void anAnonymousCallerIsUnauthenticated() throws Exception {
    put(null, "adopt", login(ACCESS, REFRESH)).then().statusCode(401);
    get(null).then().statusCode(401);
  }

  @Test
  void onlyTheRunnerWrites() throws Exception {
    for (String role : List.of("qits:agent", "qits:system", "qits:admin", "qits:desk-admin")) {
      put(ContractCallers.caller("someone", role), "replace", login(ACCESS, REFRESH))
          .then()
          .statusCode(403);
    }
    assertFalse(store.held().isPresent(), "nothing was stored");
  }

  // --- adopt and replace ------------------------------------------------------------------------

  @Test
  void adoptStoresWhenNothingIsHeldAndConflictsAfter() throws Exception {
    put(ProviderStates.RUNNER_BEARER, "adopt", login(ACCESS, REFRESH)).then().statusCode(204);
    ClaudeCredentialStore.Credential held = store.held().orElseThrow();
    assertEquals(ACCESS, held.accessToken());
    assertEquals(REFRESH, held.refreshToken());
    assertEquals(Instant.ofEpochMilli(COMFORTABLE), held.expiresAt());
    assertEquals("user:inference user:profile", held.scopes());
    assertEquals("hand-over " + ProviderStates.RUNNER, held.source());
    assertEquals(ACCESS, credentials.current().accessToken(), "this replica swaps it in at once");

    put(ProviderStates.RUNNER_BEARER, "adopt", login("sk-other-access", "sk-other-refresh"))
        .then()
        .statusCode(409)
        .body("held", equalTo(true));
    assertEquals(ACCESS, store.held().orElseThrow().accessToken(), "the first adoption stays");
  }

  @Test
  void replaceAlwaysStores() throws Exception {
    put(ProviderStates.RUNNER_BEARER, "adopt", login("sk-first-access", "sk-first-refresh"))
        .then()
        .statusCode(204);
    put(ProviderStates.RUNNER_BEARER, "replace", login(ACCESS, REFRESH)).then().statusCode(204);
    ClaudeCredentialStore.Credential held = store.held().orElseThrow();
    assertEquals(ACCESS, held.accessToken());
    assertEquals("sign-in " + ProviderStates.RUNNER, held.source());
    assertNull(held.lastRefreshError());
    assertEquals(REFRESH, credentials.current().refreshToken());
  }

  @Test
  void aPlaceholderOrAnIncompleteLoginIsRefused() throws Exception {
    put(ProviderStates.RUNNER_BEARER, "adopt", login(ClaudeCredentials.PLACEHOLDER, REFRESH))
        .then()
        .statusCode(400)
        .body("error", equalTo("the placeholder is not a login"));
    put(ProviderStates.RUNNER_BEARER, "replace", login(ACCESS, ClaudeCredentials.PLACEHOLDER))
        .then()
        .statusCode(400);
    put(ProviderStates.RUNNER_BEARER, "replace", login(ACCESS, null)).then().statusCode(400);
    put(ProviderStates.RUNNER_BEARER, "replace", "{\"accessToken\":\"" + ACCESS + "\"}")
        .then()
        .statusCode(400);
    put(ProviderStates.RUNNER_BEARER, null, login(ACCESS, REFRESH)).then().statusCode(400);
    put(ProviderStates.RUNNER_BEARER, "steal", login(ACCESS, REFRESH)).then().statusCode(400);
    assertFalse(store.held().isPresent());
  }

  // --- the status -------------------------------------------------------------------------------

  @Test
  void theStatusIsReadByAgentsServicesAdminsAndTheRunner() throws Exception {
    get(ContractCallers.caller("agent", "qits:agent"))
        .then()
        .statusCode(200)
        .body("held", equalTo(false))
        .body("usable", equalTo(false))
        .body("expiresAt", nullValue());
    put(ProviderStates.RUNNER_BEARER, "adopt", login(ACCESS, REFRESH)).then().statusCode(204);
    for (String role : List.of("qits:agent", "qits:system", "qits:admin", "qits:target-runner")) {
      get(ContractCallers.caller("reader", role))
          .then()
          .statusCode(200)
          .body("held", equalTo(true))
          .body("usable", equalTo(true))
          .body("expiresAt", equalTo("2030-01-01T00:00:00Z"))
          .body("scopes", equalTo(List.of("user:inference", "user:profile")))
          .body("subscriptionType", equalTo("max"))
          .body("rateLimitTier", equalTo("tier-x"))
          .body("source", equalTo("hand-over " + ProviderStates.RUNNER))
          .body("lastRefreshError", nullValue());
    }
    get(ContractCallers.caller("desk", "qits:desk-admin")).then().statusCode(403);
  }

  // --- a spent login is refreshed before it is stored (qits-2664) -------------------------------

  private static long ago(Duration duration) {
    return Instant.now().minus(duration).toEpochMilli();
  }

  @Test
  void anExpiredHandOverIsRefreshedAndTheRotatedPairStored() throws Exception {
    int calls = SuiteIdp.claudeTokenCalls();
    put(ProviderStates.RUNNER_BEARER, "adopt", login(ACCESS, REFRESH, ago(Duration.ofDays(30))))
        .then()
        .statusCode(204);
    assertEquals(calls + 1, SuiteIdp.claudeTokenCalls(), "refreshed once, first");
    assertEquals(REFRESH, SuiteIdp.claudeTokenLastRefresh(), "with the handed-over refresh token");
    ClaudeCredentialStore.Credential held = store.held().orElseThrow();
    assertEquals(SuiteIdp.CLAUDE_ROTATED_ACCESS, held.accessToken(), "never the stale token");
    assertEquals(SuiteIdp.CLAUDE_ROTATED_REFRESH, held.refreshToken(), "the rotated one");
    assertTrue(
        held.expiresAt().isAfter(Instant.now().plus(Duration.ofHours(7))), "now + expires_in");
    assertEquals(SuiteIdp.CLAUDE_ROTATED_SCOPES, held.scopes());
    assertEquals("hand-over " + ProviderStates.RUNNER, held.source());
    assertNull(held.lastRefreshError());
    assertEquals(SuiteIdp.CLAUDE_ROTATED_ACCESS, credentials.current().accessToken());
    assertTrue(credentials.usable());
  }

  @Test
  void aLoginWithinTheMarginOrWithoutAnExpiryIsRefreshedToo() throws Exception {
    int calls = SuiteIdp.claudeTokenCalls();
    put(
            ProviderStates.RUNNER_BEARER,
            "replace",
            login(ACCESS, REFRESH, Instant.now().plus(Duration.ofMinutes(10)).toEpochMilli()))
        .then()
        .statusCode(204);
    assertEquals(SuiteIdp.CLAUDE_ROTATED_ACCESS, store.held().orElseThrow().accessToken());
    put(ProviderStates.RUNNER_BEARER, "replace", login(ACCESS, REFRESH, null))
        .then()
        .statusCode(204);
    assertEquals(SuiteIdp.CLAUDE_ROTATED_ACCESS, store.held().orElseThrow().accessToken());
    assertEquals(calls + 2, SuiteIdp.claudeTokenCalls());
  }

  @Test
  void anExpiredHandOverThatCannotBeRefreshedIsNotStored() throws Exception {
    SuiteIdp.claudeTokenAnswer(400);
    put(ProviderStates.RUNNER_BEARER, "adopt", login(ACCESS, REFRESH, ago(Duration.ofDays(30))))
        .then()
        .statusCode(422)
        .body("error", equalTo("login cannot be refreshed"))
        .body("status", equalTo(400));
    assertFalse(store.held().isPresent(), "nothing stored");
    assertNull(credentials.current());
    get(ContractCallers.caller("agent", "qits:agent")).then().body("held", equalTo(false));
  }

  @Test
  void aComfortableLoginIsStoredWithoutACall() throws Exception {
    int calls = SuiteIdp.claudeTokenCalls();
    put(ProviderStates.RUNNER_BEARER, "adopt", login(ACCESS, REFRESH)).then().statusCode(204);
    assertEquals(calls, SuiteIdp.claudeTokenCalls(), "no refresh call");
    assertEquals(ACCESS, store.held().orElseThrow().accessToken());
  }

  @Test
  void adoptWhileHeldConflictsBeforeAnyRefresh() throws Exception {
    put(ProviderStates.RUNNER_BEARER, "adopt", login(ACCESS, REFRESH)).then().statusCode(204);
    int calls = SuiteIdp.claudeTokenCalls();
    put(
            ProviderStates.RUNNER_BEARER,
            "adopt",
            login("sk-other-access", "sk-other-refresh", ago(Duration.ofDays(30))))
        .then()
        .statusCode(409)
        .body("held", equalTo(true));
    assertEquals(calls, SuiteIdp.claudeTokenCalls(), "no refresh for a login not stored");
    assertEquals(ACCESS, store.held().orElseThrow().accessToken());
  }

  @Test
  void anExpiredReplaceThatCannotBeRefreshedLeavesTheHeldOneUntouched() throws Exception {
    put(ProviderStates.RUNNER_BEARER, "adopt", login(ACCESS, REFRESH)).then().statusCode(204);
    ClaudeCredentialStore.Credential before = store.held().orElseThrow();
    SuiteIdp.claudeTokenAnswer(400);
    put(
            ProviderStates.RUNNER_BEARER,
            "replace",
            login("sk-other-access", "sk-other-refresh", ago(Duration.ofHours(2))))
        .then()
        .statusCode(422)
        .body("error", equalTo("login cannot be refreshed"))
        .body("status", equalTo(400));
    ClaudeCredentialStore.Credential after = store.held().orElseThrow();
    assertEquals(ACCESS, after.accessToken());
    assertEquals(REFRESH, after.refreshToken());
    assertEquals(before.expiresAt(), after.expiresAt());
    assertEquals(before.source(), after.source());
    assertEquals(before.updatedAt(), after.updatedAt());
  }

  /** A held login expired an hour ago whose refresh failed: held, not usable. */
  private ClaudeCredentialStore.Credential holdADeadLogin() {
    store.replace(
        new ClaudeCredentialStore.Login(
            ACCESS,
            REFRESH,
            Instant.now().minus(Duration.ofHours(1)),
            null,
            "user:inference",
            "max",
            "tier-x",
            "hand-over t"));
    SuiteIdp.claudeTokenAnswer(400);
    credentials.reload();
    credentials.refreshIfDue();
    assertFalse(credentials.usable(), "held, but dead");
    return store.held().orElseThrow();
  }

  @Test
  void adoptReplacesAHeldLoginThatCannotBeUsed() throws Exception {
    holdADeadLogin();
    SuiteIdp.claudeTokenAnswer(200);
    int calls = SuiteIdp.claudeTokenCalls();
    put(ProviderStates.RUNNER_BEARER, "adopt", login("sk-live-access", "sk-live-refresh"))
        .then()
        .statusCode(204);
    assertEquals(calls, SuiteIdp.claudeTokenCalls(), "a comfortable hand-over, no call");
    ClaudeCredentialStore.Credential held = store.held().orElseThrow();
    assertEquals("sk-live-access", held.accessToken());
    assertEquals("sk-live-refresh", held.refreshToken());
    assertEquals("hand-over " + ProviderStates.RUNNER, held.source());
    assertNull(held.lastRefreshError());
    assertTrue(credentials.usable());
    get(ContractCallers.caller("agent", "qits:agent"))
        .then()
        .statusCode(200)
        .body("held", equalTo(true))
        .body("usable", equalTo(true));
  }

  @Test
  void anExpiredAdoptOverADeadLoginThatCannotBeRefreshedLeavesItUntouched() throws Exception {
    ClaudeCredentialStore.Credential before = holdADeadLogin();
    put(
            ProviderStates.RUNNER_BEARER,
            "adopt",
            login("sk-other-access", "sk-other-refresh", ago(Duration.ofDays(30))))
        .then()
        .statusCode(422)
        .body("error", equalTo("login cannot be refreshed"))
        .body("status", equalTo(400));
    assertEquals("sk-other-refresh", SuiteIdp.claudeTokenLastRefresh(), "the hand-over was tried");
    ClaudeCredentialStore.Credential after = store.held().orElseThrow();
    assertEquals(ACCESS, after.accessToken());
    assertEquals(REFRESH, after.refreshToken());
    assertEquals(before.expiresAt(), after.expiresAt());
    assertEquals(before.updatedAt(), after.updatedAt());
    assertEquals(before.lastRefreshError(), after.lastRefreshError());
    assertFalse(credentials.usable());
  }

  // --- usable ------------------------------------------------------------------------------------

  @Test
  void aHeldLoginExpiredWhoseRefreshFailedIsHeldButNotUsable() throws Exception {
    store.replace(
        new ClaudeCredentialStore.Login(
            ACCESS,
            REFRESH,
            Instant.now().minus(Duration.ofHours(1)),
            null,
            "user:inference",
            "max",
            "tier-x",
            "hand-over t"));
    credentials.reload();
    assertTrue(credentials.usable(), "expired, but no refresh tried yet");
    SuiteIdp.claudeTokenAnswer(400);
    credentials.refreshIfDue();
    assertFalse(credentials.usable(), "expired and the refresh failed");
    get(ContractCallers.caller("agent", "qits:agent"))
        .then()
        .statusCode(200)
        .body("held", equalTo(true))
        .body("usable", equalTo(false))
        .body("lastRefreshError", equalTo("the token endpoint answered 400"));

    // A successful refresh makes it usable again.
    SuiteIdp.claudeTokenAnswer(200);
    credentials.refreshIfDue();
    assertTrue(credentials.usable());
    get(ContractCallers.caller("agent", "qits:agent")).then().body("usable", equalTo(true));

    // And so does a replace.
    SuiteIdp.claudeTokenAnswer(400);
    store.replace(
        new ClaudeCredentialStore.Login(
            ACCESS,
            REFRESH,
            Instant.now().minus(Duration.ofHours(1)),
            null,
            "user:inference",
            "max",
            "tier-x",
            "hand-over t"));
    credentials.refreshIfDue();
    assertFalse(credentials.usable());
    SuiteIdp.claudeTokenAnswer(200);
    put(ProviderStates.RUNNER_BEARER, "replace", login(ACCESS, REFRESH)).then().statusCode(204);
    assertTrue(credentials.usable());
    get(ContractCallers.caller("agent", "qits:agent")).then().body("usable", equalTo(true));
  }
}
