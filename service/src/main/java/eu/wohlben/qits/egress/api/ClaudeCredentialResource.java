package eu.wohlben.qits.egress.api;

import eu.wohlben.qits.egress.claude.ClaudeCredentials;
import eu.wohlben.qits.egress.claude.ClaudeTokenEndpoint;
import eu.wohlben.qits.egress.store.ClaudeCredentialStore;
import io.quarkus.security.identity.SecurityIdentity;
import jakarta.annotation.security.RolesAllowed;
import jakarta.inject.Inject;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.PUT;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import org.eclipse.microprofile.openapi.annotations.Operation;
import org.eclipse.microprofile.openapi.annotations.responses.APIResponse;
import org.jboss.logging.Logger;

/**
 * {@code /egress/api/claude-credential}: the Claude subscription login this service holds for every
 * project's agents (epic qits-2525, qits-2664). The runner hands the node's login over and writes a
 * placeholder in its place; the proxy swaps the placeholder for the held access token on the Claude
 * hosts, and one replica refreshes the login before it expires.
 *
 * <ul>
 *   <li>{@code PUT ?mode=adopt|replace} — {@code qits:target-runner} only, body the {@code
 *       claudeAiOauth} object. {@code adopt} stores only when nothing usable is held: 204, or 409 {@code
 *       {"held":true}} while a usable login is held — decided before anything else, so a login
 *       that will not be stored is never refreshed. A held login that is not usable (expired, its
 *       last refresh failed) counts as nothing held: the hand-over replaces it. {@code replace} always stores (a fresh sign-in): 204. A placeholder token, a
 *       missing token, or another mode: 400.
 *   <li>A body whose {@code expiresAt} is missing, past or within {@code
 *       qits.egress.claude.refresh-margin} is <b>refreshed first</b> (the refresher's own request,
 *       qits-2664): the rotated pair and its new expiry are stored, never the stale one; a failed
 *       refresh is 422 {@code {"error":"login cannot be refreshed","status":<the token endpoint's
 *       status>}} and stores nothing — a held login stays untouched. A comfortable expiry is stored
 *       as it came, no call made.
 *   <li>{@code GET} — the status only, NEVER a token: {@code {held, usable, expiresAt,
 *       refreshExpiresAt, scopes, subscriptionType, rateLimitTier, source, updatedAt,
 *       lastRefreshAt, lastRefreshError}}, {@code held} and {@code usable} false and the rest null
 *       when none is held; {@code usable} false too while held once the access token has expired
 *       and the last refresh failed — the Claude hosts are then not intercepted.
 * </ul>
 *
 * <p>No body this door writes ever carries a token: the refusals are fixed texts.
 */
@Path("/claude-credential")
@Produces(MediaType.APPLICATION_JSON)
public class ClaudeCredentialResource {

  private static final Logger LOG = Logger.getLogger(ClaudeCredentialResource.class);

  static final String ADOPT = "adopt";

  static final String REPLACE = "replace";

  @Inject SecurityIdentity identity;

  @Inject ClaudeCredentialStore store;

  @Inject ClaudeCredentials credentials;

  @PUT
  @Consumes(MediaType.APPLICATION_JSON)
  @RolesAllowed(Roles.TARGET_RUNNER)
  @Operation(
      operationId = "putClaudeCredential",
      summary = "Hand the Claude login over (adopt) or replace it after a sign-in (the runner only)")
  @APIResponse(responseCode = "204", description = "Stored")
  @APIResponse(
      responseCode = "400",
      description = "Not adopt or replace, a token missing, or a placeholder")
  @APIResponse(responseCode = "403", description = "Not the runner")
  @APIResponse(responseCode = "409", description = "adopt, and a usable login is held already")
  @APIResponse(
      responseCode = "422",
      description =
          "The expiry missing, past or within the refresh margin, and the refresh failed: nothing"
              + " stored")
  public Response put(@QueryParam("mode") String mode, ClaudeCredentialWire.ClaudeAiOauth login) {
    if (!ADOPT.equals(mode) && !REPLACE.equals(mode)) {
      return refuse(Response.Status.BAD_REQUEST, "mode is adopt or replace");
    }
    String problem = problem(login);
    if (problem != null) {
      return refuse(Response.Status.BAD_REQUEST, problem);
    }
    String runner = identity.getPrincipal() == null ? "-" : identity.getPrincipal().getName();
    // adopt never refreshes a login it will not store: the conflict is decided first. A held login
    // that cannot be used (expired, its last refresh failed) is no reason to refuse a live one: the
    // hand-over replaces it, after the same refresh-before-store (qits-2664).
    boolean overUnusable = false;
    if (ADOPT.equals(mode)) {
      Optional<ClaudeCredentialStore.Credential> held = store.held();
      if (held.isPresent()) {
        ClaudeCredentialStore.Credential dead = held.get();
        if (ClaudeCredentials.usable(dead.expiresAt(), dead.lastRefreshError(), Instant.now())) {
          return held();
        }
        overUnusable = true;
      }
    }
    String accessToken = login.accessToken();
    String refreshToken = login.refreshToken();
    Instant expiresAt = login.expiresAt() == null ? null : Instant.ofEpochMilli(login.expiresAt());
    String scopes = login.scopes() == null ? "" : String.join(" ", login.scopes());
    if (spent(expiresAt, Instant.now(), credentials.refreshMargin())) {
      // A spent (or nearly spent) login is refreshed before it is stored: the rotated pair is what
      // is held, never the stale one, and a login that cannot be refreshed is never held at all —
      // it would turn the Claude hosts' interception on for nothing.
      ClaudeTokenEndpoint.Outcome outcome = credentials.refreshUnstored(refreshToken);
      ClaudeCredentialStore.Rotation rotation = outcome.rotation();
      if (rotation == null || !rotation.succeeded()) {
        LOG.warnf(
            "a claude credential (%s by %s) cannot be refreshed, nothing is stored: %s",
            mode, runner, rotation == null ? "no answer" : rotation.error());
        return Response.status(UNPROCESSABLE)
            .entity(
                new ClaudeCredentialWire.Unrefreshable("login cannot be refreshed", outcome.status()))
            .build();
      }
      accessToken = rotation.accessToken();
      refreshToken = rotation.refreshToken() == null ? refreshToken : rotation.refreshToken();
      expiresAt = rotation.expiresAt();
      scopes = rotation.scopes() == null ? scopes : rotation.scopes();
      LOG.infof("a claude credential (%s by %s) was refreshed before storing", mode, runner);
    }
    ClaudeCredentialStore.Login stored =
        new ClaudeCredentialStore.Login(
            accessToken,
            refreshToken,
            expiresAt,
            login.refreshTokenExpiresAt() == null
                ? null
                : Instant.ofEpochMilli(login.refreshTokenExpiresAt()),
            scopes,
            login.subscriptionType(),
            login.rateLimitTier(),
            (ADOPT.equals(mode) ? "hand-over " : "sign-in ") + runner);
    if (overUnusable) {
      LOG.infof("the held claude credential cannot be used: the hand-over by %s replaces it", runner);
      store.replace(stored);
    } else if (ADOPT.equals(mode)) {
      if (!store.adopt(stored)) {
        return held();
      }
    } else {
      store.replace(stored);
    }
    LOG.infof("the claude credential is stored (%s by %s)", mode, runner);
    // This replica swaps it in at once; the other reads it within qits.egress.claude.reread.
    credentials.reload();
    return Response.noContent().build();
  }

  /** 422: not a status {@link Response.Status} names. */
  static final int UNPROCESSABLE = 422;

  /**
   * Whether a login must be refreshed before it is stored: its expiry missing, past, or less than
   * {@code margin} away — the refresher's own due rule.
   */
  static boolean spent(Instant expiresAt, Instant now, Duration margin) {
    return expiresAt == null
        || expiresAt.toEpochMilli() <= 0
        || Duration.between(now, expiresAt).compareTo(margin) < 0;
  }

  private static Response held() {
    return Response.status(Response.Status.CONFLICT)
        .entity(new ClaudeCredentialWire.Held(true))
        .build();
  }

  @GET
  @RolesAllowed({Roles.AGENT, Roles.SYSTEM, Roles.ADMIN, Roles.TARGET_RUNNER})
  @Operation(
      operationId = "getClaudeCredential",
      summary = "Whether a Claude login is held, and its state — never a token")
  @APIResponse(responseCode = "200", description = "The status, held or not")
  public ClaudeCredentialWire.ClaudeCredentialStatus get() {
    Optional<ClaudeCredentialStore.Credential> held = store.held();
    if (held.isEmpty()) {
      return new ClaudeCredentialWire.ClaudeCredentialStatus(
          false, false, null, null, null, null, null, null, null, null, null);
    }
    ClaudeCredentialStore.Credential credential = held.get();
    return new ClaudeCredentialWire.ClaudeCredentialStatus(
        true,
        ClaudeCredentials.usable(
            credential.expiresAt(), credential.lastRefreshError(), Instant.now()),
        credential.expiresAt(),
        credential.refreshExpiresAt(),
        scopes(credential.scopes()),
        credential.subscriptionType(),
        credential.rateLimitTier(),
        credential.source(),
        credential.updatedAt(),
        credential.lastRefreshAt(),
        credential.lastRefreshError());
  }

  /** Why a body cannot be stored, as a fixed text that names no value; null when it can. */
  static String problem(ClaudeCredentialWire.ClaudeAiOauth login) {
    if (login == null) {
      return "the body is the claudeAiOauth object";
    }
    if (blank(login.accessToken()) || blank(login.refreshToken())) {
      return "accessToken and refreshToken are required";
    }
    if (ClaudeCredentials.PLACEHOLDER.equals(login.accessToken().trim())
        || ClaudeCredentials.PLACEHOLDER.equals(login.refreshToken().trim())) {
      return "the placeholder is not a login";
    }
    return null;
  }

  private static boolean blank(String value) {
    return value == null || value.isBlank();
  }

  private static List<String> scopes(String scopes) {
    return scopes == null || scopes.isBlank()
        ? List.of()
        : Arrays.stream(scopes.trim().split("\\s+")).toList();
  }

  private static Response refuse(Response.Status status, String message) {
    return Response.status(status).entity(new ClaudeCredentialWire.ErrorBody(message)).build();
  }
}
