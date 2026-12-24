package zm.iam.publicauth;

import lombok.extern.slf4j.Slf4j;
import org.keycloak.representations.idm.UserRepresentation;
import org.springframework.stereotype.Service;
import zm.iam.audit.AuditEvent;
import zm.iam.audit.AuditService;
import zm.iam.audit.TargetType;
import zm.iam.common.exception.BusinessException;
import zm.iam.common.exception.ErrorCode;
import zm.iam.common.exception.ResourceNotFoundException;
import zm.iam.keycloak.KeycloakAdminApi;
import zm.iam.keycloak.KeycloakApiException;
import zm.iam.publicauth.notify.AuthNotificationGateway;
import zm.iam.publicauth.dto.ChangePasswordRequest;
import zm.iam.publicauth.dto.LoginRequest;
import zm.iam.publicauth.dto.PasswordResetConfirmDto;
import zm.iam.publicauth.dto.PasswordResetRequestDto;
import zm.iam.publicauth.dto.RegisterRequest;
import zm.iam.publicauth.dto.TokenResponseDto;
import zm.iam.publicauth.dto.VerifyEmailRequest;

import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Coordinator for the public auth flows: register, verify email, login,
 * password reset (request + confirm) and change password. Delegates to
 * specialised collaborators; keeps its own logic thin.
 *
 * <p>Order-of-operations for register:
 * <ol>
 *   <li>An address that already has an account gets the same answer as a new
 *       one; its owner gets a mail saying so (IVA-3.4).</li>
 *   <li>Create the user DISABLED — a half-verified user shouldn't be
 *       able to log in.</li>
 *   <li>Set the password (non-temporary).</li>
 *   <li>Issue a verification code, email it, audit.</li>
 * </ol>
 * If the email send fails, the user is still there with a code — a
 * follow-up ticket adds an email retry queue (see IAM-10 §AC 9).
 *
 * <p>Realms listed in {@code iam.public-auth.unverified-login-realms}
 * (IvyEvents) differ in one thing: the signup is created ENABLED with the
 * e-mail still unverified and the USER role, so it can sign in at once. The
 * code e-mail goes out exactly as above; the app reads the token's
 * {@code email_verified} claim for the few actions that need a confirmed
 * address. An older signup there that never entered its code is let in at
 * login (see {@link #login}).
 */
@Slf4j
@Service
public class PublicAuthService {

    /** Keycloak user attribute marking an account still on its
     *  provisioned temporary password. */
    private static final String MUST_CHANGE_PASSWORD_ATTR = "mustChangePassword";

    /**
     * Set at sign-up, while nobody has shown that the person who chose the
     * password owns the address. Entering the code or resetting the password
     * clears it; {@link UnconfirmedPasswordSweep} acts on what is left.
     */
    static final String PASSWORD_UNCONFIRMED_ATTR = "passwordUnconfirmed";

    private final KeycloakAdminApi keycloak;
    private final VerificationCodeService codes;
    private final AuthNotificationGateway notifications;
    private final KeycloakTokenClient tokens;
    private final AuditService audit;
    private final PublicAuthProperties props;

    /** No realm lets an unverified signup in — the behaviour every realm had before. */
    public PublicAuthService(KeycloakAdminApi keycloak,
                              VerificationCodeService codes,
                              AuthNotificationGateway notifications,
                              KeycloakTokenClient tokens,
                              AuditService audit) {
        this(keycloak, codes, notifications, tokens, audit, new PublicAuthProperties());
    }

    @org.springframework.beans.factory.annotation.Autowired
    public PublicAuthService(KeycloakAdminApi keycloak,
                              VerificationCodeService codes,
                              AuthNotificationGateway notifications,
                              KeycloakTokenClient tokens,
                              AuditService audit,
                              PublicAuthProperties props) {
        this.keycloak = keycloak;
        this.codes = codes;
        this.notifications = notifications;
        this.tokens = tokens;
        this.audit = audit;
        this.props = props;
    }

    // ── Register ─────────────────────────────────────────────────

    public void register(String realm, RegisterRequest req) {
        // First, so that this refusal says nothing about the address either.
        if (req.isOrganizer()) {
            throw new BusinessException(ErrorCode.VALIDATION_ERROR,
                    "Agency accounts cannot be created through signup.");
        }
        if (keycloak.findUserByEmail(realm, req.email()).isPresent()) {
            answerAsIfNew(realm, req);
            return;
        }

        // Enabled at once only where the realm lets an unverified signup in;
        // everywhere else the account waits, disabled, for its code.
        boolean signInNow = props.allowsUnverifiedLogin(realm);
        String userId;
        try {
            userId = keycloak.createUser(realm, req.email(),
                    req.firstName(), req.lastName(), /* enabled */ signInNow);
        } catch (KeycloakApiException e) {
            if (e.getStatus() != 409) throw e;
            // Two sign-ups at the same moment: the other one was first.
            answerAsIfNew(realm, req);
            return;
        }
        if (signInNow) {
            // Before the password, so there is never an unmarked one.
            keycloak.patchUserAttributes(realm, userId,
                    Map.of(PASSWORD_UNCONFIRMED_ATTR, List.of("true")), Map.of(), Map.of());
        }
        keycloak.resetUserPassword(realm, userId, req.password(), /* temporary */ false);
        if (signInNow) {
            // The role verify-email would otherwise grant: without it the app
            // refuses every call of the account it just let in.
            keycloak.addUserRealmRoles(realm, userId, List.of("USER"));
        }

        String code = codes.issue(realm, req.email(), VerificationPurpose.EMAIL_VERIFY);
        notifications.emailVerification(realm, req.email(), code, req.lang());

        audit.record(auditEvt(req.email(), realm, "REGISTER", true,
                Map.of("userId", userId)));
    }

    /**
     * The address has an account. The caller learns nothing; the owner gets a
     * mail with the way to sign in, as many times as a code would be sent.
     */
    private void answerAsIfNew(String realm, RegisterRequest req) {
        boolean capped = !codes.mayIssue(req.email(), VerificationPurpose.ACCOUNT_EXISTS);
        if (capped) {
            logCapped(req.email(), realm, VerificationPurpose.ACCOUNT_EXISTS);
        } else {
            // The code itself is thrown away: the row is what the cap counts.
            codes.issue(realm, req.email(), VerificationPurpose.ACCOUNT_EXISTS);
            notifications.accountExists(realm, req.email(), req.lang());
        }
        audit.record(auditEvt(req.email(), realm, "REGISTER", false,
                Map.of("reason", "duplicate_email", "noticeSent", !capped)));
    }

    // ── Verify email ─────────────────────────────────────────────

    public TokenResponseDto verifyEmail(String realm, VerifyEmailRequest req) {
        VerificationCodeService.VerifyOutcome outcome =
                codes.verify(req.email(), VerificationPurpose.EMAIL_VERIFY, req.code());
        if (outcome != VerificationCodeService.VerifyOutcome.OK) {
            audit.record(auditEvt(req.email(), realm, "VERIFY_EMAIL", false,
                    Map.of("outcome", outcome.name())));
            throw verifyOutcomeToException(outcome);
        }
        // Flip enabled + assign USER role, then hand back tokens so FE
        // proceeds straight to dashboard.
        UserRepresentation user = keycloak.findUserByEmail(realm, req.email())
                .orElseThrow(() -> new ResourceNotFoundException(
                        "User with email '" + req.email() + "' not found in realm '" + realm + "'"));
        // Before the address counts as verified, or the sweep could step in between.
        keycloak.removeUserAttribute(realm, user.getId(), PASSWORD_UNCONFIRMED_ATTR);
        keycloak.setUserEnabled(realm, user.getId(), true);
        keycloak.addUserRealmRoles(realm, user.getId(), List.of("USER"));

        audit.record(auditEvt(req.email(), realm, "VERIFY_EMAIL", true,
                Map.of("userId", user.getId())));

        // NOTE: Log user in with a temporary password grant IS the natural
        // move here, but we'd need the plaintext password — verify-email
        // only knows the code. Options: (a) skip auto-login, FE sees 200
        // + calls /login itself; (b) issue Keycloak's client_credentials +
        // token exchange (complex). Simplest: auto-login only when the
        // request body carried the password again (Ivy today does re-post).
        // For MVP, return an empty token response so FE calls /login next.
        return new TokenResponseDto(null, null, null, 0, "verified");
    }

    // ── Verify email — send the code again ───────────────────────

    /**
     * A fresh code for a signup that is still waiting for one: the account
     * exists and is not yet enabled. The new code is the one {@code verify}
     * reads (the latest unconsumed). Anything else — no account, or one
     * already verified — is a silent no-op, so the caller learns nothing
     * about which addresses have accounts.
     */
    public void resendVerification(String realm, String email) {
        resendVerification(realm, email, null);
    }

    /** As above, the email in {@code lang} (mk, sq, en; null is English). */
    public void resendVerification(String realm, String email, String lang) {
        Optional<UserRepresentation> maybe = keycloak.findUserByEmail(realm, email);
        boolean waiting = maybe.isPresent() && isWaitingForCode(realm, maybe.get());
        boolean capped = waiting && !codes.mayIssue(email, VerificationPurpose.EMAIL_VERIFY);
        if (capped) {
            logCapped(email, realm, VerificationPurpose.EMAIL_VERIFY);
        } else if (waiting) {
            String code = codes.issue(realm, email, VerificationPurpose.EMAIL_VERIFY);
            notifications.emailVerification(realm, email, code, lang);
        } else {
            log.info("[PublicAuth] Verification resend for email={} realm={} — no pending signup, silent 200",
                    email, realm);
        }
        audit.record(auditEvt(email, realm, "VERIFY_EMAIL_RESEND", waiting && !capped,
                capped ? Map.of("reason", "code_cap") : Map.of()));
    }

    /**
     * The address has had its codes for this hour or day
     * ({@link VerificationCodeService#mayIssue}). The answer to the caller
     * stays the usual 200; no code is made and nothing is sent.
     */
    private static void logCapped(String email, String realm, VerificationPurpose purpose) {
        log.warn("[PublicAuth] {} code for email={} realm={} not sent: hourly or daily cap reached",
                purpose, zm.iam.audit.PiiMasker.maskEmail(email), realm);
    }

    /**
     * Still waiting for the e-mail code: a disabled account everywhere, and in
     * a realm that lets unverified signups in, also an enabled account whose
     * address is not confirmed yet.
     */
    private boolean isWaitingForCode(String realm, UserRepresentation user) {
        if (!Boolean.TRUE.equals(user.isEnabled())) return true;
        return props.allowsUnverifiedLogin(realm) && !Boolean.TRUE.equals(user.isEmailVerified());
    }

    // ── Login ─────────────────────────────────────────────────────

    public TokenResponseDto login(String realm, LoginRequest req) {
        try {
            KeycloakTokenClient.TokenResponse resp =
                    tokens.passwordGrant(realm, req.username(), req.password());
            audit.record(auditEvt(req.username(), realm, "LOGIN", true, Map.of()));
            return toDto(resp);
        } catch (KeycloakTokenClient.PasswordGrantException e) {
            Optional<KeycloakTokenClient.TokenResponse> admitted = admitPendingSignup(realm, req);
            if (admitted.isPresent()) {
                audit.record(auditEvt(req.username(), realm, "LOGIN", true,
                        Map.of("pendingSignupAdmitted", true)));
                return toDto(admitted.get());
            }
            audit.record(auditEvt(req.username(), realm, "LOGIN", false,
                    Map.of("keycloakStatus", e.getStatus())));
            throw authnFailed(e, "Invalid credentials");
        }
    }

    /**
     * A signup made before its realm let unverified accounts in is still
     * disabled, waiting for a code that may never have arrived. In such a
     * realm it is enabled here — e-mail still unverified — and signed in, but
     * only if the password is right: Keycloak does not check the password of
     * a disabled account, so the grant is tried after enabling and the account
     * is disabled again when it fails.
     *
     * <p>Only a disabled account whose e-mail was never verified counts. One
     * an administrator disabled after it was verified stays shut out.
     */
    private Optional<KeycloakTokenClient.TokenResponse> admitPendingSignup(String realm, LoginRequest req) {
        if (!props.allowsUnverifiedLogin(realm) || req.username() == null) return Optional.empty();
        Optional<UserRepresentation> maybe;
        try {
            maybe = keycloak.findUserByEmail(realm, req.username().trim());
        } catch (RuntimeException ex) {
            log.warn("[PublicAuth] Pending-signup lookup failed realm={}: {}", realm, ex.getMessage());
            return Optional.empty();
        }
        if (maybe.isEmpty()) return Optional.empty();
        UserRepresentation user = maybe.get();
        boolean pendingSignup = !Boolean.TRUE.equals(user.isEnabled())
                && !Boolean.TRUE.equals(user.isEmailVerified());
        if (!pendingSignup) return Optional.empty();

        keycloak.enableUserKeepingEmailUnverified(realm, user.getId());
        KeycloakTokenClient.TokenResponse first;
        try {
            first = tokens.passwordGrant(realm, req.username(), req.password());
        } catch (KeycloakTokenClient.PasswordGrantException wrongPassword) {
            keycloak.setUserEnabled(realm, user.getId(), false);
            return Optional.empty();
        }
        keycloak.addUserRealmRoles(realm, user.getId(), List.of("USER"));
        // The first token was issued before the role: refresh so it carries USER.
        try {
            return Optional.of(tokens.refreshToken(realm, first.refreshToken()));
        } catch (KeycloakTokenClient.PasswordGrantException refreshFailed) {
            log.warn("[PublicAuth] Refresh after admitting a pending signup failed realm={}: {}",
                    realm, refreshFailed.getMessage());
            return Optional.of(first);
        }
    }

    private static TokenResponseDto toDto(KeycloakTokenClient.TokenResponse resp) {
        return new TokenResponseDto(
                resp.accessToken(), resp.refreshToken(), resp.idToken(),
                resp.expiresIn(), resp.tokenType());
    }

    // ── Password reset — request ─────────────────────────────────

    public void requestPasswordReset(String realm, PasswordResetRequestDto req) {
        // Deliberately do NOT reveal whether the email exists — always
        // return 200 to prevent user enumeration.
        Optional<UserRepresentation> maybe = keycloak.findUserByEmail(realm, req.email());
        boolean capped = maybe.isPresent() && !codes.mayIssue(req.email(), VerificationPurpose.PASSWORD_RESET);
        if (capped) {
            logCapped(req.email(), realm, VerificationPurpose.PASSWORD_RESET);
        } else if (maybe.isPresent()) {
            String code = codes.issue(realm, req.email(), VerificationPurpose.PASSWORD_RESET);
            notifications.passwordReset(realm, req.email(), code, req.lang());
        } else {
            log.info("[PublicAuth] Password reset requested for unknown email={} realm={} — silent 200",
                    req.email(), realm);
        }
        audit.record(auditEvt(req.email(), realm, "PASSWORD_RESET_REQUEST",
                maybe.isPresent() && !capped, capped ? Map.of("reason", "code_cap") : Map.of()));
    }

    // ── Password reset — confirm ─────────────────────────────────

    public void confirmPasswordReset(String realm, PasswordResetConfirmDto req) {
        VerificationCodeService.VerifyOutcome outcome =
                codes.verify(req.email(), VerificationPurpose.PASSWORD_RESET, req.code());
        if (outcome != VerificationCodeService.VerifyOutcome.OK) {
            audit.record(auditEvt(req.email(), realm, "PASSWORD_RESET_CONFIRM", false,
                    Map.of("outcome", outcome.name())));
            throw verifyOutcomeToException(outcome);
        }
        UserRepresentation user = keycloak.findUserByEmail(realm, req.email())
                .orElseThrow(() -> new ResourceNotFoundException(
                        "User with email '" + req.email() + "' not found in realm '" + realm + "'"));
        // The code proved the address, so the password set now is its owner's.
        keycloak.removeUserAttribute(realm, user.getId(), PASSWORD_UNCONFIRMED_ATTR);
        keycloak.resetUserPassword(realm, user.getId(), req.newPassword(), /* temporary */ false);
        audit.record(auditEvt(req.email(), realm, "PASSWORD_RESET_CONFIRM", true,
                Map.of("userId", user.getId())));
        signOutEverywhere(realm, user.getId());
    }

    /**
     * A reset is how the owner of a mailbox takes an account back, from
     * somebody who knew the old password or who signed up with their address
     * before they did (IVA-3.5). The new password shuts that person out of
     * signing in again; this ends the sessions they already hold, which would
     * otherwise live on for as long as the refresh token does. The password
     * is already changed, so a failure here is logged and not returned.
     */
    private void signOutEverywhere(String realm, String userId) {
        try {
            keycloak.signOutAllSessions(realm, userId);
        } catch (RuntimeException e) {
            log.warn("[PublicAuth] Sessions of user={} realm={} were not signed out after a password reset: {}",
                    userId, realm, e.getMessage());
        }
    }

    // ── Change password ──────────────────────────────────────────

    /**
     * Change a password for a caller who proves the current one. The proof
     * is a password grant against the realm — the same check Keycloak would
     * apply at login, so a wrong current password fails here exactly as it
     * would there, brute-force policy included.
     *
     * <p>Clears {@code mustChangePassword} on success: an account
     * provisioned with a temporary password carries that flag, and leaving
     * it set would send the user back through this flow on every login.
     */
    public void changePassword(String realm, ChangePasswordRequest req) {
        try {
            tokens.passwordGrant(realm, req.email(), req.currentPassword());
        } catch (KeycloakTokenClient.PasswordGrantException e) {
            audit.record(auditEvt(req.email(), realm, "CHANGE_PASSWORD", false,
                    Map.of("reason", "bad_current_password", "keycloakStatus", e.getStatus())));
            throw authnFailed(e, "Current password is incorrect");
        }
        UserRepresentation user = keycloak.findUserByEmail(realm, req.email())
                .orElseThrow(() -> new ResourceNotFoundException(
                        "User with email '" + req.email() + "' not found in realm '" + realm + "'"));
        keycloak.resetUserPassword(realm, user.getId(), req.newPassword(), /* temporary */ false);
        keycloak.removeUserAttribute(realm, user.getId(), MUST_CHANGE_PASSWORD_ATTR);
        audit.record(auditEvt(req.email(), realm, "CHANGE_PASSWORD", true,
                Map.of("userId", user.getId())));
        afterPasswordChange(realm, user.getId(), req);
    }

    /** The password is already changed, so neither of these may turn that into a failure. */
    private void afterPasswordChange(String realm, String userId, ChangePasswordRequest req) {
        if (req.keepSessionId() != null && !req.keepSessionId().isBlank()) {
            try {
                keycloak.signOutOtherSessions(realm, userId, req.keepSessionId());
            } catch (RuntimeException e) {
                log.warn("[PublicAuth] Other sessions of user={} realm={} were not signed out: {}",
                        userId, realm, e.getMessage());
            }
        }
        try {
            notifications.passwordChanged(realm, req.email(), req.lang());
        } catch (RuntimeException e) {
            log.warn("[PublicAuth] No password-changed email for user={} realm={}: {}",
                    userId, realm, e.getMessage());
        }
    }

    // ── helpers ───────────────────────────────────────────────────

    /**
     * The 401 for a refused password grant. Keycloak answering 4xx is its
     * verdict on the password; anything else (unreachable, 5xx, an answer we
     * cannot read) is no verdict, and gets the subclass so the sign-in limit
     * does not count an outage as wrong guesses.
     */
    private static BusinessException authnFailed(KeycloakTokenClient.PasswordGrantException e, String message) {
        boolean judged = e.getStatus() >= 400 && e.getStatus() < 500;
        return judged ? new BusinessException(ErrorCode.AUTHN_FAILED, message)
                      : new PasswordNotCheckedException(message);
    }

    /**
     * The password was not checked at all. To the caller it is the same 401
     * as a wrong password, as it always was; only the limiter tells them apart.
     */
    public static class PasswordNotCheckedException extends BusinessException {
        public PasswordNotCheckedException(String message) {
            super(ErrorCode.AUTHN_FAILED, message);
        }
    }

    private static BusinessException verifyOutcomeToException(VerificationCodeService.VerifyOutcome o) {
        return switch (o) {
            case NOT_FOUND, EXPIRED -> new BusinessException(ErrorCode.VALIDATION_ERROR,
                    "Verification code is invalid or expired");
            case MISMATCH -> new BusinessException(ErrorCode.VALIDATION_ERROR,
                    "Verification code does not match");
            case LOCKED_OUT -> new BusinessException(ErrorCode.VALIDATION_ERROR,
                    "Too many wrong attempts — request a new code");
            default -> new BusinessException(ErrorCode.INTERNAL_SERVER_ERROR,
                    "Unexpected verification outcome");
        };
    }

    private AuditEvent auditEvt(String email, String realm, String op, boolean success,
                                 Map<String, Object> extraDetail) {
        Map<String, Object> detail = new java.util.HashMap<>(extraDetail);
        return AuditEvent.builder()
                .caller("PUBLIC:" + zm.iam.audit.PiiMasker.maskEmail(email))
                .realm(realm)
                .targetType(TargetType.USER)
                .targetId(zm.iam.audit.PiiMasker.maskEmail(email))
                .operation(op)
                .detail(detail)
                .success(success)
                .build();
    }
}
