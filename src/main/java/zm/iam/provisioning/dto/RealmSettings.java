package zm.iam.provisioning.dto;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.Positive;
import jakarta.validation.constraints.PositiveOrZero;

/**
 * Realm-level toggles copied straight into
 * {@link org.keycloak.representations.idm.RealmRepresentation} at
 * reconciliation time (IAM-04). Null values mean "let Keycloak default
 * stand" — the manifest is additive, not exhaustive.
 *
 * <p>The two session lifespans are in seconds and are what decide how long a
 * refresh token keeps somebody signed in: the idle timeout is how long a
 * session survives unused, the max lifespan how long it can last at all.
 * Keycloak's defaults (30 minutes, 10 hours) sign a user out over lunch.
 *
 * <p>{@code bruteForceProtected} turns on Keycloak's own count of failed
 * sign-ins per account: after {@code failureFactor} failures the account is
 * locked for {@code waitIncrementSeconds}, longer each time, never longer
 * than {@code maxFailureWaitSeconds}. The lock is always temporary: the
 * reconciler writes {@code permanentLockout=false} with it.
 *
 * <p>{@code revokeRefreshToken} makes every refresh hand out a new refresh
 * token and retire the old one; {@code refreshTokenMaxReuse} is how many more
 * times the old one is still accepted (0 = never). Keycloak has no
 * time-based tolerance: a client that refreshes twice with the same token,
 * for example from two browser tabs, has its second call refused.
 */
@JsonIgnoreProperties(ignoreUnknown = false)
public record RealmSettings(
        Boolean loginWithEmailAllowed,
        Boolean registrationAllowed,
        Boolean resetPasswordAllowed,
        Boolean rememberMe,
        Boolean verifyEmail,

        @Positive(message = "ssoSessionIdleTimeoutSeconds must be positive")
        Integer ssoSessionIdleTimeoutSeconds,

        @Positive(message = "ssoSessionMaxLifespanSeconds must be positive")
        Integer ssoSessionMaxLifespanSeconds,

        Boolean bruteForceProtected,

        @Positive(message = "failureFactor must be positive")
        Integer failureFactor,

        @Positive(message = "waitIncrementSeconds must be positive")
        Integer waitIncrementSeconds,

        @Positive(message = "maxFailureWaitSeconds must be positive")
        Integer maxFailureWaitSeconds,

        Boolean revokeRefreshToken,

        @PositiveOrZero(message = "refreshTokenMaxReuse must not be negative")
        Integer refreshTokenMaxReuse
) {

    /** The settings that existed before brute-force protection and refresh-token rotation. */
    public RealmSettings(Boolean loginWithEmailAllowed, Boolean registrationAllowed,
                         Boolean resetPasswordAllowed, Boolean rememberMe, Boolean verifyEmail,
                         Integer ssoSessionIdleTimeoutSeconds, Integer ssoSessionMaxLifespanSeconds) {
        this(loginWithEmailAllowed, registrationAllowed, resetPasswordAllowed, rememberMe, verifyEmail,
                ssoSessionIdleTimeoutSeconds, ssoSessionMaxLifespanSeconds,
                null, null, null, null, null, null);
    }

    /** The first lock cannot be longer than the longest one allowed. */
    @JsonIgnore
    @AssertTrue(message = "waitIncrementSeconds must not exceed maxFailureWaitSeconds")
    public boolean isWaitIncrementWithinMax() {
        return waitIncrementSeconds == null
                || maxFailureWaitSeconds == null
                || waitIncrementSeconds <= maxFailureWaitSeconds;
    }

    /** A session cannot idle for longer than it is allowed to live at all.
     *  {@link JsonIgnore} for the same round-trip reason as the manifest's own checks. */
    @JsonIgnore
    @AssertTrue(message = "ssoSessionIdleTimeoutSeconds must not exceed ssoSessionMaxLifespanSeconds")
    public boolean isSessionIdleWithinMax() {
        return ssoSessionIdleTimeoutSeconds == null
                || ssoSessionMaxLifespanSeconds == null
                || ssoSessionIdleTimeoutSeconds <= ssoSessionMaxLifespanSeconds;
    }
}
