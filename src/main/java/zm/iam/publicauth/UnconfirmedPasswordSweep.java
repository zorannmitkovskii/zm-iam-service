package zm.iam.publicauth;

import java.util.Map;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import zm.iam.audit.AuditEvent;
import zm.iam.audit.AuditService;
import zm.iam.audit.TargetType;
import zm.iam.keycloak.KeycloakAdminApi;

/**
 * Takes an account back from whoever signed up with somebody else's address
 * (IVA-3.6).
 *
 * <p>A sign-up is let in before its address is confirmed, so its password may
 * be a stranger's. When the address then turns out verified and neither the
 * code nor a password reset did it, the owner came in through Google, and
 * Keycloak keeps the old password beside it. Here that password is deleted
 * and every session ended, once. The owner signs in with Google again, or
 * sets a password with "Forgot password".
 *
 * <p>A sweep and not a check at sign-in, because a stranger who already holds
 * a session never has to sign in again. The mark goes last: a run that fails
 * half way is finished by the next one.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class UnconfirmedPasswordSweep {

    private final KeycloakAdminApi keycloak;
    private final PublicAuthProperties props;
    private final AuditService audit;

    @Scheduled(fixedDelayString = "${iam.public-auth.unconfirmed-password-sweep-ms:60000}",
            initialDelayString = "${iam.public-auth.unconfirmed-password-sweep-ms:60000}")
    public void run() {
        props.getUnverifiedLoginRealms().forEach(this::sweep);
    }

    private void sweep(String realm) {
        try {
            keycloak.verifiedUserIdsWithAttribute(realm, PublicAuthService.PASSWORD_UNCONFIRMED_ATTR, "true")
                    .forEach(id -> dropPassword(realm, id));
        } catch (RuntimeException e) {
            log.warn("[PublicAuth] Unconfirmed-password sweep failed realm={}: {}", realm, e.getMessage());
        }
    }

    private void dropPassword(String realm, String userId) {
        try {
            keycloak.removeUserPassword(realm, userId);
            keycloak.signOutAllSessions(realm, userId);
            keycloak.removeUserAttribute(realm, userId, PublicAuthService.PASSWORD_UNCONFIRMED_ATTR);
            audit.record(AuditEvent.builder().caller("IAM:unconfirmed-password-sweep").realm(realm)
                    .targetType(TargetType.USER).targetId(userId)
                    .operation("UNCONFIRMED_PASSWORD_REMOVED").detail(Map.of()).success(true).build());
        } catch (RuntimeException e) {
            log.warn("[PublicAuth] Unconfirmed password of user={} realm={} not removed yet: {}",
                    userId, realm, e.getMessage());
        }
    }
}
