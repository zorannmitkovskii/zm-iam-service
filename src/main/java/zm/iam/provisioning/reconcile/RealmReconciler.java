package zm.iam.provisioning.reconcile;

import lombok.extern.slf4j.Slf4j;
import zm.iam.keycloak.KeycloakAdminApi;
import zm.iam.provisioning.dto.RealmDeclaration;
import zm.iam.provisioning.dto.RealmSettings;
import org.keycloak.representations.idm.RealmRepresentation;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * Creates the realm if missing; if present, sends a PUT ONLY when at
 * least one declared setting differs. Undeclared (null) settings never
 * overwrite — the manifest is additive.
 */
@Slf4j
@Component
public class RealmReconciler {

    private final KeycloakAdminApi keycloak;

    public RealmReconciler(KeycloakAdminApi keycloak) {
        this.keycloak = keycloak;
    }

    public List<ChangeEntry> reconcile(RealmDeclaration decl) {
        Optional<RealmRepresentation> current = keycloak.findRealm(decl.name());
        if (current.isEmpty()) {
            RealmRepresentation r = new RealmRepresentation();
            r.setRealm(decl.name());
            r.setEnabled(true);
            applyDeclaredSettings(r, decl.settings());
            keycloak.createRealm(r);
            return List.of(ChangeEntry.created("realm", decl.name()));
        }
        RealmRepresentation existing = current.get();
        List<String> fieldsChanged = diffSettings(existing, decl.settings());
        if (fieldsChanged.isEmpty()) {
            return List.of(ChangeEntry.skipped("realm", decl.name()));
        }
        RealmRepresentation patch = new RealmRepresentation();
        patch.setRealm(decl.name());
        applyDeclaredSettings(patch, decl.settings());
        keycloak.updateRealm(decl.name(), patch);
        return List.of(ChangeEntry.updated("realm", decl.name(), String.join(",", fieldsChanged)));
    }

    private static void applyDeclaredSettings(RealmRepresentation target, RealmSettings s) {
        if (s == null) return;
        if (s.loginWithEmailAllowed() != null) target.setLoginWithEmailAllowed(s.loginWithEmailAllowed());
        if (s.registrationAllowed() != null)   target.setRegistrationAllowed(s.registrationAllowed());
        if (s.resetPasswordAllowed() != null)  target.setResetPasswordAllowed(s.resetPasswordAllowed());
        if (s.rememberMe() != null)            target.setRememberMe(s.rememberMe());
        if (s.verifyEmail() != null)           target.setVerifyEmail(s.verifyEmail());
        if (s.ssoSessionIdleTimeoutSeconds() != null) target.setSsoSessionIdleTimeout(s.ssoSessionIdleTimeoutSeconds());
        if (s.ssoSessionMaxLifespanSeconds() != null) target.setSsoSessionMaxLifespan(s.ssoSessionMaxLifespanSeconds());
        if (s.bruteForceProtected() != null) {
            target.setBruteForceProtected(s.bruteForceProtected());
            // A lock is always temporary: a permanent one lets anybody shut an
            // owner out of their account for good with ten wrong passwords.
            if (s.bruteForceProtected()) target.setPermanentLockout(false);
        }
        if (s.failureFactor() != null)         target.setFailureFactor(s.failureFactor());
        if (s.waitIncrementSeconds() != null)  target.setWaitIncrementSeconds(s.waitIncrementSeconds());
        if (s.maxFailureWaitSeconds() != null) target.setMaxFailureWaitSeconds(s.maxFailureWaitSeconds());
        if (s.revokeRefreshToken() != null)    target.setRevokeRefreshToken(s.revokeRefreshToken());
        if (s.refreshTokenMaxReuse() != null)  target.setRefreshTokenMaxReuse(s.refreshTokenMaxReuse());
    }

    private static List<String> diffSettings(RealmRepresentation existing, RealmSettings decl) {
        List<String> diffs = new ArrayList<>();
        if (decl == null) return diffs;
        if (decl.loginWithEmailAllowed() != null && !decl.loginWithEmailAllowed().equals(existing.isLoginWithEmailAllowed()))
            diffs.add("loginWithEmailAllowed");
        if (decl.registrationAllowed() != null && !decl.registrationAllowed().equals(existing.isRegistrationAllowed()))
            diffs.add("registrationAllowed");
        if (decl.resetPasswordAllowed() != null && !decl.resetPasswordAllowed().equals(existing.isResetPasswordAllowed()))
            diffs.add("resetPasswordAllowed");
        if (decl.rememberMe() != null && !decl.rememberMe().equals(existing.isRememberMe()))
            diffs.add("rememberMe");
        if (decl.verifyEmail() != null && !decl.verifyEmail().equals(existing.isVerifyEmail()))
            diffs.add("verifyEmail");
        // A realm Keycloak returns without a value (null) differs from any declared one.
        if (decl.ssoSessionIdleTimeoutSeconds() != null
                && !decl.ssoSessionIdleTimeoutSeconds().equals(existing.getSsoSessionIdleTimeout()))
            diffs.add("ssoSessionIdleTimeout");
        if (decl.ssoSessionMaxLifespanSeconds() != null
                && !decl.ssoSessionMaxLifespanSeconds().equals(existing.getSsoSessionMaxLifespan()))
            diffs.add("ssoSessionMaxLifespan");
        if (decl.bruteForceProtected() != null && !decl.bruteForceProtected().equals(existing.isBruteForceProtected()))
            diffs.add("bruteForceProtected");
        if (Boolean.TRUE.equals(decl.bruteForceProtected()) && Boolean.TRUE.equals(existing.isPermanentLockout()))
            diffs.add("permanentLockout");
        if (decl.failureFactor() != null && !decl.failureFactor().equals(existing.getFailureFactor()))
            diffs.add("failureFactor");
        if (decl.waitIncrementSeconds() != null && !decl.waitIncrementSeconds().equals(existing.getWaitIncrementSeconds()))
            diffs.add("waitIncrementSeconds");
        if (decl.maxFailureWaitSeconds() != null && !decl.maxFailureWaitSeconds().equals(existing.getMaxFailureWaitSeconds()))
            diffs.add("maxFailureWaitSeconds");
        if (decl.revokeRefreshToken() != null && !decl.revokeRefreshToken().equals(existing.getRevokeRefreshToken()))
            diffs.add("revokeRefreshToken");
        if (decl.refreshTokenMaxReuse() != null && !decl.refreshTokenMaxReuse().equals(existing.getRefreshTokenMaxReuse()))
            diffs.add("refreshTokenMaxReuse");
        return diffs;
    }
}
