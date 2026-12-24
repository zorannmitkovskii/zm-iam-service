package zm.iam.publicauth;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.keycloak.representations.idm.UserRepresentation;
import zm.iam.audit.AuditService;
import zm.iam.keycloak.KeycloakAdminApi;
import zm.iam.publicauth.notify.AuthNotificationGateway;

import java.util.Optional;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * "Send the code again" on the verify page: before this the button did nothing
 * and there was no endpoint for it, so a signup whose code expired (10 min)
 * was stuck.
 */
class ResendVerificationTest {

    private static final String REALM = "event-app";
    private static final String EMAIL = "nova@example.com";

    private KeycloakAdminApi keycloak;
    private VerificationCodeService codes;
    private AuthNotificationGateway notifications;
    private PublicAuthService service;

    @BeforeEach
    void setUp() {
        keycloak = mock(KeycloakAdminApi.class);
        codes = mock(VerificationCodeService.class);
        when(codes.mayIssue(anyString(), any())).thenReturn(true);
        notifications = mock(AuthNotificationGateway.class);
        service = new PublicAuthService(keycloak, codes, notifications,
                mock(KeycloakTokenClient.class), mock(AuditService.class));
        when(codes.issue(anyString(), anyString(), any())).thenReturn("654321");
    }

    private static UserRepresentation user(boolean enabled) {
        UserRepresentation u = new UserRepresentation();
        u.setId("kc-1");
        u.setEmail(EMAIL);
        u.setEnabled(enabled);
        return u;
    }

    @Test
    @DisplayName("A signup still waiting for its code gets a new one by e-mail")
    void pendingSignupGetsANewCode() {
        when(keycloak.findUserByEmail(REALM, EMAIL)).thenReturn(Optional.of(user(false)));

        service.resendVerification(REALM, EMAIL);

        verify(codes).issue(REALM, EMAIL, VerificationPurpose.EMAIL_VERIFY);
        verify(notifications).emailVerification(REALM, EMAIL, "654321", null);
    }

    @Test
    @DisplayName("An address with no account sends nothing and says nothing")
    void unknownAddressIsSilent() {
        when(keycloak.findUserByEmail(REALM, EMAIL)).thenReturn(Optional.empty());

        service.resendVerification(REALM, EMAIL);

        verify(codes, never()).issue(anyString(), anyString(), any());
        verify(notifications, never()).emailVerification(anyString(), anyString(), anyString(), any());
    }

    @Test
    @DisplayName("An account already verified gets no new code")
    void verifiedAccountGetsNothing() {
        when(keycloak.findUserByEmail(REALM, EMAIL)).thenReturn(Optional.of(user(true)));

        service.resendVerification(REALM, EMAIL);

        verify(notifications, never()).emailVerification(anyString(), anyString(), anyString(), any());
    }

    @Test
    @DisplayName("The new code is written in the language the person asked in")
    void resendKeepsTheLanguage() {
        when(keycloak.findUserByEmail(REALM, EMAIL)).thenReturn(Optional.of(user(false)));

        service.resendVerification(REALM, EMAIL, "mk");

        verify(notifications).emailVerification(REALM, EMAIL, "654321", "mk");
    }
}
