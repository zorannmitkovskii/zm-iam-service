package zm.iam.publicauth;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.keycloak.representations.idm.UserRepresentation;
import zm.iam.audit.AuditService;
import zm.iam.keycloak.KeycloakAdminApi;
import zm.iam.publicauth.dto.ChangePasswordRequest;
import zm.iam.publicauth.notify.AuthNotificationGateway;

import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/** Changing a password from the account page: who is told, and who is signed out. */
class ChangePasswordTest {

    private static final String REALM = "event-app";
    private static final String EMAIL = "ana@example.com";

    private KeycloakAdminApi keycloak;
    private KeycloakTokenClient tokens;
    private AuthNotificationGateway notifications;
    private PublicAuthService service;

    @BeforeEach
    void setUp() {
        keycloak = mock(KeycloakAdminApi.class);
        tokens = mock(KeycloakTokenClient.class);
        notifications = mock(AuthNotificationGateway.class);
        service = new PublicAuthService(keycloak, mock(VerificationCodeService.class), notifications,
                tokens, mock(AuditService.class));
        UserRepresentation user = new UserRepresentation();
        user.setId("kc-1");
        when(keycloak.findUserByEmail(REALM, EMAIL)).thenReturn(Optional.of(user));
    }

    private static ChangePasswordRequest request(String keepSessionId) {
        return new ChangePasswordRequest(EMAIL, "Stara-123", "Nova-1234", null, "sq", keepSessionId);
    }

    @Test
    @DisplayName("The owner is told in their language, and only the caller's session stays")
    void changed() {
        service.changePassword(REALM, request("sid-1"));

        verify(keycloak).resetUserPassword(REALM, "kc-1", "Nova-1234", false);
        verify(keycloak).signOutOtherSessions(REALM, "kc-1", "sid-1");
        verify(notifications).passwordChanged(REALM, EMAIL, "sq");
    }

    @Test
    @DisplayName("Without a session of their own, as with a temporary password, none is touched")
    void noSession() {
        service.changePassword(REALM, request(null));

        verify(keycloak, never()).signOutOtherSessions(any(), any(), any());
        verify(notifications).passwordChanged(REALM, EMAIL, "sq");
    }

    @Test
    @DisplayName("A wrong current password changes nothing and sends nothing")
    void wrongPassword() {
        KeycloakTokenClient.PasswordGrantException refused = mock(KeycloakTokenClient.PasswordGrantException.class);
        when(tokens.passwordGrant(anyString(), anyString(), anyString())).thenThrow(refused);

        assertThatThrownBy(() -> service.changePassword(REALM, request("sid-1")))
                .hasMessageContaining("Current password is incorrect");

        verify(keycloak, never()).resetUserPassword(any(), any(), any(), org.mockito.ArgumentMatchers.anyBoolean());
        verifyNoInteractions(notifications);
    }

    @Test
    @DisplayName("A failed email or sign-out does not report a changed password as failed")
    void afterwardsFails() {
        doThrow(new IllegalStateException("kafka")).when(notifications).passwordChanged(any(), any(), any());
        doThrow(new IllegalStateException("keycloak")).when(keycloak).signOutOtherSessions(any(), any(), any());

        assertThatCode(() -> service.changePassword(REALM, request("sid-1"))).doesNotThrowAnyException();
    }
}
