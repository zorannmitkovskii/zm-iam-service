package zm.iam.publicauth;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.keycloak.representations.idm.UserRepresentation;
import zm.iam.audit.AuditService;
import zm.iam.common.exception.BusinessException;
import zm.iam.keycloak.KeycloakAdminApi;
import zm.iam.publicauth.dto.AccountType;
import zm.iam.publicauth.dto.LoginRequest;
import zm.iam.publicauth.dto.RegisterRequest;
import zm.iam.publicauth.dto.TokenResponseDto;
import zm.iam.publicauth.notify.AuthNotificationGateway;

import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * IvyEvents lets an e-mail signup in before the code is entered; every other
 * realm keeps "no sign-in until verified". The switch is per realm
 * ({@code iam.public-auth.unverified-login-realms}), off by default.
 */
class UnverifiedLoginRealmTest {

    private static final String IVY = "event-app";
    private static final String OTHER = "menu-app";
    private static final String EMAIL = "nova@example.com";
    private static final String PASSWORD = "Password1!";
    private static final String USER_ID = "kc-1";

    private KeycloakAdminApi keycloak;
    private VerificationCodeService codes;
    private AuthNotificationGateway notifications;
    private KeycloakTokenClient tokens;
    private PublicAuthService service;

    @BeforeEach
    void setUp() {
        keycloak = mock(KeycloakAdminApi.class);
        codes = mock(VerificationCodeService.class);
        when(codes.mayIssue(anyString(), any())).thenReturn(true);
        notifications = mock(AuthNotificationGateway.class);
        tokens = mock(KeycloakTokenClient.class);
        PublicAuthProperties props = new PublicAuthProperties();
        props.setUnverifiedLoginRealms(Set.of(IVY));
        service = new PublicAuthService(keycloak, codes, notifications, tokens,
                mock(AuditService.class), props);

        when(keycloak.findUserByEmail(anyString(), eq(EMAIL))).thenReturn(Optional.empty());
        when(keycloak.createUser(anyString(), eq(EMAIL), any(), any(), anyBoolean())).thenReturn(USER_ID);
        when(codes.issue(anyString(), anyString(), any())).thenReturn("123456");
    }

    private static RegisterRequest signup() {
        return new RegisterRequest(EMAIL, PASSWORD, "Ана", "Ристеска", null, AccountType.PERSONAL);
    }

    private static UserRepresentation user(boolean enabled, boolean verified) {
        UserRepresentation u = new UserRepresentation();
        u.setId(USER_ID);
        u.setEmail(EMAIL);
        u.setEnabled(enabled);
        u.setEmailVerified(verified);
        return u;
    }

    private static KeycloakTokenClient.TokenResponse token(String access) {
        return new KeycloakTokenClient.TokenResponse(access, "refresh-" + access, "id", 300, 1800, "Bearer");
    }

    private static KeycloakTokenClient.PasswordGrantException refused() {
        return new KeycloakTokenClient.PasswordGrantException("Account disabled", 400);
    }

    @Nested
    @DisplayName("Register")
    class Register {

        @Test
        @DisplayName("Ivy: the account is enabled with USER at once, and the code e-mail still goes out")
        void ivySignupIsEnabledAndStillGetsTheCode() {
            service.register(IVY, signup());

            verify(keycloak).createUser(IVY, EMAIL, "Ана", "Ристеска", true);
            verify(keycloak).addUserRealmRoles(IVY, USER_ID, List.of("USER"));
            verify(codes).issue(IVY, EMAIL, VerificationPurpose.EMAIL_VERIFY);
            verify(notifications).emailVerification(IVY, EMAIL, "123456", null);
        }

        @Test
        @DisplayName("Any other realm: disabled, no role, code e-mail — exactly as before")
        void otherRealmUnchanged() {
            service.register(OTHER, signup());

            verify(keycloak).createUser(OTHER, EMAIL, "Ана", "Ристеска", false);
            verify(keycloak, never()).addUserRealmRoles(anyString(), anyString(), anyList());
            verify(notifications).emailVerification(OTHER, EMAIL, "123456", null);
        }

        @Test
        @DisplayName("No realm configured (the default): Ivy behaves as before too")
        void defaultIsOff() {
            PublicAuthService legacy = new PublicAuthService(keycloak, codes, notifications, tokens,
                    mock(AuditService.class));

            legacy.register(IVY, signup());

            verify(keycloak).createUser(IVY, EMAIL, "Ана", "Ристеска", false);
            verify(keycloak, never()).addUserRealmRoles(anyString(), anyString(), anyList());
        }
    }

    @Nested
    @DisplayName("Resend the code")
    class Resend {

        @Test
        @DisplayName("Ivy: an enabled account whose e-mail is unconfirmed gets a new code")
        void ivyEnabledUnverifiedGetsCode() {
            when(keycloak.findUserByEmail(IVY, EMAIL)).thenReturn(Optional.of(user(true, false)));

            service.resendVerification(IVY, EMAIL, "mk");

            verify(notifications).emailVerification(IVY, EMAIL, "123456", "mk");
        }

        @Test
        @DisplayName("Ivy: a verified account gets nothing")
        void ivyVerifiedGetsNothing() {
            when(keycloak.findUserByEmail(IVY, EMAIL)).thenReturn(Optional.of(user(true, true)));

            service.resendVerification(IVY, EMAIL, "mk");

            verify(notifications, never()).emailVerification(anyString(), anyString(), anyString(), any());
        }

        @Test
        @DisplayName("Other realm: an enabled account gets nothing, as before")
        void otherRealmEnabledGetsNothing() {
            when(keycloak.findUserByEmail(OTHER, EMAIL)).thenReturn(Optional.of(user(true, false)));

            service.resendVerification(OTHER, EMAIL, "mk");

            verify(notifications, never()).emailVerification(anyString(), anyString(), anyString(), any());
        }
    }

    @Nested
    @DisplayName("Login of an older signup that never entered its code")
    class Login {

        @Test
        @DisplayName("Ivy: right password — enabled (still unverified), given USER, signed in with a refreshed token")
        void ivyPendingSignupIsLetIn() {
            when(tokens.passwordGrant(IVY, EMAIL, PASSWORD)).thenThrow(refused()).thenReturn(token("first"));
            when(tokens.refreshToken(IVY, "refresh-first")).thenReturn(token("with-role"));
            when(keycloak.findUserByEmail(IVY, EMAIL)).thenReturn(Optional.of(user(false, false)));

            TokenResponseDto dto = service.login(IVY, new LoginRequest(EMAIL, PASSWORD, null));

            assertThat(dto.accessToken()).isEqualTo("with-role");
            verify(keycloak).enableUserKeepingEmailUnverified(IVY, USER_ID);
            verify(keycloak).addUserRealmRoles(IVY, USER_ID, List.of("USER"));
            verify(keycloak, never()).setUserEnabled(anyString(), anyString(), anyBoolean());
        }

        @Test
        @DisplayName("Ivy: wrong password — the account is disabled again and the login fails")
        void ivyWrongPasswordStaysOut() {
            when(tokens.passwordGrant(IVY, EMAIL, "wrong")).thenThrow(refused());
            when(keycloak.findUserByEmail(IVY, EMAIL)).thenReturn(Optional.of(user(false, false)));

            assertThatThrownBy(() -> service.login(IVY, new LoginRequest(EMAIL, "wrong", null)))
                    .isInstanceOf(BusinessException.class);

            verify(keycloak).enableUserKeepingEmailUnverified(IVY, USER_ID);
            verify(keycloak).setUserEnabled(IVY, USER_ID, false);
            verify(keycloak, never()).addUserRealmRoles(anyString(), anyString(), anyList());
        }

        @Test
        @DisplayName("Ivy: an account disabled after it was verified stays shut out")
        void ivyAdminDisabledStaysOut() {
            when(tokens.passwordGrant(IVY, EMAIL, PASSWORD)).thenThrow(refused());
            when(keycloak.findUserByEmail(IVY, EMAIL)).thenReturn(Optional.of(user(false, true)));

            assertThatThrownBy(() -> service.login(IVY, new LoginRequest(EMAIL, PASSWORD, null)))
                    .isInstanceOf(BusinessException.class);

            verify(keycloak, never()).enableUserKeepingEmailUnverified(anyString(), anyString());
        }

        @Test
        @DisplayName("Other realm: a pending signup is refused and nothing is touched, as before")
        void otherRealmPendingStaysOut() {
            when(tokens.passwordGrant(OTHER, EMAIL, PASSWORD)).thenThrow(refused());
            when(keycloak.findUserByEmail(OTHER, EMAIL)).thenReturn(Optional.of(user(false, false)));

            assertThatThrownBy(() -> service.login(OTHER, new LoginRequest(EMAIL, PASSWORD, null)))
                    .isInstanceOf(BusinessException.class);

            verify(keycloak, never()).findUserByEmail(eq(OTHER), anyString());
            verify(keycloak, never()).enableUserKeepingEmailUnverified(anyString(), anyString());
        }
    }
}
