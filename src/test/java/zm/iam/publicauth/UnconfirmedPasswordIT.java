package zm.iam.publicauth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import dasniko.testcontainers.keycloak.KeycloakContainer;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.keycloak.admin.client.Keycloak;
import org.keycloak.admin.client.KeycloakBuilder;
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.representations.idm.CredentialRepresentation;
import org.keycloak.representations.idm.RealmRepresentation;
import org.keycloak.representations.idm.UserRepresentation;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import zm.iam.audit.AuditService;
import zm.iam.keycloak.KeycloakAdminApi;
import zm.iam.keycloak.KeycloakAdminSession;
import zm.iam.publicauth.dto.AccountType;
import zm.iam.publicauth.dto.PasswordResetConfirmDto;
import zm.iam.publicauth.dto.RegisterRequest;
import zm.iam.publicauth.dto.VerifyEmailRequest;
import zm.iam.publicauth.notify.AuthNotificationGateway;

/** IVA-3.6 against a real Keycloak: whose password survives when the address is confirmed. */
@Testcontainers
class UnconfirmedPasswordIT {

    private static final String REALM = "event-app";
    private static final String CLIENT = "eventFE";
    private static final String STRANGERS = "Stranger1!";

    @Container
    static final KeycloakContainer KEYCLOAK = new KeycloakContainer("quay.io/keycloak/keycloak:26.2.4")
            .withStartupTimeout(java.time.Duration.ofMinutes(5)); // a busy machine needs more than the default two

    private static int counter;

    private final String email = "owner" + (++counter) + "@example.com";
    private KeycloakAdminApi api;
    private PublicAuthService service;
    private UnconfirmedPasswordSweep sweep;

    private static Keycloak admin() {
        return KeycloakBuilder.builder().serverUrl(KEYCLOAK.getAuthServerUrl()).realm("master")
                .username(KEYCLOAK.getAdminUsername()).password(KEYCLOAK.getAdminPassword())
                .clientId("admin-cli").build();
    }

    @BeforeAll
    static void realm() {
        try (Keycloak admin = admin()) {
            RealmRepresentation realm = new RealmRepresentation();
            realm.setRealm(REALM);
            realm.setEnabled(true);
            ClientRepresentation client = new ClientRepresentation();
            client.setClientId(CLIENT);
            client.setPublicClient(true);
            client.setDirectAccessGrantsEnabled(true);
            realm.setClients(List.of(client));
            admin.realms().create(realm);
            admin.realm(REALM).roles().create(
                    new org.keycloak.representations.idm.RoleRepresentation("USER", "", false));
        }
    }

    @BeforeEach
    void signUpWithSomebodyElsesAddress() {
        KeycloakAdminSession session = mock(KeycloakAdminSession.class);
        when(session.client()).thenAnswer(i -> admin());
        api = new KeycloakAdminApi(session);
        api.ensureUserProfileAttributes(REALM, List.of(PublicAuthService.PASSWORD_UNCONFIRMED_ATTR), Set.of());
        PublicAuthProperties props = new PublicAuthProperties();
        props.setUnverifiedLoginRealms(Set.of(REALM));
        VerificationCodeService codes = mock(VerificationCodeService.class);
        when(codes.issue(anyString(), anyString(), any())).thenReturn("123456");
        when(codes.verify(anyString(), any(), anyString())).thenReturn(VerificationCodeService.VerifyOutcome.OK);
        AuditService audit = mock(AuditService.class);
        service = new PublicAuthService(api, codes, mock(AuthNotificationGateway.class),
                mock(KeycloakTokenClient.class), audit, props);
        sweep = new UnconfirmedPasswordSweep(api, props, audit);

        service.register(REALM, new RegisterRequest(email, STRANGERS, "Ana", "R", null, AccountType.PERSONAL));
    }

    /** What Keycloak does to the account when its owner links Google to it. */
    private void verifiedThroughGoogle() {
        try (Keycloak admin = admin()) {
            UserRepresentation user = user();
            user.setEmailVerified(true);
            admin.realm(REALM).users().get(user.getId()).update(user);
        }
    }

    private UserRepresentation user() {
        return api.findUserByEmail(REALM, email).orElseThrow();
    }

    private Keycloak client(String password) {
        return KeycloakBuilder.builder().serverUrl(KEYCLOAK.getAuthServerUrl()).realm(REALM)
                .clientId(CLIENT).username(email).password(password).build();
    }

    /** Closing the client signs it out again, so this leaves no session behind. */
    private void signIn(String password) {
        try (Keycloak user = client(password)) {
            user.tokenManager().getAccessTokenString();
        }
    }

    private int sessions() {
        try (Keycloak admin = admin()) {
            return admin.realm(REALM).users().get(user().getId()).getUserSessions().size();
        }
    }

    @Test
    @DisplayName("Verified without code or reset: the stranger's password and sessions go, once")
    void strangerIsShutOut() {
        try (Keycloak stranger = client(STRANGERS)) {
            stranger.tokenManager().getAccessTokenString();
            assertThat(sessions()).isEqualTo(1);
            verifiedThroughGoogle();

            sweep.run();

            assertThat(sessions()).isZero();
            // The refresh token the stranger still holds is worth nothing.
            assertThatThrownBy(() -> stranger.tokenManager().refreshToken()).isInstanceOf(RuntimeException.class);
        }
        assertThatThrownBy(() -> signIn(STRANGERS)).isInstanceOf(RuntimeException.class);

        // The owner sets a password later: the next sweep must not touch it.
        api.resetUserPassword(REALM, user().getId(), "Owner123!", false);
        sweep.run();
        assertThatCode(() -> signIn("Owner123!")).doesNotThrowAnyException();
    }

    @Test
    @DisplayName("Not verified yet: nothing happens")
    void waitingSignupKeepsItsPassword() {
        sweep.run();
        assertThatCode(() -> signIn(STRANGERS)).doesNotThrowAnyException();
    }

    @Test
    @DisplayName("The code was entered: the password stays")
    void codeConfirmsThePassword() {
        service.verifyEmail(REALM, new VerifyEmailRequest(email, "123456", null));
        sweep.run();
        assertThatCode(() -> signIn(STRANGERS)).doesNotThrowAnyException();
    }

    @Test
    @DisplayName("The password was reset: the new one stays, also after Google")
    void resetConfirmsThePassword() {
        service.confirmPasswordReset(REALM, new PasswordResetConfirmDto(email, "123456", "Owner123!", null));
        verifiedThroughGoogle();
        sweep.run();
        assertThatCode(() -> signIn("Owner123!")).doesNotThrowAnyException();
    }
}
