package zm.iam.publicauth;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.keycloak.representations.idm.UserRepresentation;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import zm.iam.keycloak.KeycloakAdminApi;
import zm.iam.publicauth.notify.AuthNotificationGateway;

import java.time.OffsetDateTime;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * The public auth endpoints over HTTP: register, login, password reset and
 * the rate limits in front of them. Real Postgres (verification codes are
 * real rows), Keycloak and the e-mail gateway mocked.
 */
@Testcontainers
@SpringBootTest
@AutoConfigureMockMvc
class PublicAuthApiIT {

    @Container
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:16-alpine")
            .withDatabaseName("iam_db")
            .withUsername("iam_user")
            .withPassword("iam_pass");

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        registry.add("spring.datasource.username", POSTGRES::getUsername);
        registry.add("spring.datasource.password", POSTGRES::getPassword);

        registry.add("iam.keycloak.base-url", () -> "http://localhost:1");
        registry.add("iam.keycloak.admin-client-id", () -> "dummy");
        registry.add("iam.keycloak.admin-client-secret", () -> "dummy");
        registry.add("iam.keycloak.self-bootstrap-enabled", () -> "false");
        registry.add("iam.public-auth.app-id-to-realm.ivy", () -> REALM);
        registry.add("iam.public-auth.app-id-to-realm.menu", () -> OTHER_REALM);
    }

    private static final String REALM = "event-app";
    /** A realm not in iam.public-auth.unverified-login-realms (application.yml lists only event-app). */
    private static final String OTHER_REALM = "menu-app";
    private static final String EMAIL = "nova@example.com";

    @Autowired MockMvc mockMvc;
    @Autowired PublicAuthRateLimiter rateLimiter;
    @Autowired VerificationCodeRepository codeRepository;

    @MockitoBean KeycloakAdminApi keycloak;
    @MockitoBean KeycloakTokenClient tokens;
    @MockitoBean AuthNotificationGateway notifications;

    @BeforeEach
    void setUp() {
        rateLimiter.reset();
        codeRepository.deleteAll();
        when(keycloak.findUserByEmail(anyString(), anyString())).thenReturn(Optional.empty());
        when(keycloak.createUser(anyString(), anyString(), any(), any(), anyBoolean())).thenReturn("kc-1");
    }

    private ResultActions postJson(String path, String body) throws Exception {
        return mockMvc.perform(post(path).contentType(MediaType.APPLICATION_JSON).content(body));
    }

    private static String registerBody(String email, String firstName, String lastName) {
        return """
                {"email":"%s","password":"Password1!","firstName":%s,"lastName":%s,"appId":"ivy"}
                """.formatted(email,
                firstName == null ? "null" : "\"" + firstName + "\"",
                lastName == null ? "null" : "\"" + lastName + "\"");
    }

    private static UserRepresentation existingUser() {
        UserRepresentation u = new UserRepresentation();
        u.setId("kc-1");
        u.setEmail(EMAIL);
        u.setEnabled(true);
        return u;
    }

    /** Asks for a reset over HTTP and returns the code the e-mail would carry. */
    private String requestResetCode() throws Exception {
        when(keycloak.findUserByEmail(REALM, EMAIL)).thenReturn(Optional.of(existingUser()));
        postJson("/public/auth/password-reset/request", """
                {"email":"%s","appId":"ivy"}
                """.formatted(EMAIL)).andExpect(status().isOk());
        ArgumentCaptor<String> code = ArgumentCaptor.forClass(String.class);
        verify(notifications).passwordReset(eq(REALM), eq(EMAIL), code.capture(), any());
        return code.getValue();
    }

    private ResultActions confirmReset(String code) throws Exception {
        return postJson("/public/auth/password-reset/confirm", """
                {"email":"%s","code":"%s","newPassword":"NewPassword1!","appId":"ivy"}
                """.formatted(EMAIL, code));
    }

    // ── register ──────────────────────────────────────────────────

    @Test
    @DisplayName("Register in Ivy returns 200, the account can sign in at once, and the code is still sent")
    void registerSucceeds() throws Exception {
        postJson("/public/users/register", registerBody(EMAIL, "Ana", "Ristevska"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true));

        verify(keycloak).createUser(REALM, EMAIL, "Ana", "Ristevska", true);
        verify(keycloak).addUserRealmRoles(REALM, "kc-1", java.util.List.of("USER"));
        verify(notifications).emailVerification(eq(REALM), eq(EMAIL), anyString(), any());
    }

    @Test
    @DisplayName("Register in any other realm keeps the account disabled until the code, as before")
    void registerInOtherRealmWaitsForTheCode() throws Exception {
        postJson("/public/users/register", """
                {"email":"%s","password":"Password1!","firstName":"Ana","lastName":"Ristevska","appId":"menu"}
                """.formatted(EMAIL))
                .andExpect(status().isOk());

        verify(keycloak).createUser(OTHER_REALM, EMAIL, "Ana", "Ristevska", false);
        verify(keycloak, never()).addUserRealmRoles(anyString(), anyString(), any());
        verify(notifications).emailVerification(eq(OTHER_REALM), eq(EMAIL), anyString(), any());
    }

    @Test
    @DisplayName("Register with a taken e-mail returns 409")
    void duplicateEmailIsRefused() throws Exception {
        when(keycloak.findUserByEmail(REALM, EMAIL)).thenReturn(Optional.of(existingUser()));

        postJson("/public/users/register", registerBody(EMAIL, "Ana", "Ristevska"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.data.errorCode").value("DUPLICATE_RESOURCE"));

        verify(keycloak, never()).createUser(anyString(), anyString(), any(), any(), anyBoolean());
    }

    @Test
    @DisplayName("Register without a first name returns 400")
    void missingFirstNameIs400() throws Exception {
        postJson("/public/users/register", registerBody(EMAIL, null, "Ristevska"))
                .andExpect(status().isBadRequest());
        verify(keycloak, never()).createUser(anyString(), anyString(), any(), any(), anyBoolean());
    }

    @Test
    @DisplayName("Register without a last name returns 400")
    void missingLastNameIs400() throws Exception {
        postJson("/public/users/register", registerBody(EMAIL, "Ana", " "))
                .andExpect(status().isBadRequest());
        verify(keycloak, never()).createUser(anyString(), anyString(), any(), any(), anyBoolean());
    }

    // ── login ─────────────────────────────────────────────────────

    @Test
    @DisplayName("Login with the right password returns the tokens")
    void loginSucceeds() throws Exception {
        when(tokens.passwordGrant(REALM, EMAIL, "Password1!")).thenReturn(
                new KeycloakTokenClient.TokenResponse("access", "refresh", "id", 300, 1800, "Bearer"));

        postJson("/public/users/login", """
                {"username":"%s","password":"Password1!","appId":"ivy"}
                """.formatted(EMAIL))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").value("access"))
                .andExpect(jsonPath("$.refreshToken").value("refresh"));
    }

    @Test
    @DisplayName("Login with a wrong password returns 401")
    void wrongPasswordIs401() throws Exception {
        when(tokens.passwordGrant(REALM, EMAIL, "wrong-pass"))
                .thenThrow(new KeycloakTokenClient.PasswordGrantException("invalid_grant", 401));

        postJson("/public/users/login", """
                {"username":"%s","password":"wrong-pass","appId":"ivy"}
                """.formatted(EMAIL))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.data.errorCode").value("AUTHN_FAILED"));
    }

    // ── password reset ────────────────────────────────────────────

    @Test
    @DisplayName("Reset request for an unknown e-mail returns 200 and sends nothing")
    void resetForUnknownEmailIsSilent() throws Exception {
        postJson("/public/auth/password-reset/request", """
                {"email":"nobody@example.com","appId":"ivy"}
                """)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true));

        verify(notifications, never()).passwordReset(anyString(), anyString(), anyString(), any());
        assertThat(codeRepository.count()).isZero();
    }

    @Test
    @DisplayName("Reset confirm with the right code sets the new password")
    void resetConfirmWithRightCode() throws Exception {
        String code = requestResetCode();

        confirmReset(code).andExpect(status().isOk());

        verify(keycloak).resetUserPassword(REALM, "kc-1", "NewPassword1!", false);
    }

    @Test
    @DisplayName("Reset confirm with a wrong code returns 400")
    void resetConfirmWithWrongCode() throws Exception {
        String code = requestResetCode();
        String wrong = code.equals("000000") ? "111111" : "000000";

        confirmReset(wrong)
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("Verification code does not match"));

        verify(keycloak, never()).resetUserPassword(anyString(), anyString(), anyString(), anyBoolean());
    }

    @Test
    @DisplayName("Reset confirm with an expired code returns 400")
    void resetConfirmWithExpiredCode() throws Exception {
        String code = requestResetCode();
        codeRepository.findAll().forEach(row -> {
            row.setExpiresAt(OffsetDateTime.now().minusMinutes(1));
            codeRepository.save(row);
        });

        confirmReset(code)
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("Verification code is invalid or expired"));

        verify(keycloak, never()).resetUserPassword(anyString(), anyString(), anyString(), anyBoolean());
    }

    @Test
    @DisplayName("Reset confirm with an already used code returns 400")
    void resetConfirmWithUsedCode() throws Exception {
        String code = requestResetCode();
        confirmReset(code).andExpect(status().isOk());

        confirmReset(code)
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("Verification code is invalid or expired"));
    }

    // ── rate limits ───────────────────────────────────────────────

    @Test
    @DisplayName("Register is refused with 429 after the limit")
    void registerIsRateLimited() throws Exception {
        for (int i = 0; i < PublicAuthRateLimiter.REGISTER_LIMIT; i++) {
            postJson("/public/users/register", registerBody(EMAIL, "Ana", "Ristevska"))
                    .andExpect(status().isOk());
        }
        postJson("/public/users/register", registerBody(EMAIL, "Ana", "Ristevska"))
                .andExpect(status().isTooManyRequests())
                .andExpect(jsonPath("$.data.errorCode").value("RATE_LIMITED"));
    }

    @Test
    @DisplayName("Reset request is refused with 429 after the limit")
    void resetRequestIsRateLimited() throws Exception {
        String body = """
                {"email":"%s","appId":"ivy"}
                """.formatted(EMAIL);
        for (int i = 0; i < PublicAuthRateLimiter.PASSWORD_RESET_LIMIT; i++) {
            postJson("/public/auth/password-reset/request", body).andExpect(status().isOk());
        }
        postJson("/public/auth/password-reset/request", body)
                .andExpect(status().isTooManyRequests())
                .andExpect(jsonPath("$.data.errorCode").value("RATE_LIMITED"));
    }
}
