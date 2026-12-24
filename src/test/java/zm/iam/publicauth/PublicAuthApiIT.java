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
import static org.mockito.Mockito.times;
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
    @DisplayName("Register with a taken e-mail answers exactly as with a new one, and writes to the owner")
    void duplicateEmailLooksLikeANewOne() throws Exception {
        String fresh = postJson("/public/users/register", registerBody("druga@example.com", "Ana", "Ristevska"))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        when(keycloak.findUserByEmail(REALM, EMAIL)).thenReturn(Optional.of(existingUser()));

        String taken = postJson("/public/users/register", registerBody(EMAIL, "Ana", "Ristevska"))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();

        assertThat(withoutTime(taken)).isEqualTo(withoutTime(fresh));
        verify(keycloak, never()).createUser(anyString(), eq(EMAIL), any(), any(), anyBoolean());
        verify(keycloak, never()).resetUserPassword(anyString(), eq("kc-1"), eq("Password1!"), eq(true));
        verify(notifications).accountExists(eq(REALM), eq(EMAIL), any());
        verify(notifications, never()).emailVerification(any(), eq(EMAIL), any(), any());
    }

    private static String withoutTime(String body) {
        return body.replaceAll("\"timestamp\":\\s*(\"[^\"]*\"|[0-9.]+)", "");
    }

    @Test
    @DisplayName("Lost the race to a parallel sign-up: the same answer too")
    void parallelSignupLooksLikeANewOne() throws Exception {
        when(keycloak.createUser(anyString(), eq(EMAIL), any(), any(), anyBoolean()))
                .thenThrow(new zm.iam.keycloak.KeycloakApiException("exists", 409));

        postJson("/public/users/register", registerBody(EMAIL, "Ana", "Ristevska")).andExpect(status().isOk());

        verify(keycloak, never()).resetUserPassword(anyString(), anyString(), anyString(), anyBoolean());
        verify(notifications).accountExists(eq(REALM), eq(EMAIL), any());
    }

    @Test
    @DisplayName("The owner gets at most five of those mails an hour; the answer stays the same")
    void accountExistsMailIsCapped() throws Exception {
        when(keycloak.findUserByEmail(REALM, EMAIL)).thenReturn(Optional.of(existingUser()));
        for (int i = 0; i < 7; i++) {
            postJson("/public/users/register", registerBody(EMAIL, "Ana", "Ristevska")).andExpect(status().isOk());
        }
        verify(notifications, times(5)).accountExists(eq(REALM), eq(EMAIL), any());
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
        // Whoever held a session with the old password is signed out (IVA-3.5).
        verify(keycloak).signOutAllSessions(REALM, "kc-1");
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

    @Test
    @DisplayName("The sixth reset code within an hour: the same 200, but no code and no mail")
    void sixthCodeInAnHourIsNotSent() throws Exception {
        when(keycloak.findUserByEmail(REALM, EMAIL)).thenReturn(Optional.of(existingUser()));
        String body = """
                {"email":"%s","appId":"ivy"}
                """.formatted(EMAIL);
        for (int i = 0; i < VerificationCodeService.MAX_CODES_PER_HOUR; i++) {
            postJson("/public/auth/password-reset/request", body).andExpect(status().isOk());
        }
        // The per-minute limit is a different rule; a real caller would simply wait a minute.
        rateLimiter.reset();

        postJson("/public/auth/password-reset/request", body)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true));

        verify(notifications, times(VerificationCodeService.MAX_CODES_PER_HOUR))
                .passwordReset(eq(REALM), eq(EMAIL), anyString(), any());
        assertThat(codeRepository.count()).isEqualTo(VerificationCodeService.MAX_CODES_PER_HOUR);
    }

    @Test
    @DisplayName("The verify-email resend has the same hourly cap")
    void resendIsCappedPerHour() throws Exception {
        UserRepresentation waiting = existingUser();
        waiting.setEmailVerified(false);
        when(keycloak.findUserByEmail(REALM, EMAIL)).thenReturn(Optional.of(waiting));
        String body = """
                {"email":"%s","appId":"ivy"}
                """.formatted(EMAIL);
        for (int i = 0; i < VerificationCodeService.MAX_CODES_PER_HOUR; i++) {
            postJson("/public/auth/verify-email/resend", body).andExpect(status().isOk());
        }
        rateLimiter.reset();

        postJson("/public/auth/verify-email/resend", body).andExpect(status().isOk());

        verify(notifications, times(VerificationCodeService.MAX_CODES_PER_HOUR))
                .emailVerification(eq(REALM), eq(EMAIL), anyString(), any());
    }

    @Test
    @DisplayName("Entering a reset code is refused with 429 after 10 tries for one e-mail")
    void resetConfirmIsRateLimited() throws Exception {
        for (int i = 0; i < PublicAuthRateLimiter.CONFIRM_LIMIT; i++) {
            confirmReset("000000").andExpect(status().isBadRequest());
        }
        confirmReset("000000")
                .andExpect(status().isTooManyRequests())
                .andExpect(jsonPath("$.data.errorCode").value("RATE_LIMITED"));
    }

    @Test
    @DisplayName("Entering a verification code is refused with 429 after 10 tries from one address")
    void verifyEmailIsRateLimitedPerIp() throws Exception {
        for (int i = 0; i < PublicAuthRateLimiter.CONFIRM_LIMIT; i++) {
            postJson("/public/auth/verify-email", """
                    {"email":"a%d@example.com","code":"000000","appId":"ivy"}
                    """.formatted(i)).andExpect(status().isBadRequest());
        }
        postJson("/public/auth/verify-email", """
                {"email":"fresh@example.com","code":"000000","appId":"ivy"}
                """).andExpect(status().isTooManyRequests());
    }

    // ── sign-in guessing ──────────────────────────────────────────

    private ResultActions login(String password, String... headers) throws Exception {
        var request = post("/public/users/login").contentType(MediaType.APPLICATION_JSON).content("""
                {"username":"%s","password":"%s","appId":"ivy"}
                """.formatted(EMAIL, password));
        for (int i = 0; i < headers.length; i += 2) request.header(headers[i], headers[i + 1]);
        return mockMvc.perform(request);
    }

    private void wrongPasswordIsRefusedByKeycloak() {
        when(tokens.passwordGrant(REALM, EMAIL, "wrong-pass"))
                .thenThrow(new KeycloakTokenClient.PasswordGrantException("invalid_grant", 401));
        when(tokens.passwordGrant(REALM, EMAIL, "Password1!")).thenReturn(
                new KeycloakTokenClient.TokenResponse("access", "refresh", "id", 300, 1800, "Bearer"));
    }

    @Test
    @DisplayName("After 10 wrong passwords the next sign-in is refused with 429, even with the right one")
    void loginIsLockedAfterTenFailures() throws Exception {
        wrongPasswordIsRefusedByKeycloak();
        for (int i = 0; i < 10; i++) {
            login("wrong-pass").andExpect(status().isUnauthorized());
        }

        login("Password1!")
                .andExpect(status().isTooManyRequests())
                .andExpect(jsonPath("$.data.errorCode").value("RATE_LIMITED"));
        // Keycloak is not even asked while the lock holds.
        verify(tokens, never()).passwordGrant(REALM, EMAIL, "Password1!");
    }

    @Test
    @DisplayName("The lock is temporary: once the window is over the right password signs in")
    void loginWorksAgainAfterTheLock() throws Exception {
        wrongPasswordIsRefusedByKeycloak();
        for (int i = 0; i < 10; i++) login("wrong-pass");
        login("Password1!").andExpect(status().isTooManyRequests());

        rateLimiter.reset();   // what the end of the 15 minutes does (PublicAuthRateLimiterTest moves the clock)

        login("Password1!")
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").value("access"));
    }

    @Test
    @DisplayName("A right password in between clears the account's failures")
    void successInBetweenClearsFailures() throws Exception {
        wrongPasswordIsRefusedByKeycloak();
        for (int round = 0; round < 4; round++) {
            for (int i = 0; i < 3; i++) login("wrong-pass", "X-Real-IP", "203.0.113." + round);
            login("Password1!", "X-Real-IP", "203.0.113." + round).andExpect(status().isOk());
        }
        login("wrong-pass", "X-Real-IP", "203.0.113.200").andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("A forged X-Forwarded-For does not give a guesser a new counter per request")
    void forgedForwardedForIsCountedOnTheRealAddress() throws Exception {
        when(tokens.passwordGrant(eq(REALM), anyString(), eq("wrong-pass")))
                .thenThrow(new KeycloakTokenClient.PasswordGrantException("invalid_grant", 401));
        // Ten accounts, a different invented first address each time; the proxy
        // appends the address it really saw, which is always the same one.
        for (int i = 0; i < 10; i++) {
            mockMvc.perform(post("/public/users/login").contentType(MediaType.APPLICATION_JSON)
                            .header("X-Forwarded-For", "10.9.8." + i + ", 198.51.100.9")
                            .content("""
                                    {"username":"victim%d@example.com","password":"wrong-pass","appId":"ivy"}
                                    """.formatted(i)))
                    .andExpect(status().isUnauthorized());
        }

        mockMvc.perform(post("/public/users/login").contentType(MediaType.APPLICATION_JSON)
                        .header("X-Forwarded-For", "10.9.8.77, 198.51.100.9")
                        .content("""
                                {"username":"another@example.com","password":"wrong-pass","appId":"ivy"}
                                """))
                .andExpect(status().isTooManyRequests());
        // Somebody else, from another address, is not affected.
        mockMvc.perform(post("/public/users/login").contentType(MediaType.APPLICATION_JSON)
                        .header("X-Forwarded-For", "198.51.100.10")
                        .content("""
                                {"username":"another@example.com","password":"wrong-pass","appId":"ivy"}
                                """))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("Keycloak being down is still a 401, but is not counted as wrong passwords")
    void keycloakOutageDoesNotLockAnybody() throws Exception {
        when(tokens.passwordGrant(REALM, EMAIL, "Password1!"))
                .thenThrow(new KeycloakTokenClient.PasswordGrantException("Network failure", 0));
        for (int i = 0; i < 15; i++) {
            login("Password1!")
                    .andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.data.errorCode").value("AUTHN_FAILED"));
        }
    }

    @Test
    @DisplayName("Change password counts wrong current passwords on the same lock as sign-in")
    void changePasswordSharesTheLoginLock() throws Exception {
        wrongPasswordIsRefusedByKeycloak();
        String body = """
                {"email":"%s","currentPassword":"wrong-pass","newPassword":"NewPassword1!","appId":"ivy"}
                """.formatted(EMAIL);
        for (int i = 0; i < 10; i++) {
            postJson("/public/users/change-password", body).andExpect(status().isUnauthorized());
        }

        postJson("/public/users/change-password", body).andExpect(status().isTooManyRequests());
        login("Password1!").andExpect(status().isTooManyRequests());
    }
}
