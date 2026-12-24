package zm.iam.publicauth;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import zm.iam.keycloak.KeycloakAdminApi;
import zm.iam.publicauth.VerificationCodeService.VerifyOutcome;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * IVA-3.1: guesses at one code made at the same moment. Needs the real
 * database, because the thing under test is the row lock: without it every
 * parallel request reads {@code attempts = 0}, each is told "wrong code" and
 * the five allowed guesses become as many as were sent together.
 */
@Testcontainers
@SpringBootTest
class VerificationCodeConcurrencyIT {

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
    }

    private static final String EMAIL = "nova@example.com";
    private static final int PARALLEL = 20;

    @Autowired VerificationCodeService service;
    @Autowired VerificationCodeRepository repository;

    @MockitoBean KeycloakAdminApi keycloak;

    @BeforeEach
    void setUp() {
        repository.deleteAll();
    }

    @Test
    @DisplayName("20 wrong guesses at one code at the same moment: exactly 5 are counted, the rest find it locked")
    void parallelGuessesCannotExceedTheLimit() throws Exception {
        String code = service.issue("event-app", EMAIL, VerificationPurpose.PASSWORD_RESET);
        String wrong = code.equals("000000") ? "111111" : "000000";

        List<VerifyOutcome> outcomes = inParallel(() ->
                service.verify(EMAIL, VerificationPurpose.PASSWORD_RESET, wrong));

        assertThat(repository.findAll()).singleElement()
                .satisfies(row -> assertThat(row.getAttempts()).isEqualTo(VerificationCodeService.MAX_ATTEMPTS));
        // Four are told "wrong", the fifth miss and everything after it "locked".
        assertThat(outcomes).filteredOn(o -> o == VerifyOutcome.MISMATCH)
                .hasSize(VerificationCodeService.MAX_ATTEMPTS - 1);
        assertThat(outcomes).filteredOn(o -> o == VerifyOutcome.LOCKED_OUT)
                .hasSize(PARALLEL - VerificationCodeService.MAX_ATTEMPTS + 1);
        // And the real code is dead with it.
        assertThat(service.verify(EMAIL, VerificationPurpose.PASSWORD_RESET, code))
                .isEqualTo(VerifyOutcome.LOCKED_OUT);
    }

    @Test
    @DisplayName("The right code sent 20 times at the same moment is accepted once")
    void theRightCodeIsConsumedOnce() throws Exception {
        String code = service.issue("event-app", EMAIL, VerificationPurpose.PASSWORD_RESET);

        List<VerifyOutcome> outcomes = inParallel(() ->
                service.verify(EMAIL, VerificationPurpose.PASSWORD_RESET, code));

        assertThat(outcomes).filteredOn(o -> o == VerifyOutcome.OK).hasSize(1);
        assertThat(outcomes).filteredOn(o -> o == VerifyOutcome.NOT_FOUND).hasSize(PARALLEL - 1);
    }

    private static List<VerifyOutcome> inParallel(java.util.concurrent.Callable<VerifyOutcome> call) throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(PARALLEL);
        try {
            CountDownLatch start = new CountDownLatch(1);
            List<Future<VerifyOutcome>> futures = new ArrayList<>();
            for (int i = 0; i < PARALLEL; i++) {
                futures.add(pool.submit(() -> {
                    start.await();
                    return call.call();
                }));
            }
            start.countDown();
            List<VerifyOutcome> outcomes = new ArrayList<>();
            for (Future<VerifyOutcome> f : futures) outcomes.add(f.get(120, TimeUnit.SECONDS));
            return outcomes;
        } finally {
            pool.shutdownNow();
        }
    }
}
