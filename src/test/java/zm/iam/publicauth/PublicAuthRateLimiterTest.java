package zm.iam.publicauth;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Sliding-window semantics for the register / password-reset counter.
 * Same shape as {@link zm.iam.security.provisioning.ProvisioningRateLimiter} —
 * per-IP and per-email counters, either dimension trips the block.
 */
class PublicAuthRateLimiterTest {

    private PublicAuthRateLimiter rl;

    @BeforeEach
    void setUp() {
        rl = new PublicAuthRateLimiter();
    }

    @Test
    @DisplayName("Under the register limit → not blocked")
    void underLimitAllowed() {
        for (int i = 0; i < PublicAuthRateLimiter.REGISTER_LIMIT - 1; i++) {
            rl.recordAttempt("register", "1.2.3.4", "a@b.mk");
        }
        assertThat(rl.isBlocked("register", "1.2.3.4", "a@b.mk",
                PublicAuthRateLimiter.REGISTER_LIMIT)).isFalse();
    }

    @Test
    @DisplayName("At the register limit → blocked")
    void atLimitBlocked() {
        for (int i = 0; i < PublicAuthRateLimiter.REGISTER_LIMIT; i++) {
            rl.recordAttempt("register", "1.2.3.4", "a@b.mk");
        }
        assertThat(rl.isBlocked("register", "1.2.3.4", "a@b.mk",
                PublicAuthRateLimiter.REGISTER_LIMIT)).isTrue();
    }

    @Test
    @DisplayName("Same IP but different email counts EACH — either dimension trips")
    void ipTripsEvenIfEmailChanges() {
        for (int i = 0; i < PublicAuthRateLimiter.REGISTER_LIMIT; i++) {
            rl.recordAttempt("register", "1.2.3.4", "a" + i + "@b.mk");
        }
        // Same IP, fresh email → still blocked because ip counter maxed.
        assertThat(rl.isBlocked("register", "1.2.3.4", "brand-new@b.mk",
                PublicAuthRateLimiter.REGISTER_LIMIT)).isTrue();
    }

    @Test
    @DisplayName("Same email from different IPs — email dimension trips")
    void emailTripsEvenIfIpRotates() {
        for (int i = 0; i < PublicAuthRateLimiter.REGISTER_LIMIT; i++) {
            rl.recordAttempt("register", "1.2.3." + i, "a@b.mk");
        }
        assertThat(rl.isBlocked("register", "9.9.9.9", "a@b.mk",
                PublicAuthRateLimiter.REGISTER_LIMIT)).isTrue();
    }

    @Test
    @DisplayName("Different key namespaces (register vs pwreset) share nothing")
    void keysAreNamespaced() {
        for (int i = 0; i < PublicAuthRateLimiter.REGISTER_LIMIT; i++) {
            rl.recordAttempt("register", "1.2.3.4", "a@b.mk");
        }
        assertThat(rl.isBlocked("pwreset", "1.2.3.4", "a@b.mk",
                PublicAuthRateLimiter.PASSWORD_RESET_LIMIT)).isFalse();
    }

    @Test
    @DisplayName("E-mail counters ignore case and spaces: one address, one counter")
    void emailCaseDoesNotOpenANewCounter() {
        for (int i = 0; i < PublicAuthRateLimiter.PASSWORD_RESET_LIMIT; i++) {
            rl.recordAttempt("pwreset", "1.2.3." + i, i % 2 == 0 ? "Ana@B.mk" : " ana@b.MK ");
        }
        assertThat(rl.isBlocked("pwreset", "9.9.9.9", "ana@b.mk",
                PublicAuthRateLimiter.PASSWORD_RESET_LIMIT)).isTrue();
    }

    // ── entering a code ───────────────────────────────────────────

    @Test
    @DisplayName("Entering a code: the 11th try for one e-mail is refused, whatever the IP")
    void confirmLimitedPerEmail() {
        for (int i = 0; i < PublicAuthRateLimiter.CONFIRM_LIMIT; i++) {
            assertThat(rl.tryConfirm("pwreset-confirm", "1.2.3." + i, "a@b.mk")).isTrue();
        }
        assertThat(rl.tryConfirm("pwreset-confirm", "9.9.9.9", "a@b.mk")).isFalse();
    }

    @Test
    @DisplayName("Entering a code: the 11th try from one IP is refused, whatever the e-mail")
    void confirmLimitedPerIp() {
        for (int i = 0; i < PublicAuthRateLimiter.CONFIRM_LIMIT; i++) {
            assertThat(rl.tryConfirm("pwreset-confirm", "1.2.3.4", "a" + i + "@b.mk")).isTrue();
        }
        assertThat(rl.tryConfirm("pwreset-confirm", "1.2.3.4", "new@b.mk")).isFalse();
    }

    @Test
    @DisplayName("Entering a code: 40 tries in parallel let exactly 10 through")
    void confirmLimitHoldsInParallel() throws Exception {
        int threads = 40;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch start = new CountDownLatch(1);
        AtomicInteger allowed = new AtomicInteger();
        List<Future<?>> all = new ArrayList<>();
        for (int i = 0; i < threads; i++) {
            String ip = "1.2.3." + i;
            all.add(pool.submit(() -> {
                start.await();
                if (rl.tryConfirm("verify-email", ip, "a@b.mk")) allowed.incrementAndGet();
                return null;
            }));
        }
        start.countDown();
        for (Future<?> f : all) f.get(10, TimeUnit.SECONDS);
        pool.shutdownNow();

        assertThat(allowed.get()).isEqualTo(PublicAuthRateLimiter.CONFIRM_LIMIT);
    }

    // ── sign-in ───────────────────────────────────────────────────

    @Test
    @DisplayName("Sign-in: 10 failures for one account, then the next try is refused")
    void loginLockedAfterTenFailures() {
        for (int i = 0; i < 10; i++) {
            assertThat(rl.tryLogin("event-app", "1.2.3." + i, "a@b.mk")).isTrue();   // each one fails
        }
        assertThat(rl.tryLogin("event-app", "9.9.9.9", "A@b.mk")).isFalse();
        // Another account from another address is not touched.
        assertThat(rl.tryLogin("event-app", "8.8.8.8", "other@b.mk")).isTrue();
    }

    @Test
    @DisplayName("Sign-in: 10 failures from one IP over many accounts, then that IP is refused")
    void loginLockedPerIp() {
        for (int i = 0; i < 10; i++) {
            assertThat(rl.tryLogin("event-app", "1.2.3.4", "a" + i + "@b.mk")).isTrue();
        }
        assertThat(rl.tryLogin("event-app", "1.2.3.4", "fresh@b.mk")).isFalse();
    }

    @Test
    @DisplayName("Sign-in: the right password clears the account's failures")
    void successClearsTheAccount() {
        for (int i = 0; i < 9; i++) rl.tryLogin("event-app", "1.2.3." + i, "a@b.mk");
        assertThat(rl.tryLogin("event-app", "1.2.3.4", "a@b.mk")).isTrue();
        rl.loginSucceeded("event-app", "1.2.3.4", "a@b.mk");

        for (int i = 0; i < 10; i++) {
            assertThat(rl.tryLogin("event-app", "2.2.2." + i, "a@b.mk")).isTrue();
        }
    }

    @Test
    @DisplayName("Sign-in: signing in to an own account does not wipe the IP's count of guesses")
    void successGivesTheIpOnlyItsOwnTryBack() {
        for (int i = 0; i < 9; i++) rl.tryLogin("event-app", "1.2.3.4", "victim" + i + "@b.mk");
        rl.tryLogin("event-app", "1.2.3.4", "own@b.mk");
        rl.loginSucceeded("event-app", "1.2.3.4", "own@b.mk");

        assertThat(rl.tryLogin("event-app", "1.2.3.4", "victim9@b.mk")).isTrue();    // the 10th failure
        assertThat(rl.tryLogin("event-app", "1.2.3.4", "victim10@b.mk")).isFalse();
    }

    @Test
    @DisplayName("Sign-in: a try that ended in an error of ours is not counted")
    void notJudgedIsNotCounted() {
        for (int i = 0; i < 30; i++) {
            assertThat(rl.tryLogin("event-app", "1.2.3.4", "a@b.mk")).isTrue();
            rl.loginNotJudged("event-app", "1.2.3.4", "a@b.mk");
        }
    }

    @Test
    @DisplayName("Sign-in: the lock is temporary, it ends 15 minutes after the first failure")
    void lockEndsWithTheWindow() {
        AtomicLong nanos = new AtomicLong();
        PublicAuthRateLimiter timed = new PublicAuthRateLimiter(new PublicAuthProperties(), nanos::get);
        for (int i = 0; i < 10; i++) timed.tryLogin("event-app", "1.2.3.4", "a@b.mk");
        assertThat(timed.tryLogin("event-app", "1.2.3.4", "a@b.mk")).isFalse();

        nanos.addAndGet(Duration.ofMinutes(14).toNanos());
        assertThat(timed.tryLogin("event-app", "1.2.3.4", "a@b.mk")).isFalse();

        nanos.addAndGet(Duration.ofMinutes(1).plusSeconds(1).toNanos());
        assertThat(timed.tryLogin("event-app", "1.2.3.4", "a@b.mk")).isTrue();
    }

    @Test
    @DisplayName("Sign-in: the limits come from the properties")
    void limitsAreConfigurable() {
        PublicAuthProperties props = new PublicAuthProperties();
        props.setLoginMaxFailuresPerAccount(2);
        props.setLoginMaxFailuresPerIp(100);
        PublicAuthRateLimiter strict = new PublicAuthRateLimiter(props);

        assertThat(strict.tryLogin("event-app", "1.2.3.4", "a@b.mk")).isTrue();
        assertThat(strict.tryLogin("event-app", "1.2.3.4", "a@b.mk")).isTrue();
        assertThat(strict.tryLogin("event-app", "1.2.3.4", "a@b.mk")).isFalse();
    }

    @Test
    @DisplayName("reset() drops all counters (test hygiene)")
    void resetClears() {
        for (int i = 0; i < PublicAuthRateLimiter.REGISTER_LIMIT; i++) {
            rl.recordAttempt("register", "1.2.3.4", "a@b.mk");
        }
        rl.reset();
        assertThat(rl.isBlocked("register", "1.2.3.4", "a@b.mk",
                PublicAuthRateLimiter.REGISTER_LIMIT)).isFalse();
    }
}
