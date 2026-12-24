package zm.iam.publicauth;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.github.benmanes.caffeine.cache.Ticker;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Counters in front of the public auth endpoints. Same pattern as
 * {@link zm.iam.security.provisioning.ProvisioningRateLimiter}: Caffeine's
 * {@code expireAfterWrite} gives the window (it starts at the first attempt
 * and is not pushed forward by later ones), an atomic counter the increment.
 *
 * <ul>
 *   <li>Per minute, per IP and per e-mail: register and the two "send me a
 *       code" requests ({@link #isBlocked} / {@link #recordAttempt}).</li>
 *   <li>Per {@link #CONFIRM_WINDOW}, per IP and per e-mail: entering a code
 *       ({@link #tryConfirm}).</li>
 *   <li>Per lock window, per account and per IP: failed sign-ins
 *       ({@link #tryLogin} / {@link #loginSucceeded}). The lock is temporary:
 *       it ends when the window does, never by hand.</li>
 * </ul>
 *
 * <p>The hourly and daily caps on codes per address are not here: they are
 * counted from the {@code verification_codes} rows, so they survive a restart
 * (see {@link VerificationCodeService#mayIssue}).
 *
 * <p>Counters are per IAM instance and are lost on restart.
 */
@Component
public class PublicAuthRateLimiter {

    /** Register: 10 attempts per minute per IP + per email. Higher than
     *  provisioning because humans genuinely typo passwords + emails. */
    public static final int REGISTER_LIMIT = 10;
    public static final int PASSWORD_RESET_LIMIT = 5;
    public static final int VERIFY_RESEND_LIMIT = 5;
    private static final Duration WINDOW = Duration.ofMinutes(1);

    /** Entering a code: 10 tries per 15 minutes per IP and per e-mail. A code
     *  itself dies after {@link VerificationCodeService#MAX_ATTEMPTS} misses;
     *  this stops one address trying the codes of many accounts. */
    public static final int CONFIRM_LIMIT = 10;
    static final Duration CONFIRM_WINDOW = Duration.ofMinutes(15);

    private final int loginAccountLimit;
    private final int loginIpLimit;

    private final Cache<String, AtomicInteger> ipCache;
    private final Cache<String, AtomicInteger> emailCache;
    private final Cache<String, AtomicInteger> confirmCache;
    private final Cache<String, AtomicInteger> loginCache;

    /** The defaults: 10 failed sign-ins per 15 minutes, per account and per IP. */
    public PublicAuthRateLimiter() {
        this(new PublicAuthProperties());
    }

    @Autowired
    public PublicAuthRateLimiter(PublicAuthProperties props) {
        this(props, Ticker.systemTicker());
    }

    /** With the clock the windows are measured on, so a test can move it. */
    PublicAuthRateLimiter(PublicAuthProperties props, Ticker ticker) {
        this.loginAccountLimit = props.getLoginMaxFailuresPerAccount();
        this.loginIpLimit = props.getLoginMaxFailuresPerIp();
        this.ipCache = cache(WINDOW, ticker);
        this.emailCache = cache(WINDOW, ticker);
        this.confirmCache = cache(CONFIRM_WINDOW, ticker);
        this.loginCache = cache(Duration.ofMinutes(props.getLoginLockMinutes()), ticker);
    }

    private static Cache<String, AtomicInteger> cache(Duration window, Ticker ticker) {
        return Caffeine.newBuilder().expireAfterWrite(window).maximumSize(10_000).ticker(ticker).build();
    }

    // ── per minute: register, code requests ──────────────────────

    public boolean isBlocked(String key, String clientIp, String email, int limit) {
        AtomicInteger ipCount = ipCache.getIfPresent(key + "|ip|" + clientIp);
        AtomicInteger emailCount = emailCache.getIfPresent(key + "|email|" + normalise(email));
        return (ipCount != null && ipCount.get() >= limit)
                || (emailCount != null && emailCount.get() >= limit);
    }

    public void recordAttempt(String key, String clientIp, String email) {
        ipCache.get(key + "|ip|" + clientIp, k -> new AtomicInteger(0)).incrementAndGet();
        emailCache.get(key + "|email|" + normalise(email), k -> new AtomicInteger(0)).incrementAndGet();
    }

    // ── entering a code ──────────────────────────────────────────

    /**
     * Counts one try at entering a code and says whether it may go on. Count
     * and check are one step, so parallel requests cannot all slip under the
     * limit together.
     */
    public boolean tryConfirm(String key, String clientIp, String email) {
        boolean ipOk = take(confirmCache, key + "|ip|" + clientIp) <= CONFIRM_LIMIT;
        boolean emailOk = take(confirmCache, key + "|email|" + normalise(email)) <= CONFIRM_LIMIT;
        return ipOk && emailOk;
    }

    // ── sign-in ──────────────────────────────────────────────────

    /**
     * Counts one sign-in try for the account and the address, before the
     * password is checked, and says whether it may go on. A try that turns
     * out right is taken back with {@link #loginSucceeded}; one that fails
     * stays counted. Refused once either counter is over its limit.
     */
    public boolean tryLogin(String realm, String clientIp, String account) {
        boolean accountOk = take(loginCache, accountKey(realm, account)) <= loginAccountLimit;
        boolean ipOk = take(loginCache, ipKey(clientIp)) <= loginIpLimit;
        return accountOk && ipOk;
    }

    /**
     * The password was right: the account starts clean again. The address
     * only gets this one try back, so signing in to an own account does not
     * wipe the count of guesses made at other accounts.
     */
    public void loginSucceeded(String realm, String clientIp, String account) {
        loginCache.invalidate(accountKey(realm, account));
        giveBack(ipKey(clientIp));
    }

    /** The try ended without a verdict on the password (an error on our side). */
    public void loginNotJudged(String realm, String clientIp, String account) {
        giveBack(accountKey(realm, account));
        giveBack(ipKey(clientIp));
    }

    private void giveBack(String key) {
        AtomicInteger count = loginCache.getIfPresent(key);
        if (count != null) count.updateAndGet(n -> Math.max(0, n - 1));
    }

    private static int take(Cache<String, AtomicInteger> cache, String key) {
        return cache.get(key, k -> new AtomicInteger(0)).incrementAndGet();
    }

    private static String accountKey(String realm, String account) {
        return "account|" + realm + "|" + normalise(account);
    }

    private static String ipKey(String clientIp) {
        return "ip|" + clientIp;
    }

    /** "Ana@Example.com " and "ana@example.com" are one account, so one counter. */
    private static String normalise(String email) {
        return email == null ? "" : email.trim().toLowerCase(Locale.ROOT);
    }

    /** Test hook — clear counters between test methods. */
    public void reset() {
        ipCache.invalidateAll();
        emailCache.invalidateAll();
        confirmCache.invalidateAll();
        loginCache.invalidateAll();
    }
}
