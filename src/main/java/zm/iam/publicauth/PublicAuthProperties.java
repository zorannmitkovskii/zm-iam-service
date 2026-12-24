package zm.iam.publicauth;

import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * Maps incoming public-auth requests to the Keycloak realm they target.
 * Bound from {@code iam.public-auth.*}. Consumed by {@link RealmResolver}.
 *
 * <p>Top-level (not nested in {@code RealmResolver}) on purpose:
 * {@code @ConfigurationPropertiesScan} does not register a
 * {@code @ConfigurationProperties} class whose enclosing class is a
 * {@code @Component}, so nesting it left the bean uncreated at startup.
 */
@Getter
@Setter
@ConfigurationProperties(prefix = "iam.public-auth")
public class PublicAuthProperties {

    /** Origin host → realm. */
    private Map<String, String> originToRealm = new HashMap<>();

    /** Explicit appId (from body) → realm. */
    private Map<String, String> appIdToRealm = new HashMap<>();

    /**
     * Realms where an e-mail signup is signed in straight away, before the
     * address is confirmed: the account is created enabled (e-mail still
     * unverified, the code still sent), and an older signup that never
     * confirmed is let in at login. The app itself decides what needs a
     * confirmed address (the token's {@code email_verified} claim).
     *
     * <p>Empty by default — every realm not named here keeps the old rule:
     * no sign-in until the code is entered.
     */
    private Set<String> unverifiedLoginRealms = new HashSet<>();

    /**
     * Failed sign-ins (and failed "current password" checks) allowed for one
     * account within {@link #loginLockMinutes}; the next try is refused with
     * 429 until the window ends. Never a permanent lock.
     */
    private int loginMaxFailuresPerAccount = 10;

    /**
     * The same, counted on the caller's address over all accounts. Only safe
     * while {@link zm.iam.common.ClientIp} sees the real client address: behind
     * a proxy that hides it, everybody shares one counter.
     */
    private int loginMaxFailuresPerIp = 10;

    /** Length of the window for the two limits above, in minutes. */
    private int loginLockMinutes = 15;

    public boolean allowsUnverifiedLogin(String realm) {
        return realm != null && unverifiedLoginRealms.contains(realm);
    }
}
