package zm.iam.publicauth.mail;

import lombok.extern.slf4j.Slf4j;
import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

/**
 * Stops the service from starting in a state where codes cannot reach people:
 * {@code direct} without a ZeptoMail token, or {@code log} (which writes the
 * code to the log and sends nothing) on production.
 */
@Slf4j
@Component
public class NotificationModeGuard {

    public NotificationModeGuard(Environment env, AuthMailProperties props) {
        NotificationMode mode = NotificationMode.resolve(env);
        check(mode, env.acceptsProfiles(Profiles.of("prod")), props.getZepto().getToken());
        log.info("[AuthMail] Notification mode: {}", mode);
    }

    static void check(NotificationMode mode, boolean prod, String zeptoToken) {
        if (mode == NotificationMode.DIRECT && !StringUtils.hasText(zeptoToken)) {
            throw new IllegalStateException(
                    "iam.notifications.mode=direct needs ZEPTO_TOKEN; without it no code can be sent");
        }
        if (mode == NotificationMode.LOG && prod) {
            throw new IllegalStateException(
                    "iam.notifications.mode=log is not allowed in the prod profile: "
                            + "it writes codes to the log and sends nothing. Set IAM_NOTIFICATIONS_MODE=direct");
        }
    }
}
