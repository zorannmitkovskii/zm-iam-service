package zm.iam.publicauth.mail;

import org.springframework.core.env.Environment;

import java.util.Locale;

/**
 * How public-auth mails leave IAM, from {@code iam.notifications.mode}.
 *
 * <p>While the Kafka path still exists, an unset mode with
 * {@code iam.notifications.via-events=true} means {@link #EVENTS}, so a new
 * image behaves as the old one until the mode is set.
 */
public enum NotificationMode {

    /** Writes the mail to the log and sends nothing. Local work and tests only. */
    LOG,
    /** Kafka event to zm-notification-service. The old path, kept as a way back. */
    EVENTS,
    /** Durable queue in iam_db, sent straight to ZeptoMail. */
    DIRECT;

    public static final String MODE_PROPERTY = "iam.notifications.mode";
    public static final String VIA_EVENTS_PROPERTY = "iam.notifications.via-events";

    public static NotificationMode resolve(Environment env) {
        String mode = env.getProperty(MODE_PROPERTY, "").trim();
        if (mode.isEmpty()) {
            return env.getProperty(VIA_EVENTS_PROPERTY, Boolean.class, false) ? EVENTS : LOG;
        }
        try {
            return valueOf(mode.toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException(
                    MODE_PROPERTY + " must be log, events or direct, but is '" + mode + "'");
        }
    }
}
