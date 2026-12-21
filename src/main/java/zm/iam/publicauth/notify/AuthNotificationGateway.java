package zm.iam.publicauth.notify;

/**
 * How public-auth flows deliver their transactional emails. Two impls,
 * chosen by {@code iam.notifications.via-events}:
 * <ul>
 *   <li>{@link EventAuthNotificationGateway} — emits a Kafka event to
 *       zm-notification-service (async, non-blocking). The target state.</li>
 *   <li>{@link LocalEmailAuthNotificationGateway} — sends inline via the
 *       local {@code EmailSender}. Fallback until Kafka + the notification
 *       service are live in an environment.</li>
 * </ul>
 */
public interface AuthNotificationGateway {

    /** @param lang the person's language (mk, sq, en); null means English */
    void emailVerification(String realm, String toEmail, String code, String lang);

    /** @param lang the person's language (mk, sq, en); null means English */
    void passwordReset(String realm, String toEmail, String code, String lang);

    /**
     * Tells the owner their password was changed, and what to do if it was not
     * them. Never carries the password.
     *
     * @param lang the person's language (mk, sq, en); null means English
     */
    void passwordChanged(String realm, String toEmail, String lang);
}
