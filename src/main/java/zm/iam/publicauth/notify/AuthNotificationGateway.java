package zm.iam.publicauth.notify;

/**
 * How public-auth flows deliver their transactional emails. Three impls,
 * chosen by {@code iam.notifications.mode}:
 * <ul>
 *   <li>{@code direct} — {@code DirectAuthNotificationGateway}: a durable
 *       queue in iam_db, sent straight to ZeptoMail. Production.</li>
 *   <li>{@code log} — {@link LocalEmailAuthNotificationGateway}: writes the
 *       mail to the log. Local work and tests; the default.</li>
 *   <li>{@code events} — {@link EventAuthNotificationGateway}: Kafka event to
 *       zm-notification-service. The old path, kept as a way back.</li>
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

    /**
     * Tells the owner that somebody signed up with their address, which
     * already has an account. The sign-up screen itself never says so.
     *
     * @param lang the person's language (mk, sq, en); null means English
     */
    void accountExists(String realm, String toEmail, String lang);
}
