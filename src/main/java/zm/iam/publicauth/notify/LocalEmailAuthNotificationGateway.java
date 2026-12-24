package zm.iam.publicauth.notify;

import org.springframework.stereotype.Component;
import zm.iam.publicauth.EmailSender;
import zm.iam.publicauth.mail.ConditionalOnNotificationMode;
import zm.iam.publicauth.mail.NotificationMode;

/**
 * Writes the mail to the log via {@link EmailSender} and sends nothing. For
 * local work and tests: {@code iam.notifications.mode=log} (the default).
 * Refused in the prod profile, see {@code NotificationModeGuard}.
 */
@Component
@ConditionalOnNotificationMode(NotificationMode.LOG)
public class LocalEmailAuthNotificationGateway implements AuthNotificationGateway {

    private final EmailSender email;

    public LocalEmailAuthNotificationGateway(EmailSender email) {
        this.email = email;
    }

    @Override
    public void emailVerification(String realm, String toEmail, String code, String lang) {
        // Only logs (see LoggingEmailSender): the language matters where the
        // mail is really sent, in DirectAuthNotificationGateway.
        email.send(realm, toEmail, EmailSender.EmailTemplate.verificationCode(code, brandFor(realm)));
    }

    @Override
    public void passwordReset(String realm, String toEmail, String code, String lang) {
        email.send(realm, toEmail, EmailSender.EmailTemplate.passwordResetCode(code, brandFor(realm)));
    }

    @Override
    public void passwordChanged(String realm, String toEmail, String lang) {
        email.send(realm, toEmail, EmailSender.EmailTemplate.passwordChanged(brandFor(realm)));
    }

    @Override
    public void accountExists(String realm, String toEmail, String lang) {
        email.send(realm, toEmail, EmailSender.EmailTemplate.accountExists(brandFor(realm)));
    }

    private static String brandFor(String realm) {
        return "event-app".equals(realm) ? "Ivy Events" : realm;
    }
}
