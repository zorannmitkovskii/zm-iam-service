package zm.iam.publicauth;

/**
 * Boundary for outbound transactional email. The only implementation left
 * is {@link LoggingEmailSender} (writes an INFO line so local dev + tests can
 * read the code without a real provider). REAL delivery moved out of IAM to
 * zm-notification-service — IAM emits a Kafka event via
 * {@link zm.iam.publicauth.notify.EventAuthNotificationGateway}; this sender
 * is only the no-Kafka fallback.
 *
 * <p>Templates are realm-aware ({@link EmailTemplate#brand} carries the
 * app name/link overrides). Ivy sees the same subject lines it sees
 * today so users don't notice the migration.
 */
public interface EmailSender {

    void send(String realm, String toEmail, EmailTemplate template);

    /** Placeholder for the (subject, body, brand) triple. Real
     *  implementation gets richer (HTML + text alternatives, links). */
    record EmailTemplate(String subject, String body, String brand) {

        public static EmailTemplate verificationCode(String code, String brand) {
            return new EmailTemplate(
                    "Your " + brand + " verification code",
                    "Your verification code is: " + code + "\n\nIt expires in 10 minutes.",
                    brand);
        }

        public static EmailTemplate passwordChanged(String brand) {
            return new EmailTemplate(
                    "Your " + brand + " password was changed",
                    "The password of your account was just changed. If this was not you, "
                            + "choose \"Forgot password\" on the sign-in page right away.",
                    brand);
        }

        public static EmailTemplate accountExists(String brand) {
            return new EmailTemplate(
                    "You already have an account at " + brand,
                    "Somebody tried to sign up with this address, and it already has an account. "
                            + "If it was you, sign in or choose \"Forgot password\".",
                    brand);
        }

        public static EmailTemplate passwordResetCode(String code, String brand) {
            return new EmailTemplate(
                    "Reset your " + brand + " password",
                    "To reset your password, enter this code: " + code
                            + "\n\nIt expires in 10 minutes. If you didn't request a reset, ignore this email.",
                    brand);
        }
    }
}
