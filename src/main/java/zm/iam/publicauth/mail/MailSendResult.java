package zm.iam.publicauth.mail;

/**
 * What ZeptoMail said. {@code detail} is a status and a short piece of its
 * answer, never anything from the mail itself.
 */
public record MailSendResult(Kind kind, String detail) {

    public enum Kind {
        SENT,
        /** Worth another try: timeout, network, 5xx, 408, 429, and 401/403 (a key being rotated). */
        TEMPORARY,
        /** ZeptoMail refuses this mail as it is (400, 422). */
        PERMANENT
    }

    static MailSendResult sent() {
        return new MailSendResult(Kind.SENT, null);
    }

    static MailSendResult temporary(String detail) {
        return new MailSendResult(Kind.TEMPORARY, detail);
    }

    static MailSendResult permanent(String detail) {
        return new MailSendResult(Kind.PERMANENT, detail);
    }
}
