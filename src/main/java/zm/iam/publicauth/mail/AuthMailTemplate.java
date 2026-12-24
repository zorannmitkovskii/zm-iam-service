package zm.iam.publicauth.mail;

/** The mails public-auth sends. Names match the old Kafka template ids. */
public enum AuthMailTemplate {
    EMAIL_VERIFICATION(true),
    PASSWORD_RESET(true),
    PASSWORD_CHANGED(false),
    ACCOUNT_EXISTS(false);

    private final boolean carriesCode;

    AuthMailTemplate(boolean carriesCode) {
        this.carriesCode = carriesCode;
    }

    /** A mail with a code is useless once the code has expired. */
    public boolean carriesCode() {
        return carriesCode;
    }
}
