-- IVA-2 / TD-09: public-auth mails (verification code, password reset code,
-- "password changed") wait here until ZeptoMail has taken them. Replaces the
-- Kafka topic zm.notifications.v1.
--
-- Rows are short-lived on purpose, because `code` is readable here while
-- verification_codes only keeps a hash:
--   * a sent mail is deleted at once;
--   * a mail with a code that could not be sent goes to FAILED when the code
--     expires (10 min) and its code is cleared;
--   * FAILED rows are deleted 24 hours after they were created.

CREATE TABLE auth_mail_queue (
    id               UUID          PRIMARY KEY DEFAULT gen_random_uuid(),
    template         VARCHAR(32)   NOT NULL,   -- EMAIL_VERIFICATION | PASSWORD_RESET | PASSWORD_CHANGED
    realm            VARCHAR(64)   NOT NULL,
    to_address       VARCHAR(255)  NOT NULL,
    lang             VARCHAR(5),
    code             VARCHAR(16),
    status           VARCHAR(10)   NOT NULL DEFAULT 'PENDING',   -- PENDING | FAILED
    attempts         INTEGER       NOT NULL DEFAULT 0,
    next_attempt_at  TIMESTAMPTZ   NOT NULL,
    expires_at       TIMESTAMPTZ   NOT NULL,
    last_error       VARCHAR(500),
    created_at       TIMESTAMPTZ   NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_auth_mail_queue_status_next
    ON auth_mail_queue (status, next_attempt_at);
