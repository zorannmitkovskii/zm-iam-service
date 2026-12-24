package zm.iam.publicauth.mail;

import java.time.OffsetDateTime;
import java.util.UUID;

/** One row of {@code auth_mail_queue}, as claimed for sending. */
public record QueuedMail(UUID id,
                         AuthMailTemplate template,
                         String realm,
                         String toAddress,
                         String lang,
                         String code,
                         int attempts,
                         OffsetDateTime expiresAt,
                         OffsetDateTime createdAt) {

    /** Never the code or the address: this is what ends up in logs. */
    @Override
    public String toString() {
        return "QueuedMail[id=" + id + ", template=" + template + ", realm=" + realm
                + ", attempts=" + attempts + "]";
    }
}
