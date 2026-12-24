package zm.iam.publicauth.mail;

import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;

import java.time.Clock;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.UUID;

/**
 * Empties {@code auth_mail_queue}: one mail right after it is written
 * ({@link #sendNow}), and whatever is left on a timer ({@link #drain}).
 *
 * <p>Logs the row id, template, realm, outcome and attempt number. Never the
 * code, the subject, the body or the address.
 */
@Slf4j
public class AuthMailSender {

    static final int BATCH = 20;
    static final int MAX_PER_RUN = 200;
    static final Duration FAILED_KEPT_FOR = Duration.ofHours(24);

    /** Wait before attempt 2, 3, 4, ...; after the last entry the tail repeats. */
    private static final List<Duration> CODE_DELAYS = List.of(
            Duration.ofSeconds(5), Duration.ofSeconds(15), Duration.ofSeconds(30),
            Duration.ofMinutes(1), Duration.ofMinutes(2), Duration.ofMinutes(5));
    private static final List<Duration> NOTICE_DELAYS = List.of(
            Duration.ofSeconds(5), Duration.ofSeconds(15), Duration.ofSeconds(30),
            Duration.ofMinutes(1), Duration.ofMinutes(2), Duration.ofMinutes(5),
            Duration.ofMinutes(30), Duration.ofHours(1));

    private final AuthMailQueue queue;
    private final ZeptoMailClient zepto;
    private final Clock clock;

    public AuthMailSender(AuthMailQueue queue, ZeptoMailClient zepto, Clock clock) {
        this.queue = queue;
        this.zepto = zepto;
        this.clock = clock;
    }

    /** Sends this mail if nobody else has taken it. */
    public void sendNow(UUID id) {
        try {
            queue.claim(id, now()).ifPresent(this::process);
        } catch (RuntimeException e) {
            // The row stays; the timer takes it when its reservation runs out.
            log.warn("[AuthMail] id={} not sent right away: {}", id, e.getClass().getSimpleName());
        }
    }

    @Scheduled(fixedDelayString = "${iam.notifications.queue.delay-ms:5000}",
            initialDelayString = "${iam.notifications.queue.delay-ms:5000}")
    public void drain() {
        int done = 0;
        while (done < MAX_PER_RUN) {
            List<QueuedMail> batch = queue.claimDue(BATCH, now());
            if (batch.isEmpty()) return;
            batch.forEach(this::process);
            done += batch.size();
        }
    }

    @Scheduled(cron = "${iam.notifications.queue.purge-cron:0 7 * * * *}")
    public void purge() {
        int gone = queue.purgeFailedCreatedBefore(now().minus(FAILED_KEPT_FOR));
        if (gone > 0) {
            log.info("[AuthMail] Removed {} failed mail(s) older than 24 hours", gone);
        }
    }

    private void process(QueuedMail mail) {
        int attempt = mail.attempts() + 1;
        try {
            if (!now().isBefore(mail.expiresAt())) {
                giveUp(mail, mail.attempts(), "expired before it could be sent");
                return;
            }
            RenderedMail rendered = AuthMailTemplates.render(
                    mail.template(), mail.realm(), mail.code(), mail.lang());
            MailSendResult result = zepto.send(mail.toAddress(), rendered.subject(), rendered.htmlBody());
            switch (result.kind()) {
                case SENT -> {
                    queue.delete(mail.id());
                    log.info("[AuthMail] id={} template={} realm={} SENT attempt={}",
                            mail.id(), mail.template(), mail.realm(), attempt);
                }
                case PERMANENT -> giveUp(mail, attempt, result.detail());
                case TEMPORARY -> retry(mail, attempt, result.detail());
            }
        } catch (RuntimeException e) {
            giveUp(mail, attempt, "not sendable: " + e.getClass().getSimpleName());
        }
    }

    private void retry(QueuedMail mail, int attempt, String detail) {
        OffsetDateTime next = now().plus(delayAfter(mail.template(), attempt));
        if (!next.isBefore(mail.expiresAt())) {
            // No point in keeping a code in the table past its life.
            giveUp(mail, attempt, detail);
            return;
        }
        queue.retryAt(mail.id(), attempt, next, detail);
        log.warn("[AuthMail] id={} template={} realm={} RETRY attempt={} reason={}",
                mail.id(), mail.template(), mail.realm(), attempt, statusOnly(detail));
    }

    private void giveUp(QueuedMail mail, int attempts, String detail) {
        queue.fail(mail.id(), attempts, detail);
        log.error("[AuthMail] id={} template={} realm={} FAILED attempts={} reason={}",
                mail.id(), mail.template(), mail.realm(), attempts, statusOnly(detail));
    }

    static Duration delayAfter(AuthMailTemplate template, int attempt) {
        List<Duration> delays = template.carriesCode() ? CODE_DELAYS : NOTICE_DELAYS;
        return delays.get(Math.min(Math.max(attempt, 1), delays.size()) - 1);
    }

    /** The part before ZeptoMail's own text: enough for a log line; the rest is in last_error. */
    private static String statusOnly(String detail) {
        if (detail == null) return "";
        int colon = detail.indexOf(':');
        return colon < 0 ? detail : detail.substring(0, colon);
    }

    private OffsetDateTime now() {
        return OffsetDateTime.now(clock);
    }
}
