package zm.iam.publicauth.mail;

import lombok.extern.slf4j.Slf4j;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import zm.iam.publicauth.VerificationCodeService;
import zm.iam.publicauth.notify.AuthNotificationGateway;

import java.time.Clock;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.UUID;
import java.util.concurrent.Executor;

/**
 * Sends public-auth mails from IAM itself: the mail is written to
 * {@code auth_mail_queue} and sent to ZeptoMail on another thread, so the
 * person's request never waits for ZeptoMail and a mail survives a restart
 * or a short ZeptoMail outage.
 */
@Slf4j
public class DirectAuthNotificationGateway implements AuthNotificationGateway {

    static final Duration CODE_LIFE = Duration.ofMinutes(VerificationCodeService.CODE_TTL_MINUTES);
    static final Duration NOTICE_LIFE = Duration.ofHours(24);

    private final AuthMailQueue queue;
    private final AuthMailSender sender;
    private final Executor executor;
    private final Clock clock;

    public DirectAuthNotificationGateway(AuthMailQueue queue, AuthMailSender sender,
                                         Executor executor, Clock clock) {
        this.queue = queue;
        this.sender = sender;
        this.executor = executor;
        this.clock = clock;
    }

    @Override
    public void emailVerification(String realm, String toEmail, String code, String lang) {
        submit(AuthMailTemplate.EMAIL_VERIFICATION, realm, toEmail, code, lang, CODE_LIFE);
    }

    @Override
    public void passwordReset(String realm, String toEmail, String code, String lang) {
        submit(AuthMailTemplate.PASSWORD_RESET, realm, toEmail, code, lang, CODE_LIFE);
    }

    @Override
    public void passwordChanged(String realm, String toEmail, String lang) {
        submit(AuthMailTemplate.PASSWORD_CHANGED, realm, toEmail, null, lang, NOTICE_LIFE);
    }

    @Override
    public void accountExists(String realm, String toEmail, String lang) {
        submit(AuthMailTemplate.ACCOUNT_EXISTS, realm, toEmail, null, lang, NOTICE_LIFE);
    }

    private void submit(AuthMailTemplate template, String realm, String toEmail, String code,
                        String lang, Duration life) {
        OffsetDateTime now = OffsetDateTime.now(clock);
        UUID id = queue.enqueue(template, realm, toEmail, lang, code, now, now.plus(life));
        log.debug("[AuthMail] id={} template={} realm={} QUEUED", id, template, realm);
        if (TransactionSynchronizationManager.isSynchronizationActive()) {
            // The row is not visible to the sending thread until the caller commits.
            TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
                @Override
                public void afterCommit() {
                    sendSoon(id);
                }
            });
        } else {
            sendSoon(id);
        }
    }

    private void sendSoon(UUID id) {
        try {
            executor.execute(() -> sender.sendNow(id));
        } catch (RuntimeException e) {
            // Executor full or shutting down: the timer sends it within seconds.
            log.warn("[AuthMail] id={} left for the timer: {}", id, e.getClass().getSimpleName());
        }
    }
}
