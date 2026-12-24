package zm.iam.publicauth.mail;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

import javax.sql.DataSource;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;

/**
 * The table {@code auth_mail_queue}. Every method is one SQL statement, so
 * each is atomic by itself and the queue needs no transaction of its own.
 *
 * <p>Claiming pushes {@code next_attempt_at} forward (a reservation), so the
 * thread that sends right after a request and the scheduled task can never
 * hold the same row; {@code SKIP LOCKED} keeps that true for two instances.
 * A row reserved by an instance that died is picked up when the reservation
 * runs out.
 */
public class AuthMailQueue {

    static final Duration RESERVATION = Duration.ofMinutes(2);
    private static final int ERROR_LENGTH = 500;
    private static final int LANG_LENGTH = 5;

    private static final String COLUMNS =
            "id, template, realm, to_address, lang, code, attempts, expires_at, created_at";

    private static final RowMapper<QueuedMail> ROW = (rs, n) -> new QueuedMail(
            rs.getObject("id", UUID.class),
            AuthMailTemplate.valueOf(rs.getString("template")),
            rs.getString("realm"),
            rs.getString("to_address"),
            rs.getString("lang"),
            rs.getString("code"),
            rs.getInt("attempts"),
            rs.getObject("expires_at", OffsetDateTime.class),
            rs.getObject("created_at", OffsetDateTime.class));

    private final JdbcTemplate jdbc;

    public AuthMailQueue(DataSource dataSource) {
        this.jdbc = new JdbcTemplate(dataSource);
    }

    /**
     * Adds a mail and drops older unsent mails of the same kind for the same
     * address: only the newest code works, so the older mail would only
     * confuse. Joins the caller's transaction when there is one.
     */
    public UUID enqueue(AuthMailTemplate template, String realm, String toAddress, String lang,
                        String code, OffsetDateTime now, OffsetDateTime expiresAt) {
        UUID id = UUID.randomUUID();
        jdbc.update("""
                WITH older AS (
                    DELETE FROM auth_mail_queue
                     WHERE status = 'PENDING' AND template = ? AND realm = ? AND lower(to_address) = lower(?)
                )
                INSERT INTO auth_mail_queue
                       (id, template, realm, to_address, lang, code, status, attempts,
                        next_attempt_at, expires_at, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 'PENDING', 0, ?, ?, ?)
                """,
                template.name(), realm, toAddress,
                id, template.name(), realm, toAddress, normaliseLang(lang), code, now, expiresAt, now);
        return id;
    }

    /** Reserves this row for the caller, if it is waiting and due. */
    public Optional<QueuedMail> claim(UUID id, OffsetDateTime now) {
        return jdbc.query("""
                UPDATE auth_mail_queue SET next_attempt_at = ?
                 WHERE id IN (SELECT id FROM auth_mail_queue
                               WHERE id = ? AND status = 'PENDING' AND next_attempt_at <= ?
                                 FOR UPDATE SKIP LOCKED)
                RETURNING %s
                """.formatted(COLUMNS), ROW, now.plus(RESERVATION), id, now).stream().findFirst();
    }

    /** Reserves up to {@code limit} waiting mails that are due, oldest first. */
    public List<QueuedMail> claimDue(int limit, OffsetDateTime now) {
        return jdbc.query("""
                UPDATE auth_mail_queue SET next_attempt_at = ?
                 WHERE id IN (SELECT id FROM auth_mail_queue
                               WHERE status = 'PENDING' AND next_attempt_at <= ?
                               ORDER BY next_attempt_at
                               LIMIT ?
                                 FOR UPDATE SKIP LOCKED)
                RETURNING %s
                """.formatted(COLUMNS), ROW, now.plus(RESERVATION), now, limit);
    }

    /** Sent: the row, and the code in it, is gone. */
    public void delete(UUID id) {
        jdbc.update("DELETE FROM auth_mail_queue WHERE id = ?", id);
    }

    public void retryAt(UUID id, int attempts, OffsetDateTime nextAttemptAt, String error) {
        jdbc.update("""
                UPDATE auth_mail_queue SET attempts = ?, next_attempt_at = ?, last_error = ?
                 WHERE id = ?
                """, attempts, nextAttemptAt, cut(error), id);
    }

    /** Gives up on the mail and clears its code; the row stays a day so the failure can be seen. */
    public void fail(UUID id, int attempts, String error) {
        jdbc.update("""
                UPDATE auth_mail_queue SET status = 'FAILED', code = NULL, attempts = ?, last_error = ?
                 WHERE id = ?
                """, attempts, cut(error), id);
    }

    public int purgeFailedCreatedBefore(OffsetDateTime cutoff) {
        return jdbc.update("DELETE FROM auth_mail_queue WHERE status = 'FAILED' AND created_at < ?", cutoff);
    }

    private static String normaliseLang(String lang) {
        if (lang == null || lang.isBlank()) return null;
        String l = lang.trim().toLowerCase(Locale.ROOT);
        return l.length() > LANG_LENGTH ? l.substring(0, LANG_LENGTH) : l;
    }

    private static String cut(String s) {
        if (s == null) return null;
        return s.length() > ERROR_LENGTH ? s.substring(0, ERROR_LENGTH) : s;
    }
}
