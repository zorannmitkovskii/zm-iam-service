package zm.iam.publicauth;

import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.stereotype.Repository;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface VerificationCodeRepository extends JpaRepository<VerificationCode, UUID> {

    /** Latest UNCONSUMED code for (email, purpose) — verify + attempts
     *  bump target. Ordering by created_at DESC gives us the most
     *  recently issued which is what the user's inbox has.
     *
     *  <p>Read {@code FOR UPDATE}: the caller counts a wrong try on the row,
     *  and without the lock parallel tries all read the same count and
     *  together get more than the allowed number of guesses. */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    Optional<VerificationCode> findFirstByEmailAndPurposeAndConsumedAtIsNullOrderByCreatedAtDesc(
            String email, VerificationPurpose purpose);

    /** Rate-limit window scan — how many codes did we issue for this
     *  email + purpose since {@code since}. Powers the hourly and daily caps. */
    long countByEmailAndPurposeAndCreatedAtAfter(
            String email, VerificationPurpose purpose, OffsetDateTime since);

    /** Housekeeping. Retention isn't sensitive here — 24h is plenty
     *  since codes expire in 10 min. */
    List<VerificationCode> findAllByExpiresAtBefore(OffsetDateTime cutoff);
}
