package zm.iam.publicauth.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;

/** POST /public/auth/verify-email/resend — a fresh 6-digit code for a signup not yet verified. */
public record ResendVerificationRequest(
        @NotBlank @Email String email,
        String appId,
        /**
         * The language of the screen the person used (mk, sq, en): the code
         * email is written in it. Absent from older clients — then English.
         */
        String lang
) {}
