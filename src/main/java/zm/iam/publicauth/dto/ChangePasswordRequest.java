package zm.iam.publicauth.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * POST /public/users/change-password — self-serve password change for a user
 * who can still prove the current password. Public (no JWT) because the
 * caller of this flow is a browser that has just logged in with a temporary
 * password and carries no usable token yet.
 */
public record ChangePasswordRequest(
        @NotBlank @Email String email,
        @NotBlank String currentPassword,
        @NotBlank @Size(min = 8) String newPassword,
        /** Optional — used if Origin header can't resolve to a realm. */
        String appId,
        /** The language (mk, sq, en) of the "your password was changed" email. Absent: English. */
        String lang,
        /**
         * The caller's own session (the token's {@code sid}). Given, every
         * other session of the account is signed out and this one stays.
         * Absent, as in the temporary-password flow, no session is touched.
         */
        String keepSessionId
) {}
