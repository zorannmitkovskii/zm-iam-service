package zm.iam.publicauth.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/** POST /public/users/register — creates a disabled user + issues a 6-digit
 *  verification code + emails it. Same shape as ivy-events-be today. */
public record RegisterRequest(
        @NotBlank @Email String email,
        @NotBlank @Size(min = 8) String password,
        /** Both names are required: Keycloak's user profile demands them, and
         *  refuses the sign-in of an account without them. */
        @NotBlank String firstName,
        @NotBlank String lastName,
        /** Optional — used if Origin header can't resolve to a realm. */
        String appId,
        /**
         * Absent means {@link AccountType#PERSONAL}, so an older client that
         * does not send it keeps working. {@link AccountType#ORGANIZER} is
         * refused.
         */
        AccountType accountType,
        /**
         * The language of the screen the person used (mk, sq, en): the code
         * email is written in it. Absent from older clients — then English.
         */
        String lang
) {

    /** As before {@code lang} existed. */
    public RegisterRequest(String email, String password, String firstName, String lastName,
                           String appId, AccountType accountType) {
        this(email, password, firstName, lastName, appId, accountType, null);
    }

    public AccountType accountTypeOrDefault() {
        return accountType == null ? AccountType.PERSONAL : accountType;
    }

    public boolean isOrganizer() {
        return accountTypeOrDefault() == AccountType.ORGANIZER;
    }
}
