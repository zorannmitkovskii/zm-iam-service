package zm.iam.user.dto;

import jakarta.validation.constraints.NotBlank;

import java.util.List;
import java.util.Map;

/**
 * Body of {@code POST /internal/users}. The e-mail doubles as the username,
 * like everywhere else in IAM.
 *
 * @param enabled           null means yes
 * @param emailVerified     null means no
 * @param password          null means "no password yet"
 * @param passwordTemporary true makes Keycloak itself demand a change at the
 *                          first sign-in; null means no
 * @param realmRoles        only roles the calling service declared in its manifest
 */
public record CreateUserRequest(
        @NotBlank(message = "email is required") String email,
        String firstName,
        String lastName,
        Boolean enabled,
        Boolean emailVerified,
        Map<String, List<String>> attributes,
        String password,
        Boolean passwordTemporary,
        List<String> realmRoles
) {
    /** The generated one would print the password. */
    @Override
    public String toString() {
        return "CreateUserRequest[realmRoles=" + realmRoles + "]";
    }
}
