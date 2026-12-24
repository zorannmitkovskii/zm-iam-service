package zm.iam.user.dto;

import org.keycloak.representations.idm.UserRepresentation;

import java.util.List;
import java.util.Map;

/**
 * What {@code /internal/users/**} says about a user: never credentials,
 * federation links or Keycloak's own bookkeeping.
 *
 * @param realmRoles every realm role in effect, Keycloak's built-in ones
 *                   included; null when the caller did not ask for roles
 */
public record UserView(
        String id,
        String username,
        String email,
        String firstName,
        String lastName,
        boolean enabled,
        boolean emailVerified,
        Map<String, List<String>> attributes,
        List<String> realmRoles
) {
    public static UserView of(UserRepresentation u, List<String> realmRoles) {
        return new UserView(u.getId(), u.getUsername(), u.getEmail(), u.getFirstName(), u.getLastName(),
                Boolean.TRUE.equals(u.isEnabled()), Boolean.TRUE.equals(u.isEmailVerified()),
                u.getAttributes() == null ? Map.of() : u.getAttributes(), realmRoles);
    }
}
