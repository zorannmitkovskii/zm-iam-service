package zm.iam.user.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;

import java.util.List;

/** Realm role names for {@code PUT} (replace) and {@code POST} (add)
 *  {@code /internal/users/{id}/roles}. An empty list with PUT takes every
 *  role away; a missing one is a mistake, not an instruction. */
public record RolesRequest(
        @NotNull(message = "roles is required") List<@NotBlank String> roles
) {}
