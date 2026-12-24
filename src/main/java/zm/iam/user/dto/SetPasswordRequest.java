package zm.iam.user.dto;

import jakarta.validation.constraints.NotBlank;

/** Body of {@code PUT /internal/users/{id}/password}. */
public record SetPasswordRequest(
        @NotBlank(message = "password is required") String password,
        Boolean temporary
) {
    /** The generated one would print the password. */
    @Override
    public String toString() {
        return "SetPasswordRequest[temporary=" + temporary + "]";
    }
}
