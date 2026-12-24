package zm.iam.user.dto;

import jakarta.validation.constraints.NotNull;

/** Body of {@code PUT /internal/users/{id}/enabled}. */
public record EnabledRequest(@NotNull(message = "enabled is required") Boolean enabled) {}
