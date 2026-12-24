package zm.iam.user.dto;

/** Body of {@code PUT /internal/users/{id}/profile}. */
public record ProfileRequest(String firstName, String lastName) {}
