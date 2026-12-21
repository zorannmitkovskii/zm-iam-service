package zm.iam.publicauth.dto;

import jakarta.validation.Validation;
import jakarta.validation.Validator;
import jakarta.validation.ValidatorFactory;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;

/** A signup without a first or last name would make an account Keycloak never lets in. */
class RegisterRequestValidationTest {

    @ParameterizedTest
    @NullSource
    @ValueSource(strings = {"", "   "})
    @DisplayName("A missing last name is refused")
    void lastNameIsRequired(String lastName) {
        assertThat(invalidFields("Ана", lastName)).containsExactly("lastName");
    }

    @ParameterizedTest
    @NullSource
    @ValueSource(strings = {"", "   "})
    @DisplayName("A missing first name is refused")
    void firstNameIsRequired(String firstName) {
        assertThat(invalidFields(firstName, "Ристеска")).containsExactly("firstName");
    }

    @Test
    @DisplayName("A full name passes")
    void fullNamePasses() {
        assertThat(invalidFields("Ана", "Ристеска")).isEmpty();
    }

    private static java.util.List<String> invalidFields(String firstName, String lastName) {
        try (ValidatorFactory factory = Validation.buildDefaultValidatorFactory()) {
            Validator validator = factory.getValidator();
            return validator.validate(new RegisterRequest("ana@example.com", "Password1!", firstName, lastName, null, null))
                    .stream().map(v -> v.getPropertyPath().toString()).toList();
        }
    }
}
