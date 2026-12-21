package zm.iam.common;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.web.servlet.resource.NoResourceFoundException;

import static org.assertj.core.api.Assertions.assertThat;

class GlobalExceptionHandlerTest {

    private final GlobalExceptionHandler handler = new GlobalExceptionHandler();

    @Test
    @DisplayName("An address with no endpoint is a 404, not a 500")
    void unknownAddressIsNotFound() {
        var response = handler.handleNoEndpoint(
                new NoResourceFoundException(HttpMethod.POST, "/public/auth/does-not-exist", "public/auth/does-not-exist"));

        assertThat(response.getStatusCode().value()).isEqualTo(404);
        assertThat(response.getBody().getData().errorCode()).isEqualTo("RESOURCE_NOT_FOUND");
        // Nothing about the server's internals goes back to the caller.
        assertThat(response.getBody().getData().detail()).isNull();
    }
}
