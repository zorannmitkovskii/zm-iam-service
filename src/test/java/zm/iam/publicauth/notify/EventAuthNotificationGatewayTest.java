package zm.iam.publicauth.notify;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.kafka.core.KafkaTemplate;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * The event IAM publishes must match what zm-notification-service reads
 * (NotificationRequested: channel, template, to, realm, params,
 * idempotencyKey; params.lang picks the language).
 */
class EventAuthNotificationGatewayTest {

    private static final String TOPIC = "zm.notifications.v1";
    private static final String REALM = "event-app";
    private static final String EMAIL = "u@x.mk";

    private KafkaTemplate<String, Object> kafka;
    private EventAuthNotificationGateway gateway;

    @SuppressWarnings("unchecked")
    @BeforeEach
    void setUp() {
        kafka = mock(KafkaTemplate.class);
        gateway = new EventAuthNotificationGateway(kafka, TOPIC);
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> published() {
        ArgumentCaptor<Object> event = ArgumentCaptor.forClass(Object.class);
        verify(kafka).send(eq(TOPIC), eq(EMAIL), event.capture());
        return (Map<String, Object>) event.getValue();
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> params(Map<String, Object> event) {
        return (Map<String, Object>) event.get("params");
    }

    @Test
    @DisplayName("Verification code event has the consumer's shape")
    void verificationEvent() {
        gateway.emailVerification(REALM, EMAIL, "123456", "mk");

        Map<String, Object> event = published();
        assertThat(event).containsEntry("channel", "EMAIL")
                .containsEntry("template", "EMAIL_VERIFICATION")
                .containsEntry("to", EMAIL)
                .containsEntry("realm", REALM)
                .containsEntry("idempotencyKey", "verify:event-app:u@x.mk:123456");
        assertThat(params(event)).containsEntry("code", "123456").containsEntry("lang", "mk");
    }

    @Test
    @DisplayName("Password reset event has the consumer's shape")
    void passwordResetEvent() {
        gateway.passwordReset(REALM, EMAIL, "654321", "sq");

        Map<String, Object> event = published();
        assertThat(event).containsEntry("channel", "EMAIL")
                .containsEntry("template", "PASSWORD_RESET")
                .containsEntry("to", EMAIL)
                .containsEntry("realm", REALM)
                .containsEntry("idempotencyKey", "reset:event-app:u@x.mk:654321");
        assertThat(params(event)).containsEntry("code", "654321").containsEntry("lang", "sq");
    }

    @Test
    @DisplayName("Password changed event has the language and no code")
    void passwordChangedEvent() {
        gateway.passwordChanged(REALM, EMAIL, "en");

        Map<String, Object> event = published();
        assertThat(event).containsEntry("channel", "EMAIL")
                .containsEntry("template", "PASSWORD_CHANGED")
                .containsEntry("to", EMAIL)
                .containsEntry("realm", REALM);
        assertThat((String) event.get("idempotencyKey")).startsWith("changed:event-app:");
        assertThat(params(event)).containsEntry("lang", "en").doesNotContainKey("code");
    }

    @Test
    @DisplayName("No language means no lang param (English)")
    void blankLanguageIsLeftOut() {
        gateway.emailVerification(REALM, EMAIL, "123456", " ");

        assertThat(params(published())).containsOnlyKeys("code");
    }
}
