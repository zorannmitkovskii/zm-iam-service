package zm.iam.publicauth.notify;

import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.stereotype.Component;

import java.util.HashMap;
import java.util.Map;

/**
 * Target-state gateway — emits a channel-agnostic notification event to
 * zm-notification-service over Kafka. Non-blocking: the auth flow fires the
 * event and returns; the notification service renders the template + sends.
 *
 * <p>Payload is a plain map matching zm-notification-service's
 * {@code NotificationRequested} record (that consumer ignores type headers),
 * so IAM stays decoupled from the service's classes.
 */
@Slf4j
@Component
@ConditionalOnProperty(prefix = "iam.notifications", name = "via-events", havingValue = "true")
public class EventAuthNotificationGateway implements AuthNotificationGateway {

    private final KafkaTemplate<String, Object> kafka;
    private final String topic;

    public EventAuthNotificationGateway(KafkaTemplate<String, Object> kafka,
                                        @Value("${notification.topic:zm.notifications.v1}") String topic) {
        this.kafka = kafka;
        this.topic = topic;
    }

    @Override
    public void emailVerification(String realm, String toEmail, String code, String lang) {
        publish("EMAIL_VERIFICATION", realm, toEmail, params(code, lang),
                "verify:" + realm + ":" + toEmail + ":" + code);
    }

    @Override
    public void passwordReset(String realm, String toEmail, String code, String lang) {
        publish("PASSWORD_RESET", realm, toEmail, params(code, lang),
                "reset:" + realm + ":" + toEmail + ":" + code);
    }

    /**
     * The code, and the language zm-notification-service writes the email
     * in. A blank language is left out: the template then stays English.
     */
    private static Map<String, Object> params(String code, String lang) {
        Map<String, Object> params = new HashMap<>();
        params.put("code", code);
        if (lang != null && !lang.isBlank()) {
            params.put("lang", lang.trim());
        }
        return params;
    }

    private void publish(String template, String realm, String to,
                         Map<String, Object> params, String idempotencyKey) {
        Map<String, Object> event = new HashMap<>();
        event.put("channel", "EMAIL");
        event.put("template", template);
        event.put("to", to);
        event.put("realm", realm);
        event.put("params", params);
        event.put("idempotencyKey", idempotencyKey);
        kafka.send(topic, to, event);
        log.debug("[Notify] Emitted {} event for realm={} to={}", template, realm, to);
    }
}
