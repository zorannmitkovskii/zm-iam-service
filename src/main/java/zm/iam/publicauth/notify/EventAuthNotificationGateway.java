package zm.iam.publicauth.notify;

import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.stereotype.Component;
import zm.iam.publicauth.mail.ConditionalOnNotificationMode;
import zm.iam.publicauth.mail.NotificationMode;

import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

/**
 * The old path, kept only as a way back until IVA-2.5 removes it: emits a
 * notification event to zm-notification-service over Kafka. Active with
 * {@code iam.notifications.mode=events}, or with no mode and
 * {@code via-events=true}.
 *
 * <p>Payload is a plain map matching zm-notification-service's
 * {@code NotificationRequested} record (that consumer ignores type headers),
 * so IAM stays decoupled from the service's classes.
 */
@Slf4j
@Component
@ConditionalOnNotificationMode(NotificationMode.EVENTS)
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

    @Override
    public void passwordChanged(String realm, String toEmail, String lang) {
        Map<String, Object> params = new HashMap<>();
        putLang(params, lang);
        // Each change is news, so the key is the change and not the person.
        publish("PASSWORD_CHANGED", realm, toEmail, params,
                "changed:" + realm + ":" + UUID.randomUUID());
    }

    /**
     * zm-notification-service has no such template and this path is only a
     * way back, so nothing is sent; the person still gets the uniform answer.
     */
    @Override
    public void accountExists(String realm, String toEmail, String lang) {
        log.info("[Notify] No \"account exists\" mail on the events path, realm={}", realm);
    }

    /**
     * The code, and the language zm-notification-service writes the email
     * in. A blank language is left out: the template then stays English.
     */
    private static Map<String, Object> params(String code, String lang) {
        Map<String, Object> params = new HashMap<>();
        params.put("code", code);
        putLang(params, lang);
        return params;
    }

    private static void putLang(Map<String, Object> params, String lang) {
        if (lang != null && !lang.isBlank()) {
            params.put("lang", lang.trim());
        }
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
