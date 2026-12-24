package zm.iam.publicauth.mail;

import org.springframework.context.annotation.Condition;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.core.type.AnnotatedTypeMetadata;

import java.util.Map;

class OnNotificationModeCondition implements Condition {

    @Override
    public boolean matches(ConditionContext context, AnnotatedTypeMetadata metadata) {
        Map<String, Object> attrs =
                metadata.getAnnotationAttributes(ConditionalOnNotificationMode.class.getName());
        return attrs != null && attrs.get("value") == NotificationMode.resolve(context.getEnvironment());
    }
}
