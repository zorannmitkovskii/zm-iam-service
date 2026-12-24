package zm.iam.publicauth.mail;

import org.springframework.context.annotation.Conditional;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/** Registers the bean only when {@link NotificationMode#resolve} gives this mode. */
@Target({ElementType.TYPE, ElementType.METHOD})
@Retention(RetentionPolicy.RUNTIME)
@Conditional(OnNotificationModeCondition.class)
public @interface ConditionalOnNotificationMode {

    NotificationMode value();
}
