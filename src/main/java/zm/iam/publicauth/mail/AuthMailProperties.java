package zm.iam.publicauth.mail;

import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * ZeptoMail and queue settings for {@link NotificationMode#DIRECT}, bound from
 * {@code iam.notifications.*}. The token comes from the environment only
 * ({@code ZEPTO_TOKEN}); this repository is public.
 */
@Getter
@Setter
@ConfigurationProperties(prefix = "iam.notifications")
public class AuthMailProperties {

    private Zepto zepto = new Zepto();

    @Getter
    @Setter
    public static class Zepto {
        private String token = "";
        private String fromAddress = "noreply@ivyevents.mk";
        private String fromName = "Ivy Events";
        private String baseUrl = "https://api.zeptomail.eu";
    }
}
