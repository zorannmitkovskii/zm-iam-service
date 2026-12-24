package zm.iam.publicauth.mail;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import tools.jackson.databind.ObjectMapper;
import zm.iam.publicauth.notify.AuthNotificationGateway;

import javax.sql.DataSource;
import java.time.Clock;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Everything {@link NotificationMode#DIRECT} needs. In the other modes none of
 * these beans exist, so no queue timer runs and no ZeptoMail token is needed.
 */
@Configuration
@ConditionalOnNotificationMode(NotificationMode.DIRECT)
public class DirectMailConfig {

    @Bean
    AuthMailQueue authMailQueue(DataSource dataSource) {
        return new AuthMailQueue(dataSource);
    }

    @Bean
    ZeptoMailClient authZeptoMailClient(AuthMailProperties props, ObjectMapper mapper) {
        return new ZeptoMailClient(props.getZepto(), mapper);
    }

    @Bean
    AuthMailSender authMailSender(AuthMailQueue queue, ZeptoMailClient zepto) {
        return new AuthMailSender(queue, zepto, Clock.systemUTC());
    }

    /**
     * Small on purpose: a rejected task is not lost, the timer sends it.
     * A plain ExecutorService, not a Spring TaskExecutor, so it never becomes
     * a candidate for {@code @Async} or for Boot's own executor wiring.
     */
    @Bean(name = "authMailExecutor", destroyMethod = "shutdown")
    ExecutorService authMailExecutor() {
        AtomicInteger n = new AtomicInteger();
        ThreadPoolExecutor exec = new ThreadPoolExecutor(2, 2, 60, TimeUnit.SECONDS,
                new ArrayBlockingQueue<>(200), r -> {
                    Thread t = new Thread(r, "auth-mail-" + n.incrementAndGet());
                    t.setDaemon(true);
                    return t;
                });
        exec.allowCoreThreadTimeOut(true);
        return exec;
    }

    @Bean
    AuthNotificationGateway directAuthNotificationGateway(AuthMailQueue queue, AuthMailSender sender) {
        return new DirectAuthNotificationGateway(queue, sender, authMailExecutor(), Clock.systemUTC());
    }
}
