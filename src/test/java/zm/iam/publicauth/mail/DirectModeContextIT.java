package zm.iam.publicauth.mail;

import dasniko.testcontainers.keycloak.KeycloakContainer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;
import org.springframework.core.task.TaskExecutor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Testcontainers;
import zm.iam.provisioning.ProvisioningIT;
import zm.iam.publicauth.notify.AuthNotificationGateway;

import javax.sql.DataSource;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The whole service starts with {@code iam.notifications.mode=direct}: one
 * gateway (the direct one), the queue table is there, and the mail thread
 * pool has not become another Spring TaskExecutor.
 */
@Testcontainers
@SpringBootTest
class DirectModeContextIT {

    static final KeycloakContainer KEYCLOAK =
            new KeycloakContainer("quay.io/keycloak/keycloak:26.2.4")
                    .withStartupTimeout(java.time.Duration.ofMinutes(5)); // a busy machine needs more than two

    static final PostgreSQLContainer<?> POSTGRES =
            new PostgreSQLContainer<>("postgres:16-alpine")
                    .withDatabaseName("iam_db").withUsername("iam_user").withPassword("iam_pass");

    static {
        KEYCLOAK.start();
        POSTGRES.start();
        ProvisioningIT.seedAdminServiceClient(KEYCLOAK);
    }

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        r.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        r.add("spring.datasource.username", POSTGRES::getUsername);
        r.add("spring.datasource.password", POSTGRES::getPassword);
        r.add("iam.keycloak.base-url", KEYCLOAK::getAuthServerUrl);
        r.add("iam.keycloak.admin-client-id", () -> "admin-service");
        r.add("iam.keycloak.admin-client-secret", () -> "it-secret");
        r.add("iam.keycloak.admin-realm", () -> "master");
        r.add("iam.keycloak.self-bootstrap-enabled", () -> "true");
        r.add("iam.audit.retention-days", () -> "0");
        r.add("iam.notifications.mode", () -> "direct");
        // The old flag is still set on production when the new image first starts.
        r.add("iam.notifications.via-events", () -> "true");
        r.add("iam.notifications.zepto.token", () -> "it-token");
        // Nothing listens here: no mail can leave this test.
        r.add("iam.notifications.zepto.base-url", () -> "http://localhost:9");
    }

    @Autowired ApplicationContext context;
    @Autowired AuthNotificationGateway gateway;
    @Autowired DataSource dataSource;

    @Test
    @DisplayName("mode=direct: the direct gateway is the only one, even with the old Kafka flag still set")
    void directGatewayIsTheOnlyOne() {
        assertThat(gateway).isInstanceOf(DirectAuthNotificationGateway.class);
        assertThat(context.getBeansOfType(AuthNotificationGateway.class)).hasSize(1);
        assertThat(context.getBeansOfType(AuthMailSender.class)).hasSize(1);
    }

    @Test
    @DisplayName("The mail thread pool is not a Spring TaskExecutor; audit's is untouched")
    void mailPoolIsNotATaskExecutor() {
        assertThat(context.getBeansOfType(TaskExecutor.class))
                .containsKey("auditTaskExecutor").doesNotContainKey("authMailExecutor");
    }

    @Test
    @DisplayName("A mail is written to auth_mail_queue (V6) and waits while ZeptoMail is unreachable")
    void queuesThroughTheRealContext() {
        JdbcTemplate jdbc = new JdbcTemplate(dataSource);

        gateway.passwordChanged("event-app", "ana@example.mk", "mk");

        assertThat(jdbc.queryForObject(
                "SELECT count(*) FROM auth_mail_queue WHERE template = 'PASSWORD_CHANGED'", Integer.class))
                .isEqualTo(1);
    }
}
