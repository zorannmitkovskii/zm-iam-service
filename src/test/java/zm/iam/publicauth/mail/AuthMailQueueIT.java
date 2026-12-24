package zm.iam.publicauth.mail;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.github.tomakehurst.wiremock.WireMockServer;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.postgresql.ds.PGSimpleDataSource;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.testcontainers.containers.PostgreSQLContainer;
import tools.jackson.databind.json.JsonMapper;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.stream.Collectors;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.containing;
import static com.github.tomakehurst.wiremock.client.WireMock.matchingJsonPath;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static com.github.tomakehurst.wiremock.core.WireMockConfiguration.options;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * The queue against a real Postgres (V1..V6 by Flyway) and a stand-in
 * ZeptoMail. Time is a clock the test moves, so "60 seconds of errors" takes
 * no real time. No Spring context and no Keycloak: the queue needs neither.
 */
class AuthMailQueueIT {

    private static final String REALM = "event-app";
    private static final String EMAIL = "ana@example.mk";
    private static final String CODE = "483920";
    private static final String ZEPTO_URL = "/v1.1/email";

    static final PostgreSQLContainer<?> POSTGRES =
            new PostgreSQLContainer<>("postgres:16-alpine")
                    .withDatabaseName("iam_db").withUsername("iam_user").withPassword("iam_pass");

    static WireMockServer zepto;
    static PGSimpleDataSource dataSource;
    static JdbcTemplate jdbc;

    private MovingClock clock;
    private AuthMailQueue queue;
    private AuthMailSender sender;
    private DirectAuthNotificationGateway gateway;
    private ListAppender<ILoggingEvent> logs;

    @BeforeAll
    static void start() {
        POSTGRES.start();
        dataSource = new PGSimpleDataSource();
        dataSource.setUrl(POSTGRES.getJdbcUrl());
        dataSource.setUser(POSTGRES.getUsername());
        dataSource.setPassword(POSTGRES.getPassword());
        Flyway.configure().dataSource(dataSource).locations("classpath:db/migration").load().migrate();
        jdbc = new JdbcTemplate(dataSource);
        zepto = new WireMockServer(options().dynamicPort());
        zepto.start();
    }

    @AfterAll
    static void stop() {
        zepto.stop();
        POSTGRES.stop();
    }

    @BeforeEach
    void setUp() {
        jdbc.update("DELETE FROM auth_mail_queue");
        zepto.resetAll();
        clock = new MovingClock(Instant.parse("2026-12-23T10:00:00Z"));
        queue = new AuthMailQueue(dataSource);
        sender = newSender();
        // Runnable::run: "send right after the request" happens inline, so the test sees it.
        gateway = new DirectAuthNotificationGateway(queue, sender, Runnable::run, clock);

        logs = new ListAppender<>();
        logs.start();
        Logger mailLogger = (Logger) LoggerFactory.getLogger("zm.iam.publicauth.mail");
        mailLogger.setLevel(Level.DEBUG);
        mailLogger.addAppender(logs);
    }

    @AfterEach
    void detachLogs() {
        ((Logger) LoggerFactory.getLogger("zm.iam.publicauth.mail")).detachAppender(logs);
    }

    private AuthMailSender newSender() {
        AuthMailProperties.Zepto props = new AuthMailProperties.Zepto();
        props.setToken("test-token");
        props.setBaseUrl("http://localhost:" + zepto.port());
        return new AuthMailSender(queue,
                new ZeptoMailClient(props, JsonMapper.builder().build(), Duration.ofSeconds(2)), clock);
    }

    private static void zeptoAnswers(int status) {
        zepto.stubFor(post(urlEqualTo(ZEPTO_URL)).willReturn(aResponse().withStatus(status).withBody("{\"x\":1}")));
    }

    private static int rows() {
        return jdbc.queryForObject("SELECT count(*) FROM auth_mail_queue", Integer.class);
    }

    private static Map<String, Object> onlyRow() {
        return jdbc.queryForMap("SELECT * FROM auth_mail_queue");
    }

    private static int sends() {
        return zepto.countRequestsMatching(postRequestedFor(urlEqualTo(ZEPTO_URL)).build()).getCount();
    }

    @Test
    @DisplayName("ZeptoMail up: the mail goes at once, in the person's language, and the row is gone")
    void sentAtOnce() {
        zeptoAnswers(201);

        gateway.emailVerification(REALM, EMAIL, CODE, "mk");

        assertThat(rows()).isZero();
        zepto.verify(postRequestedFor(urlEqualTo(ZEPTO_URL))
                .withRequestBody(matchingJsonPath("$.subject", containing("Вашиот код за потврда")))
                .withRequestBody(matchingJsonPath("$.htmlbody", containing(CODE)))
                .withRequestBody(matchingJsonPath("$.to[0].email_address.address", containing(EMAIL))));
    }

    @Test
    @DisplayName("ZeptoMail fails for 60 seconds: the code still arrives after it recovers")
    void survivesSixtySecondOutage() {
        zeptoAnswers(500);
        gateway.passwordReset(REALM, EMAIL, CODE, "en");          // t=0, fails
        for (int wait : new int[]{5, 15, 30}) {                    // t=5, 20, 50: all fail
            clock.advance(Duration.ofSeconds(wait));
            sender.drain();
        }
        assertThat(sends()).isEqualTo(4);
        assertThat(onlyRow()).containsEntry("status", "PENDING").containsEntry("attempts", 4);
        assertThat((String) onlyRow().get("last_error")).startsWith("500");

        zeptoAnswers(200);                                         // recovered after t=60
        clock.advance(Duration.ofSeconds(59));
        sender.drain();                                            // t=109: not due yet
        assertThat(sends()).isEqualTo(4);
        clock.advance(Duration.ofSeconds(1));
        sender.drain();                                            // t=110

        assertThat(sends()).isEqualTo(5);
        assertThat(rows()).isZero();
        zepto.verify(5, postRequestedFor(urlEqualTo(ZEPTO_URL))
                .withRequestBody(matchingJsonPath("$.htmlbody", containing(CODE))));
    }

    @Test
    @DisplayName("A mail written before a restart is sent by the timer afterwards")
    void survivesRestart() {
        zeptoAnswers(200);
        OffsetDateTime now = OffsetDateTime.now(clock);
        queue.enqueue(AuthMailTemplate.EMAIL_VERIFICATION, REALM, EMAIL, "sq", CODE, now, now.plusMinutes(10));

        // "Restart": brand new objects, nothing in memory.
        queue = new AuthMailQueue(dataSource);
        newSender().drain();

        assertThat(sends()).isEqualTo(1);
        assertThat(rows()).isZero();
    }

    @Test
    @DisplayName("A mail reserved by an instance that died is sent when the reservation runs out")
    void reservationRunsOut() {
        zeptoAnswers(200);
        OffsetDateTime now = OffsetDateTime.now(clock);
        UUID id = queue.enqueue(AuthMailTemplate.EMAIL_VERIFICATION, REALM, EMAIL, "en", CODE, now, now.plusMinutes(10));
        assertThat(queue.claim(id, now)).isPresent();              // taken, then the instance dies

        sender.drain();
        assertThat(sends()).isZero();
        clock.advance(AuthMailQueue.RESERVATION);
        sender.drain();

        assertThat(sends()).isEqualTo(1);
        assertThat(rows()).isZero();
    }

    @Test
    @DisplayName("400 from ZeptoMail: FAILED at once, and the code is cleared")
    void permanentFailure() {
        zeptoAnswers(400);

        gateway.emailVerification(REALM, EMAIL, CODE, "en");
        clock.advance(Duration.ofMinutes(5));
        sender.drain();

        assertThat(sends()).isEqualTo(1);
        Map<String, Object> row = onlyRow();
        assertThat(row).containsEntry("status", "FAILED").containsEntry("attempts", 1);
        assertThat(row.get("code")).isNull();
        assertThat((String) row.get("last_error")).startsWith("400");
    }

    @Test
    @DisplayName("401 (a key being rotated) is retried, not failed")
    void unauthorisedIsRetried() {
        zeptoAnswers(401);
        gateway.emailVerification(REALM, EMAIL, CODE, "en");
        assertThat(onlyRow()).containsEntry("status", "PENDING");

        zeptoAnswers(200);
        clock.advance(Duration.ofSeconds(5));
        sender.drain();

        assertThat(rows()).isZero();
    }

    @Test
    @DisplayName("ZeptoMail down for good: a code mail is given up within the code's 10 minutes")
    void codeMailDoesNotOutliveItsCode() {
        zeptoAnswers(503);
        gateway.emailVerification(REALM, EMAIL, CODE, "en");

        for (int i = 0; i < 20 * 60 / 5; i++) {
            if ("FAILED".equals(onlyRow().get("status"))) break;
            clock.advance(Duration.ofSeconds(5));
            sender.drain();
        }

        Map<String, Object> row = onlyRow();
        assertThat(row).containsEntry("status", "FAILED");
        assertThat(row.get("code")).isNull();
        assertThat(Duration.between(Instant.parse("2026-12-23T10:00:00Z"), clock.instant()))
                .isLessThanOrEqualTo(Duration.ofMinutes(10));
        assertThat(sends()).isEqualTo(7);                          // t=0, 5s, 20s, 50s, 110s, 230s, 530s
    }

    @Test
    @DisplayName("A mail whose code has expired is not sent at all")
    void expiredIsNotSent() {
        OffsetDateTime now = OffsetDateTime.now(clock);
        queue.enqueue(AuthMailTemplate.PASSWORD_RESET, REALM, EMAIL, "en", CODE, now, now.plusMinutes(10));
        zeptoAnswers(200);

        clock.advance(Duration.ofMinutes(10));
        sender.drain();

        assertThat(sends()).isZero();
        assertThat(onlyRow()).containsEntry("status", "FAILED");
        assertThat(onlyRow().get("code")).isNull();
    }

    @Test
    @DisplayName("\"Password changed\" keeps trying for a day")
    void noticeLivesADay() {
        zeptoAnswers(500);
        gateway.passwordChanged(REALM, EMAIL, "mk");
        clock.advance(Duration.ofHours(6));
        sender.drain();
        assertThat(onlyRow()).containsEntry("status", "PENDING");
        assertThat(onlyRow().get("code")).isNull();

        zeptoAnswers(200);
        clock.advance(Duration.ofHours(2));
        sender.drain();

        assertThat(rows()).isZero();
        zepto.verify(postRequestedFor(urlEqualTo(ZEPTO_URL))
                .withRequestBody(matchingJsonPath("$.subject", containing("е променета"))));
    }

    @Test
    @DisplayName("\"Send again\" while the first mail still waits: only the newest code is sent")
    void newerReplacesOlder() {
        zeptoAnswers(500);
        gateway.emailVerification(REALM, EMAIL, "111111", "en");
        gateway.emailVerification(REALM, "Ana@Example.mk", "222222", "en");
        gateway.passwordReset(REALM, EMAIL, "333333", "en");       // another kind: stays
        gateway.emailVerification("menu-app", EMAIL, "444444", "en"); // another realm: stays

        List<String> codes = jdbc.queryForList("SELECT code FROM auth_mail_queue ORDER BY code", String.class);

        assertThat(codes).containsExactly("222222", "333333", "444444");
    }

    @Test
    @DisplayName("Two workers never get the same mail")
    void noDoubleClaim() throws Exception {
        OffsetDateTime now = OffsetDateTime.now(clock);
        for (int i = 0; i < 40; i++) {
            queue.enqueue(AuthMailTemplate.EMAIL_VERIFICATION, REALM, "u" + i + "@example.mk", "en", CODE,
                    now, now.plusMinutes(10));
        }
        Callable<List<QueuedMail>> claim = () -> queue.claimDue(30, now);

        ExecutorService pool = Executors.newFixedThreadPool(2);
        Future<List<QueuedMail>> a = pool.submit(claim);
        Future<List<QueuedMail>> b = pool.submit(claim);
        List<UUID> all = new java.util.ArrayList<>();
        a.get().forEach(m -> all.add(m.id()));
        b.get().forEach(m -> all.add(m.id()));
        pool.shutdown();

        assertThat(all).hasSize(40).doesNotHaveDuplicates();
        assertThat(queue.claimDue(30, now)).isEmpty();             // all reserved
    }

    @Test
    @DisplayName("FAILED rows are removed 24 hours after they were created")
    void purge() {
        zeptoAnswers(400);
        gateway.emailVerification(REALM, EMAIL, CODE, "en");

        clock.advance(Duration.ofHours(23));
        sender.purge();
        assertThat(rows()).isEqualTo(1);
        clock.advance(Duration.ofHours(1).plusSeconds(1));
        sender.purge();

        assertThat(rows()).isZero();
    }

    @Test
    @DisplayName("Neither the code nor the address reaches the log: queued, retried, sent, failed")
    void logsCarryNoCodeAndNoAddress() {
        zeptoAnswers(500);
        gateway.emailVerification(REALM, EMAIL, CODE, "mk");
        zeptoAnswers(200);
        clock.advance(Duration.ofSeconds(5));
        sender.drain();
        zeptoAnswers(400);
        gateway.passwordReset(REALM, EMAIL, CODE, "mk");

        Set<String> lines = logs.list.stream().map(ILoggingEvent::getFormattedMessage).collect(Collectors.toSet());

        assertThat(lines).anyMatch(l -> l.contains("QUEUED"))
                .anyMatch(l -> l.contains("RETRY"))
                .anyMatch(l -> l.contains("SENT"))
                .anyMatch(l -> l.contains("FAILED"));
        assertThat(lines).noneMatch(l -> l.contains(CODE)).noneMatch(l -> l.contains(EMAIL))
                .noneMatch(l -> l.contains("test-token"));
    }

    /** A clock that only moves when the test says so. */
    static final class MovingClock extends Clock {
        private Instant now;

        MovingClock(Instant start) {
            this.now = start;
        }

        void advance(Duration d) {
            now = now.plus(d);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }
}
