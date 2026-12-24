package zm.iam.publicauth.mail;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class NotificationModeTest {

    private static MockEnvironment env(String mode, String viaEvents) {
        MockEnvironment env = new MockEnvironment();
        if (mode != null) env.setProperty(NotificationMode.MODE_PROPERTY, mode);
        if (viaEvents != null) env.setProperty(NotificationMode.VIA_EVENTS_PROPERTY, viaEvents);
        return env;
    }

    @Test
    @DisplayName("Nothing set: log")
    void defaultIsLog() {
        assertThat(NotificationMode.resolve(env(null, null))).isEqualTo(NotificationMode.LOG);
        assertThat(NotificationMode.resolve(env("", "false"))).isEqualTo(NotificationMode.LOG);
    }

    @Test
    @DisplayName("No mode but the old via-events=true: still the Kafka path")
    void oldFlagMeansEvents() {
        assertThat(NotificationMode.resolve(env("", "true"))).isEqualTo(NotificationMode.EVENTS);
    }

    @Test
    @DisplayName("A set mode wins over the old flag")
    void modeWins() {
        assertThat(NotificationMode.resolve(env("direct", "true"))).isEqualTo(NotificationMode.DIRECT);
        assertThat(NotificationMode.resolve(env(" Events ", "false"))).isEqualTo(NotificationMode.EVENTS);
        assertThat(NotificationMode.resolve(env("log", "true"))).isEqualTo(NotificationMode.LOG);
    }

    @Test
    @DisplayName("A misspelt mode stops the start instead of silently logging codes")
    void unknownModeIsRefused() {
        assertThatThrownBy(() -> NotificationMode.resolve(env("dirct", null)))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("dirct");
    }

    @Test
    @DisplayName("direct without a ZeptoMail token does not start, in any profile")
    void directNeedsToken() {
        assertThatThrownBy(() -> NotificationModeGuard.check(NotificationMode.DIRECT, true, ""))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("ZEPTO_TOKEN");
        assertThatThrownBy(() -> NotificationModeGuard.check(NotificationMode.DIRECT, false, "  "))
                .isInstanceOf(IllegalStateException.class);
        assertThatCode(() -> NotificationModeGuard.check(NotificationMode.DIRECT, true, "t")).doesNotThrowAnyException();
    }

    @Test
    @DisplayName("log is refused on prod and fine elsewhere; events needs no token")
    void logIsNotForProd() {
        assertThatThrownBy(() -> NotificationModeGuard.check(NotificationMode.LOG, true, "t"))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("prod");
        assertThatCode(() -> NotificationModeGuard.check(NotificationMode.LOG, false, "")).doesNotThrowAnyException();
        assertThatCode(() -> NotificationModeGuard.check(NotificationMode.EVENTS, true, "")).doesNotThrowAnyException();
    }
}
