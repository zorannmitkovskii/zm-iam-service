package zm.iam.common;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import static org.assertj.core.api.Assertions.assertThat;

class ClientIpTest {

    private static MockHttpServletRequest request() {
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setRemoteAddr("10.0.0.5");
        return req;
    }

    @Test
    @DisplayName("X-Real-IP wins over X-Forwarded-For")
    void realIpFirst() {
        MockHttpServletRequest req = request();
        req.addHeader("X-Real-IP", " 203.0.113.7 ");
        req.addHeader("X-Forwarded-For", "1.1.1.1, 198.51.100.9");

        assertThat(ClientIp.of(req)).isEqualTo("203.0.113.7");
    }

    @Test
    @DisplayName("A forged first X-Forwarded-For value does not change the counted address")
    void forgedFirstValueIsIgnored() {
        MockHttpServletRequest honest = request();
        honest.addHeader("X-Forwarded-For", "198.51.100.9");
        MockHttpServletRequest forged = request();
        forged.addHeader("X-Forwarded-For", "6.6.6.6, 7.7.7.7, 198.51.100.9");

        assertThat(ClientIp.of(forged)).isEqualTo(ClientIp.of(honest)).isEqualTo("198.51.100.9");
    }

    @Test
    @DisplayName("No proxy headers: the socket address")
    void fallsBackToRemoteAddr() {
        assertThat(ClientIp.of(request())).isEqualTo("10.0.0.5");
    }

    @Test
    @DisplayName("Blank headers are treated as absent")
    void blankHeaders() {
        MockHttpServletRequest req = request();
        req.addHeader("X-Real-IP", "  ");
        req.addHeader("X-Forwarded-For", "1.1.1.1, ");

        assertThat(ClientIp.of(req)).isEqualTo("10.0.0.5");
    }
}
