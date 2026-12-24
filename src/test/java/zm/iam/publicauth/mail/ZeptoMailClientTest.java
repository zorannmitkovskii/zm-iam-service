package zm.iam.publicauth.mail;

import com.github.tomakehurst.wiremock.WireMockServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.json.JsonMapper;

import java.time.Duration;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.equalTo;
import static com.github.tomakehurst.wiremock.client.WireMock.matchingJsonPath;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static com.github.tomakehurst.wiremock.core.WireMockConfiguration.options;
import static org.assertj.core.api.Assertions.assertThat;

class ZeptoMailClientTest {

    private static final String TOKEN = "Zoho-enczapikey test-token";

    private WireMockServer zepto;
    private AuthMailProperties.Zepto props;

    @BeforeEach
    void setUp() {
        zepto = new WireMockServer(options().dynamicPort());
        zepto.start();
        props = new AuthMailProperties.Zepto();
        props.setToken(TOKEN);
        props.setBaseUrl("http://localhost:" + zepto.port() + "/");
    }

    @AfterEach
    void tearDown() {
        zepto.stop();
    }

    private ZeptoMailClient client() {
        return new ZeptoMailClient(props, JsonMapper.builder().build(), Duration.ofSeconds(2));
    }

    private void answer(int status, String body) {
        zepto.stubFor(post(urlEqualTo("/v1.1/email")).willReturn(aResponse().withStatus(status).withBody(body)));
    }

    @Test
    @DisplayName("2xx is sent; the request carries the token, the sender and the mail")
    void sent() {
        answer(201, "{\"data\":[{\"code\":\"EM_202\"}]}");

        MailSendResult result = client().send("ana@example.mk", "Наслов", "<p>483920</p>");

        assertThat(result.kind()).isEqualTo(MailSendResult.Kind.SENT);
        zepto.verify(postRequestedFor(urlEqualTo("/v1.1/email"))
                .withHeader("Authorization", equalTo(TOKEN))
                .withRequestBody(matchingJsonPath("$.from.address", equalTo("noreply@ivyevents.mk")))
                .withRequestBody(matchingJsonPath("$.to[0].email_address.address", equalTo("ana@example.mk")))
                .withRequestBody(matchingJsonPath("$.subject", equalTo("Наслов")))
                .withRequestBody(matchingJsonPath("$.htmlbody", equalTo("<p>483920</p>"))));
    }

    @ParameterizedTest(name = "{0} is worth another try")
    @ValueSource(ints = {500, 503, 408, 429, 401, 403})
    void temporary(int status) {
        answer(status, "{\"error\":\"later\"}");

        MailSendResult result = client().send("ana@example.mk", "s", "b");

        assertThat(result.kind()).isEqualTo(MailSendResult.Kind.TEMPORARY);
        assertThat(result.detail()).startsWith(status + ": ").doesNotContain(TOKEN);
    }

    @ParameterizedTest(name = "{0} will never work")
    @ValueSource(ints = {400, 422})
    void permanent(int status) {
        answer(status, "{\"error\":\"bad address\"}");

        assertThat(client().send("nobody", "s", "b").kind()).isEqualTo(MailSendResult.Kind.PERMANENT);
    }

    @Test
    @DisplayName("A server that does not answer ends as a temporary failure, within the timeout")
    void timeout() {
        zepto.stubFor(post(urlEqualTo("/v1.1/email")).willReturn(aResponse().withStatus(200).withFixedDelay(10_000)));

        long start = System.nanoTime();
        MailSendResult result = client().send("ana@example.mk", "s", "b");

        assertThat(result.kind()).isEqualTo(MailSendResult.Kind.TEMPORARY);
        assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(8));
    }

    @Test
    @DisplayName("Nothing listening is a temporary failure, not an exception")
    void networkDown() {
        zepto.stop();

        assertThat(client().send("ana@example.mk", "s", "b").kind()).isEqualTo(MailSendResult.Kind.TEMPORARY);
    }

    @Test
    @DisplayName("A long answer is cut, so last_error stays small")
    void detailIsCut() {
        answer(500, "x".repeat(5000));

        assertThat(client().send("ana@example.mk", "s", "b").detail().length()).isLessThanOrEqualTo(310);
    }
}
