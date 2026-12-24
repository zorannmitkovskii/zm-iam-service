package zm.iam.publicauth.mail;

import tools.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.List;
import java.util.Map;

/**
 * {@code POST {base}/v1.1/email} at ZeptoMail. Never throws for a failed send:
 * the queue decides what to do with a {@link MailSendResult}. Logs nothing,
 * so neither the token nor a code can end up in a log from here.
 */
public class ZeptoMailClient {

    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(5);
    private static final Duration DEFAULT_RESPONSE_TIMEOUT = Duration.ofSeconds(10);
    private static final int DETAIL_LENGTH = 300;

    private final AuthMailProperties.Zepto props;
    private final ObjectMapper mapper;
    private final HttpClient http;
    private final Duration responseTimeout;

    public ZeptoMailClient(AuthMailProperties.Zepto props, ObjectMapper mapper) {
        this(props, mapper, DEFAULT_RESPONSE_TIMEOUT);
    }

    ZeptoMailClient(AuthMailProperties.Zepto props, ObjectMapper mapper, Duration responseTimeout) {
        this.props = props;
        this.mapper = mapper;
        this.responseTimeout = responseTimeout;
        this.http = HttpClient.newBuilder().connectTimeout(CONNECT_TIMEOUT).build();
    }

    public MailSendResult send(String toEmail, String subject, String htmlBody) {
        HttpResponse<String> resp;
        try {
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(trimTrailingSlash(props.getBaseUrl()) + "/v1.1/email"))
                    .timeout(responseTimeout)
                    .header("Authorization", props.getToken())
                    .header("Content-Type", "application/json")
                    .header("Accept", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(payload(toEmail, subject, htmlBody)))
                    .build();
            resp = http.send(request, HttpResponse.BodyHandlers.ofString());
        } catch (IOException e) {
            // Timeouts land here too (HttpTimeoutException is an IOException).
            return MailSendResult.temporary("network: " + e.getClass().getSimpleName());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return MailSendResult.temporary("interrupted");
        } catch (RuntimeException e) {
            return MailSendResult.permanent("request not built: " + e.getClass().getSimpleName());
        }

        int status = resp.statusCode();
        if (status >= 200 && status < 300) {
            return MailSendResult.sent();
        }
        String detail = status + ": " + snippet(resp.body());
        boolean temporary = status >= 500 || status == 408 || status == 429 || status == 401 || status == 403;
        return temporary ? MailSendResult.temporary(detail) : MailSendResult.permanent(detail);
    }

    private String payload(String toEmail, String subject, String htmlBody) {
        Map<String, Object> body = Map.of(
                "from", Map.of("address", props.getFromAddress(), "name", props.getFromName()),
                "to", List.of(Map.of("email_address", Map.of("address", toEmail))),
                "subject", subject,
                "htmlbody", htmlBody);
        return mapper.writeValueAsString(body);
    }

    private static String trimTrailingSlash(String url) {
        return url.endsWith("/") ? url.substring(0, url.length() - 1) : url;
    }

    private static String snippet(String s) {
        if (s == null) return "";
        return s.length() > DETAIL_LENGTH ? s.substring(0, DETAIL_LENGTH) : s;
    }
}
