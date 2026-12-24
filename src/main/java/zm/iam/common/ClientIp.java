package zm.iam.common;

import jakarta.servlet.http.HttpServletRequest;

/**
 * The address a request is counted on, for every rate limiter in IAM.
 *
 * <p>Order: {@code X-Real-IP} (the edge nginx sets it to the address it saw
 * and overwrites whatever the caller sent), otherwise the LAST value of
 * {@code X-Forwarded-For} (the one the nearest proxy appended), otherwise the
 * socket address. The first value of {@code X-Forwarded-For} is never used:
 * the caller writes it, so a new value per request would give a new counter
 * per request.
 */
public final class ClientIp {

    static final String REAL_IP = "X-Real-IP";
    static final String FORWARDED_FOR = "X-Forwarded-For";

    private ClientIp() {
    }

    public static String of(HttpServletRequest request) {
        String real = request.getHeader(REAL_IP);
        if (real != null && !real.isBlank()) return real.trim();

        String forwarded = request.getHeader(FORWARDED_FOR);
        if (forwarded != null) {
            String last = forwarded.substring(forwarded.lastIndexOf(',') + 1).trim();
            if (!last.isEmpty()) return last;
        }
        return request.getRemoteAddr();
    }
}
