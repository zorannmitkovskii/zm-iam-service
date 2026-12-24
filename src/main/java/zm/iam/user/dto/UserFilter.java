package zm.iam.user.dto;

import org.springframework.util.StringUtils;
import zm.iam.common.exception.BusinessException;
import zm.iam.common.exception.ErrorCode;

import java.util.Arrays;
import java.util.List;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Which users a listing or a count is about. Everything is optional; all null
 * means the whole realm.
 *
 * <p>Attribute and value travel into Keycloak's {@code q=key:value} search,
 * where a space or a colon would start another condition, so both are limited
 * to characters that cannot.
 *
 * <p>{@code search} is free text over username, e-mail, first and last name;
 * every word of it has to be found somewhere. Keycloak ignores every other
 * condition once it is given one, so the rest must be checked on what comes
 * back: see {@link #matches}. Skipping that would show one organization the
 * users of another.
 */
public record UserFilter(String role, String attribute, String value, Boolean enabled, String search) {

    private static final Pattern SAFE = Pattern.compile("[A-Za-z0-9_.@-]{1,255}");
    private static final int MAX_SEARCH = 100;

    public UserFilter(String role, String attribute, String value, Boolean enabled) {
        this(role, attribute, value, enabled, null);
    }

    public UserFilter {
        role = StringUtils.hasText(role) ? role : null;
        attribute = StringUtils.hasText(attribute) ? attribute : null;
        value = StringUtils.hasText(value) ? value : null;
        search = words(search);
        if ((attribute == null) != (value == null)) {
            throw new BusinessException(ErrorCode.VALIDATION_ERROR, "attribute and value go together");
        }
        if (attribute != null && !(SAFE.matcher(attribute).matches() && SAFE.matcher(value).matches())) {
            throw new BusinessException(ErrorCode.VALIDATION_ERROR,
                    "attribute and value may hold only letters, digits and _ . @ -");
        }
        if (enabled != null && attribute == null) {
            throw new BusinessException(ErrorCode.VALIDATION_ERROR, "enabled needs an attribute");
        }
    }

    public String query() {
        return attribute + ":" + value;
    }

    /** True when Keycloak's own page does not settle who belongs on it. */
    public boolean needsRoleCheck() {
        return role != null && (attribute != null || search != null);
    }

    /** Every condition except the text itself, which Keycloak has applied. */
    public boolean matches(UserView user) {
        if (attribute != null && !user.attributes().getOrDefault(attribute, List.of()).contains(value)) return false;
        if (enabled != null && user.enabled() != enabled) return false;
        return role == null || (user.realmRoles() != null && user.realmRoles().contains(role));
    }

    /**
     * Each word as {@code *word*}, which is how Keycloak is asked for "contains".
     * Its own signs (the star, quotes for an exact match) are taken out, so what
     * somebody types is only ever text.
     */
    private static String words(String text) {
        if (!StringUtils.hasText(text)) return null;
        if (text.length() > MAX_SEARCH) {
            throw new BusinessException(ErrorCode.VALIDATION_ERROR, "search may be at most " + MAX_SEARCH + " characters");
        }
        String words = Arrays.stream(text.replaceAll("[*\"]", " ").trim().split("\\s+"))
                .filter(StringUtils::hasText)
                .map(word -> "*" + word + "*")
                .collect(Collectors.joining(" "));
        return words.isEmpty() ? null : words;
    }
}
