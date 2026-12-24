package zm.iam.user.dto;

import org.springframework.util.StringUtils;
import zm.iam.common.exception.BusinessException;
import zm.iam.common.exception.ErrorCode;

import java.util.regex.Pattern;

/**
 * Which users a listing or a count is about. Everything is optional; all null
 * means the whole realm.
 *
 * <p>Attribute and value travel into Keycloak's {@code q=key:value} search,
 * where a space or a colon would start another condition, so both are limited
 * to characters that cannot.
 */
public record UserFilter(String role, String attribute, String value, Boolean enabled) {

    private static final Pattern SAFE = Pattern.compile("[A-Za-z0-9_.@-]{1,255}");

    public UserFilter {
        role = StringUtils.hasText(role) ? role : null;
        attribute = StringUtils.hasText(attribute) ? attribute : null;
        value = StringUtils.hasText(value) ? value : null;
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
}
