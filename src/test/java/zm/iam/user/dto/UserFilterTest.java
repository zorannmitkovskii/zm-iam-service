package zm.iam.user.dto;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import zm.iam.common.exception.BusinessException;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class UserFilterTest {

    private static UserFilter search(String text) {
        return new UserFilter(null, null, null, null, text);
    }

    private static UserView user(String org, boolean enabled, List<String> roles) {
        return new UserView("1", "ana@example.mk", "ana@example.mk", "Ana", "P", enabled, true,
                org == null ? Map.of() : Map.of("orgId", List.of(org)), roles);
    }

    @Test
    @DisplayName("Every word is looked for anywhere, and Keycloak's own signs are only text")
    void words() {
        assertThat(search("ana").search()).isEqualTo("*ana*");
        assertThat(search("  ана   petr ").search()).isEqualTo("*ана* *petr*");
        assertThat(search("\"ana\" *x*").search()).isEqualTo("*ana* *x*");
        assertThat(search("id:7").search()).isEqualTo("*id:7*");
        assertThat(search("   ").search()).isNull();
        assertThat(search("**\"").search()).isNull();
        assertThat(search(null).search()).isNull();
        assertThatThrownBy(() -> search("a".repeat(101))).isInstanceOf(BusinessException.class);
    }

    @Test
    @DisplayName("A text search still keeps to the organization, the status and the role")
    void otherConditions() {
        UserFilter filter = new UserFilter("AGENCY", "orgId", "mine", true, "ana");
        assertThat(filter.needsRoleCheck()).isTrue();
        assertThat(filter.matches(user("mine", true, List.of("AGENCY")))).isTrue();
        assertThat(filter.matches(user("other", true, List.of("AGENCY")))).isFalse();
        assertThat(filter.matches(user(null, true, List.of("AGENCY")))).isFalse();
        assertThat(filter.matches(user("mine", false, List.of("AGENCY")))).isFalse();
        assertThat(filter.matches(user("mine", true, List.of("USER")))).isFalse();
        assertThat(filter.matches(user("mine", true, null))).isFalse();
    }
}
