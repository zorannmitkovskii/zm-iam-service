package zm.iam.user;

import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import zm.iam.common.ApiResponse;
import zm.iam.common.exception.BusinessException;
import zm.iam.common.exception.ErrorCode;
import zm.iam.user.dto.AttributePatchRequest;
import zm.iam.user.dto.CreateUserRequest;
import zm.iam.user.dto.EnabledRequest;
import zm.iam.user.dto.ProfileRequest;
import zm.iam.user.dto.RolesRequest;
import zm.iam.user.dto.SetPasswordRequest;
import zm.iam.user.dto.UserFilter;
import zm.iam.user.dto.UserView;

import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * User management for the services that own a realm. It is what lets them do
 * without any Keycloak administrator account of their own (IVA-9).
 *
 * <p>Every path here is under {@code /internal/**} and therefore covered by
 * the JWT + realm-scope filter chain in
 * {@link zm.iam.security.config.SecurityConfig}: the {@code realm} parameter
 * is required on every call and is already known to belong to the caller. The
 * controller does NOT re-check that. What a caller may do inside its realm is
 * {@link InternalUserService}'s concern.
 *
 * <p>A user that does not exist is 404 with errorCode {@code USER_NOT_FOUND},
 * so that a caller can tell it from an address IAM has no endpoint for.
 */
@RestController
@RequestMapping("/internal/users")
public class UserController {

    private final InternalUserService users;

    public UserController(InternalUserService users) {
        this.users = users;
    }

    /** Exact match by e-mail or username, with the roles in effect. With
     *  neither, the first few users, so callers can smoke-test the endpoint. */
    @GetMapping("/search")
    public ApiResponse<Map<String, Object>> search(@RequestParam String realm,
                                                   @RequestParam(required = false) String email,
                                                   @RequestParam(required = false) String username) {
        List<UserView> found = users.search(realm, email, username);
        return ApiResponse.ok(Map.of("realm", realm, "count", found.size(), "users", found));
    }

    /**
     * One page of users: all of them, those holding {@code role}, or those
     * whose {@code attribute} has {@code value} (optionally only enabled or
     * disabled ones). Role and attribute together page over the attribute and
     * then keep the holders of the role, so {@code nextFirst} and
     * {@code hasMore}, not the length of {@code users}, say whether to go on.
     * The same holds for {@code search}, text in the name, e-mail or username:
     * it pages over the matches and then keeps those the other filters allow.
     *
     * @param withRoles false skips the roles, which cost a Keycloak request per user
     */
    @GetMapping
    public ApiResponse<Map<String, Object>> list(@RequestParam String realm,
                                                 @RequestParam(required = false) String role,
                                                 @RequestParam(required = false) String attribute,
                                                 @RequestParam(required = false) String value,
                                                 @RequestParam(required = false) Boolean enabled,
                                                 @RequestParam(required = false) String search,
                                                 @RequestParam(defaultValue = "0") int first,
                                                 @RequestParam(defaultValue = "20") int max,
                                                 @RequestParam(defaultValue = "true") boolean withRoles) {
        UserFilter filter = new UserFilter(role, attribute, value, enabled, search);
        boolean check = filter.needsRoleCheck() || filter.search() != null;
        List<UserView> page = users.page(realm, filter, first, max, withRoles || filter.needsRoleCheck());
        List<UserView> shown = check ? page.stream().filter(filter::matches).toList() : page;
        return ApiResponse.ok(Map.of("users", shown,
                "nextFirst", first + page.size(), "hasMore", page.size() >= max));
    }

    /** How many users the same filter finds, over all pages. */
    @GetMapping("/count")
    public ApiResponse<Map<String, Object>> count(@RequestParam String realm,
                                                  @RequestParam(required = false) String role,
                                                  @RequestParam(required = false) String attribute,
                                                  @RequestParam(required = false) String value,
                                                  @RequestParam(required = false) Boolean enabled) {
        return ApiResponse.ok(Map.of("count",
                users.count(realm, new UserFilter(role, attribute, value, enabled))));
    }

    @GetMapping("/{userId}")
    public ApiResponse<UserView> get(@PathVariable String userId, @RequestParam String realm) {
        return ApiResponse.ok(users.get(realm, userId));
    }

    @PostMapping
    public ResponseEntity<ApiResponse<UserView>> create(@RequestParam String realm,
                                                        @Valid @RequestBody CreateUserRequest request,
                                                        Authentication caller) {
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(ApiResponse.ok(users.create(caller.getName(), realm, request)));
    }

    /**
     * Applies set / append / remove to one user's attributes.
     *
     * <p>This is what puts an event in a user's {@code eventIds}. Ivy calls it
     * whenever an event is created: it is the only writer, because access is
     * decided from that claim and nothing else, and because ivy-events-be is
     * not allowed near the Keycloak Admin API.
     *
     * <p>The three buckets are applied in the order named. A key present in
     * both {@code set} and {@code append} is a caller bug — the two disagree
     * about what the attribute should end up as — and is refused rather than
     * silently resolved by ordering.
     *
     * <p>An attribute must be declared in the realm's user profile or Keycloak
     * discards it without complaint: the write returns 204 and stores nothing.
     * That is not theoretical — it is exactly how {@code eventIds} came to be
     * empty for every user while the code writing it looked correct.
     */
    @PatchMapping("/{userId}/attributes")
    public ApiResponse<UserView> patchAttributes(@PathVariable String userId,
                                                 @RequestParam String realm,
                                                 @Valid @RequestBody AttributePatchRequest request,
                                                 Authentication caller) {
        if (request.set() != null && request.append() != null) {
            Set<String> both = new HashSet<>(request.set().keySet());
            both.retainAll(request.append().keySet());
            if (!both.isEmpty()) {
                throw new BusinessException(ErrorCode.VALIDATION_ERROR,
                        "set and append name the same attribute(s): " + both);
            }
        }
        return ApiResponse.ok(users.patchAttributes(caller.getName(), realm, userId, request));
    }

    /** Takes away every role that is not named, Keycloak's built-in ones excepted. */
    @PutMapping("/{userId}/roles")
    public ApiResponse<UserView> replaceRoles(@PathVariable String userId, @RequestParam String realm,
                                              @Valid @RequestBody RolesRequest request, Authentication caller) {
        return ApiResponse.ok(users.replaceRoles(caller.getName(), realm, userId, request.roles()));
    }

    /** Adds to what the user already has; safe to repeat. */
    @PostMapping("/{userId}/roles")
    public ApiResponse<UserView> addRoles(@PathVariable String userId, @RequestParam String realm,
                                          @Valid @RequestBody RolesRequest request, Authentication caller) {
        return ApiResponse.ok(users.addRoles(caller.getName(), realm, userId, request.roles()));
    }

    @PutMapping("/{userId}/enabled")
    public ApiResponse<UserView> setEnabled(@PathVariable String userId, @RequestParam String realm,
                                            @Valid @RequestBody EnabledRequest request, Authentication caller) {
        return ApiResponse.ok(users.setEnabled(caller.getName(), realm, userId, request.enabled()));
    }

    @PutMapping("/{userId}/profile")
    public ApiResponse<UserView> rename(@PathVariable String userId, @RequestParam String realm,
                                        @Valid @RequestBody ProfileRequest request, Authentication caller) {
        return ApiResponse.ok(users.rename(
                caller.getName(), realm, userId, request.firstName(), request.lastName()));
    }

    /** Whether there is a password at all; never anything about it. */
    @GetMapping("/{userId}/password")
    public ApiResponse<Map<String, Object>> hasPassword(@PathVariable String userId, @RequestParam String realm) {
        return ApiResponse.ok(Map.of("present", users.hasPassword(realm, userId)));
    }

    @PutMapping("/{userId}/password")
    public ApiResponse<Void> setPassword(@PathVariable String userId, @RequestParam String realm,
                                         @Valid @RequestBody SetPasswordRequest request, Authentication caller) {
        users.setPassword(caller.getName(), realm, userId, request.password(), Boolean.TRUE.equals(request.temporary()));
        return ApiResponse.ok(null);
    }

    /** Ends every session the user has, on every device. */
    @PostMapping("/{userId}/logout")
    public ApiResponse<Void> logout(@PathVariable String userId, @RequestParam String realm,
                                    Authentication caller) {
        users.signOut(caller.getName(), realm, userId);
        return ApiResponse.ok(null);
    }

    /** Deleting somebody who is not there is not an error: {@code deleted} says which it was. */
    @DeleteMapping("/{userId}")
    public ApiResponse<Map<String, Object>> delete(@PathVariable String userId, @RequestParam String realm,
                                                   Authentication caller) {
        return ApiResponse.ok(Map.of("deleted", users.delete(caller.getName(), realm, userId)));
    }
}
