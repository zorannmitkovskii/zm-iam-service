package zm.iam.user;

import jakarta.ws.rs.ClientErrorException;
import jakarta.ws.rs.NotFoundException;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;
import tools.jackson.databind.JsonNode;
import zm.iam.audit.AuditEvent;
import zm.iam.audit.AuditService;
import zm.iam.audit.TargetType;
import zm.iam.common.exception.BusinessException;
import zm.iam.common.exception.ErrorCode;
import zm.iam.keycloak.KeycloakAdminApi;
import zm.iam.keycloak.KeycloakApiException;
import zm.iam.keycloak.KeycloakUserApi;
import zm.iam.provisioning.persistence.AppliedManifestRepository;
import zm.iam.security.internal.ServiceIdFromAzp;
import zm.iam.user.dto.AttributePatchRequest;
import zm.iam.user.dto.CreateUserRequest;
import zm.iam.user.dto.UserFilter;
import zm.iam.user.dto.UserView;

import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Supplier;

/**
 * What a service may do to the users of a realm it owns, and the trail it
 * leaves. That the realm is the caller's has been settled by
 * {@link zm.iam.security.internal.RealmScopeAuthorizationFilter}.
 *
 * <p>Two rules keep "manages its users" from becoming "manages Keycloak":
 * a service hands out only the realm roles its own manifest declares, and it
 * cannot set the password of an account that administers the realm.
 *
 * <p>{@code caller} is the token's {@code azp}, e.g. {@code ivy-events-be-svc}.
 */
@Slf4j
@Service
public class InternalUserService {

    /** More than this in one answer is a job for paging. */
    static final int MAX_PAGE = 1000;
    private static final int SMOKE_PAGE = 20;

    private final KeycloakUserApi users;
    private final KeycloakAdminApi keycloak;
    private final AppliedManifestRepository manifests;
    private final AuditService audit;

    public InternalUserService(KeycloakUserApi users, KeycloakAdminApi keycloak,
                               AppliedManifestRepository manifests, AuditService audit) {
        this.users = users;
        this.keycloak = keycloak;
        this.manifests = manifests;
        this.audit = audit;
    }

    // ── Reading ─────────────────────────────────────────────────────

    public UserView get(String realm, String userId) {
        return translated(() -> users.get(realm, userId));
    }

    /**
     * Exact matches; with neither an e-mail nor a username, the first page of
     * the realm. Empty rather than an error when the realm itself is missing:
     * the ownership row says it is the caller's, so that is drift between IAM
     * and Keycloak and not something the caller got wrong.
     */
    public List<UserView> search(String realm, String email, String username) {
        try {
            if (StringUtils.hasText(email)) return users.findByEmail(realm, email).stream().toList();
            if (StringUtils.hasText(username)) return users.findByUsername(realm, username).stream().toList();
            return users.page(realm, new UserFilter(null, null, null, null), 0, SMOKE_PAGE, false);
        } catch (NotFoundException e) {
            log.warn("[InternalUsers] Realm '{}' is owned by the caller but missing in Keycloak", realm);
            return List.of();
        }
    }

    public List<UserView> page(String realm, UserFilter filter, int first, int max, boolean withRoles) {
        if (first < 0 || max < 1 || max > MAX_PAGE) {
            throw new BusinessException(ErrorCode.VALIDATION_ERROR,
                    "first must be 0 or more and max between 1 and " + MAX_PAGE);
        }
        return translated(() -> users.page(realm, filter, first, max, withRoles));
    }

    public long count(String realm, UserFilter filter) {
        return translated(() -> users.count(realm, filter));
    }

    public boolean hasPassword(String realm, String userId) {
        return translated(() -> users.hasPassword(realm, userId));
    }

    // ── Writing ─────────────────────────────────────────────────────

    public UserView create(String caller, String realm, CreateUserRequest req) {
        List<String> roles = req.realmRoles() == null ? List.of() : req.realmRoles();
        Set<String> attributes = req.attributes() == null ? Set.of() : req.attributes().keySet();
        Map<String, Object> detail = Map.of("roles", roles, "attributes", List.copyOf(attributes));
        assertAssignable(caller, realm, "new", roles);
        UserView created;
        try {
            created = translated(() -> users.create(realm, req));
        } catch (RuntimeException e) {
            record(caller, realm, "new", "CREATE", detail, false);
            throw e;
        }
        record(caller, realm, created.id(), "CREATE", detail, true);
        return created;
    }

    public UserView patchAttributes(String caller, String realm, String userId, AttributePatchRequest req) {
        Set<String> keys = new TreeSet<>();
        if (req.set() != null) keys.addAll(req.set().keySet());
        if (req.append() != null) keys.addAll(req.append().keySet());
        if (req.remove() != null) keys.addAll(req.remove().keySet());
        return audited(caller, realm, userId, "UPDATE_ATTRIBUTES", Map.of("attributes", List.copyOf(keys)),
                () -> UserView.of(keycloak.patchUserAttributes(
                        realm, userId, req.set(), req.append(), req.remove()), null));
    }

    public void setPassword(String caller, String realm, String userId, String password, boolean temporary) {
        if (translated(() -> users.isPrivileged(realm, userId))) {
            record(caller, realm, userId, "SET_PASSWORD", Map.of("reason", "PRIVILEGED_ACCOUNT"), false);
            throw new BusinessException(ErrorCode.AUTHZ_ACCESS_DENIED,
                    "The password of a service account or a realm administrator cannot be set here");
        }
        audited(caller, realm, userId, "SET_PASSWORD", Map.of("temporary", temporary), () -> {
            keycloak.resetUserPassword(realm, userId, password, temporary);
            return null;
        });
    }

    public UserView replaceRoles(String caller, String realm, String userId, List<String> roles) {
        assertAssignable(caller, realm, userId, roles);
        return audited(caller, realm, userId, "REPLACE_ROLES", Map.of("roles", roles),
                () -> users.replaceRoles(realm, userId, roles));
    }

    public UserView addRoles(String caller, String realm, String userId, List<String> roles) {
        assertAssignable(caller, realm, userId, roles);
        return audited(caller, realm, userId, "ADD_ROLES", Map.of("roles", roles),
                () -> users.addRoles(realm, userId, roles));
    }

    public UserView setEnabled(String caller, String realm, String userId, boolean enabled) {
        return audited(caller, realm, userId, enabled ? "ENABLE" : "DISABLE", Map.of(),
                () -> users.setEnabled(realm, userId, enabled));
    }

    public UserView rename(String caller, String realm, String userId, String firstName, String lastName) {
        return audited(caller, realm, userId, "RENAME", Map.of(),
                () -> users.rename(realm, userId, firstName, lastName));
    }

    public void signOut(String caller, String realm, String userId) {
        audited(caller, realm, userId, "SIGN_OUT", Map.of(), () -> {
            keycloak.signOutAllSessions(realm, userId);
            return null;
        });
    }

    public boolean delete(String caller, String realm, String userId) {
        return audited(caller, realm, userId, "DELETE", Map.of(), () -> users.delete(realm, userId));
    }

    /**
     * Refuses every role the caller's latest manifest does not declare for this
     * realm, and a declared one that somebody made carry client roles (which is
     * how a harmless name could come to include {@code realm-management}).
     */
    private void assertAssignable(String caller, String realm, String target, List<String> roles) {
        if (roles.isEmpty()) return;
        Set<String> refused = new TreeSet<>(roles);
        refused.removeAll(declaredRoles(caller, realm));
        if (refused.isEmpty()) {
            roles.stream()
                    .filter(role -> translated(() -> users.carriesClientRoles(realm, role)))
                    .forEach(refused::add);
        }
        if (!refused.isEmpty()) {
            record(caller, realm, target, "ASSIGN_ROLES",
                    Map.of("reason", "ROLE_NOT_ASSIGNABLE", "roles", List.copyOf(refused)), false);
            throw new BusinessException(ErrorCode.AUTHZ_ACCESS_DENIED,
                    "Role(s) " + refused + " may not be assigned in realm '" + realm + "' by '" + caller + "'");
        }
    }

    private Set<String> declaredRoles(String caller, String realm) {
        Set<String> declared = new HashSet<>();
        ServiceIdFromAzp.map(caller)
                .flatMap(manifests::findFirstByServiceIdOrderByVersionDesc)
                .ifPresent(applied -> {
                    for (JsonNode node : applied.getManifestJson().path("realms")) {
                        if (!realm.equals(node.path("name").asString(""))) continue;
                        for (JsonNode role : node.path("realmRoles")) declared.add(role.asString(""));
                    }
                });
        return declared;
    }

    private <T> T audited(String caller, String realm, String userId, String operation,
                          Map<String, Object> detail, Supplier<T> work) {
        T result;
        try {
            result = translated(work);
        } catch (RuntimeException e) {
            record(caller, realm, userId, operation, detail, false);
            throw e;
        }
        record(caller, realm, userId, operation, detail, true);
        return result;
    }

    /** Keycloak's refusals in the words of this API; anything else is IAM's own 500. */
    private static <T> T translated(Supplier<T> work) {
        try {
            return work.get();
        } catch (NotFoundException e) {
            throw new BusinessException(ErrorCode.USER_NOT_FOUND, "User not found");
        } catch (ClientErrorException e) {
            throw refusal(e.getResponse().getStatus(), e);
        } catch (KeycloakApiException e) {
            throw refusal(e.getStatus(), e);
        }
    }

    private static RuntimeException refusal(int status, RuntimeException cause) {
        return switch (status) {
            case 400 -> new BusinessException(ErrorCode.VALIDATION_ERROR, "Keycloak rejected the values");
            case 409 -> new BusinessException(ErrorCode.DUPLICATE_RESOURCE,
                    "A user with this e-mail already exists");
            default -> cause;
        };
    }

    private void record(String caller, String realm, String userId, String operation,
                        Map<String, Object> detail, boolean success) {
        audit.record(AuditEvent.builder()
                .caller(caller).realm(realm)
                .targetType(TargetType.USER).targetId(userId)
                .operation(operation).detail(detail).success(success)
                .build());
    }
}
