package zm.iam.keycloak;

import jakarta.ws.rs.NotFoundException;
import jakarta.ws.rs.core.Response;
import lombok.extern.slf4j.Slf4j;
import org.keycloak.admin.client.Keycloak;
import org.keycloak.admin.client.resource.RealmResource;
import org.keycloak.admin.client.resource.RoleScopeResource;
import org.keycloak.admin.client.resource.UserResource;
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.representations.idm.CredentialRepresentation;
import org.keycloak.representations.idm.RoleRepresentation;
import org.keycloak.representations.idm.UserRepresentation;
import org.springframework.stereotype.Component;
import zm.iam.common.exception.BusinessException;
import zm.iam.common.exception.ErrorCode;
import zm.iam.user.dto.CreateUserRequest;
import zm.iam.user.dto.UserFilter;
import zm.iam.user.dto.UserView;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.Consumer;

/**
 * The Keycloak side of {@code /internal/users/**}: what {@link KeycloakAdminApi}
 * is for realms and clients. Knows nothing about who is asking; that is
 * {@link zm.iam.user.InternalUserService}.
 *
 * <p>A user that does not exist surfaces as {@link NotFoundException}.
 */
@Slf4j
@Component
public class KeycloakUserApi {

    private static final String REALM_MANAGEMENT = "realm-management";
    private static final String SERVICE_ACCOUNT_PREFIX = "service-account-";
    private static final int COUNT_PAGE = 200;

    private final KeycloakAdminSession session;

    public KeycloakUserApi(KeycloakAdminSession session) {
        this.session = session;
    }

    // ── Reading ─────────────────────────────────────────────────────

    public UserView get(String realmName, String userId) {
        try (Keycloak admin = session.client()) {
            return view(admin.realm(realmName), userId);
        }
    }

    public Optional<UserView> findByEmail(String realmName, String email) {
        try (Keycloak admin = session.client()) {
            RealmResource realm = admin.realm(realmName);
            return realm.users().searchByEmail(email, true).stream().findFirst()
                    .map(u -> UserView.of(u, effectiveRoles(realm, u.getId())));
        }
    }

    public Optional<UserView> findByUsername(String realmName, String username) {
        try (Keycloak admin = session.client()) {
            RealmResource realm = admin.realm(realmName);
            return realm.users().searchByUsername(username, true).stream().findFirst()
                    .map(u -> UserView.of(u, effectiveRoles(realm, u.getId())));
        }
    }

    /**
     * One page of Keycloak's own paging. Role and attribute together page over
     * the attribute, and the role is left to the caller, who sees the roles.
     *
     * @param withRoles asks Keycloak for the roles of every user on the page
     */
    public List<UserView> page(String realmName, UserFilter filter, int first, int max, boolean withRoles) {
        try (Keycloak admin = session.client()) {
            RealmResource realm = admin.realm(realmName);
            return rows(realm, filter, first, max).stream()
                    .map(u -> UserView.of(u, withRoles ? effectiveRoles(realm, u.getId()) : null))
                    .toList();
        }
    }

    public long count(String realmName, UserFilter filter) {
        try (Keycloak admin = session.client()) {
            RealmResource realm = admin.realm(realmName);
            if (filter.role() == null && filter.attribute() == null) {
                return realm.users().count();
            }
            boolean checkRole = filter.role() != null && filter.attribute() != null;
            long total = 0;
            for (int first = 0; ; first += COUNT_PAGE) {
                List<UserRepresentation> page = rows(realm, filter, first, COUNT_PAGE);
                total += checkRole
                        ? page.stream().filter(u -> effectiveRoles(realm, u.getId()).contains(filter.role())).count()
                        : page.size();
                if (page.size() < COUNT_PAGE) return total;
            }
        }
    }

    /** False for somebody who only ever signed in through an identity provider. */
    public boolean hasPassword(String realmName, String userId) {
        try (Keycloak admin = session.client()) {
            return admin.realm(realmName).users().get(userId).credentials().stream()
                    .anyMatch(c -> CredentialRepresentation.PASSWORD.equals(c.getType()));
        }
    }

    /** A service account, or somebody who may administer the realm itself. */
    public boolean isPrivileged(String realmName, String userId) {
        try (Keycloak admin = session.client()) {
            RealmResource realm = admin.realm(realmName);
            UserResource user = realm.users().get(userId);
            String username = user.toRepresentation().getUsername();
            if (username != null && username.startsWith(SERVICE_ACCOUNT_PREFIX)) return true;
            for (ClientRepresentation client : realm.clients().findByClientId(REALM_MANAGEMENT)) {
                if (!user.roles().clientLevel(client.getId()).listEffective().isEmpty()) return true;
            }
            return false;
        }
    }

    /** True when holding this realm role also means holding a role of some client. */
    public boolean carriesClientRoles(String realmName, String roleName) {
        try (Keycloak admin = session.client()) {
            RealmResource realm = admin.realm(realmName);
            return carriesClientRoles(realm, role(realm, roleName), new HashSet<>());
        }
    }

    private static boolean carriesClientRoles(RealmResource realm, RoleRepresentation role, Set<String> seen) {
        if (!role.isComposite() || !seen.add(role.getId())) return false;
        for (RoleRepresentation part : realm.rolesById().getRoleComposites(role.getId())) {
            if (Boolean.TRUE.equals(part.getClientRole()) || carriesClientRoles(realm, part, seen)) return true;
        }
        return false;
    }

    // ── Writing ─────────────────────────────────────────────────────

    /** Creates the user with password and roles, or not at all. */
    public UserView create(String realmName, CreateUserRequest req) {
        UserRepresentation user = new UserRepresentation();
        user.setUsername(req.email());
        user.setEmail(req.email());
        user.setFirstName(req.firstName());
        user.setLastName(req.lastName());
        user.setEnabled(!Boolean.FALSE.equals(req.enabled()));
        user.setEmailVerified(Boolean.TRUE.equals(req.emailVerified()));
        user.setAttributes(req.attributes());
        if (req.password() != null) {
            CredentialRepresentation credential = new CredentialRepresentation();
            credential.setType(CredentialRepresentation.PASSWORD);
            credential.setValue(req.password());
            credential.setTemporary(Boolean.TRUE.equals(req.passwordTemporary()));
            user.setCredentials(List.of(credential));
        }

        try (Keycloak admin = session.client()) {
            RealmResource realm = admin.realm(realmName);
            List<RoleRepresentation> roles = roles(realm, req.realmRoles());
            String userId = create(realm, user);
            try {
                if (!roles.isEmpty()) realm.users().get(userId).roles().realmLevel().add(roles);
                return view(realm, userId);
            } catch (RuntimeException e) {
                // An account that can sign in and see nothing, and whose e-mail
                // is taken when the caller tries again, is worse than none.
                realm.users().get(userId).remove();
                throw e;
            }
        }
    }

    private static String create(RealmResource realm, UserRepresentation user) {
        try (Response resp = realm.users().create(user)) {
            if (resp.getStatus() != 201) {
                throw new KeycloakApiException("User create failed: HTTP " + resp.getStatus() + " body="
                        + (resp.hasEntity() ? resp.readEntity(String.class) : "<empty>"), resp.getStatus());
            }
            String location = resp.getHeaderString("Location");
            return location.substring(location.lastIndexOf('/') + 1);
        }
    }

    /** Adds the roles; the ones already held are not an error. */
    public UserView addRoles(String realmName, String userId, List<String> roleNames) {
        try (Keycloak admin = session.client()) {
            RealmResource realm = admin.realm(realmName);
            List<RoleRepresentation> roles = roles(realm, roleNames);
            if (!roles.isEmpty()) realm.users().get(userId).roles().realmLevel().add(roles);
            return view(realm, userId);
        }
    }

    /**
     * Leaves the user with exactly these roles, next to Keycloak's built-in
     * ones. Adds before it removes: if the second half fails the user has too
     * many roles for a moment, never none.
     */
    public UserView replaceRoles(String realmName, String userId, List<String> roleNames) {
        try (Keycloak admin = session.client()) {
            RealmResource realm = admin.realm(realmName);
            RoleScopeResource held = realm.users().get(userId).roles().realmLevel();
            List<RoleRepresentation> wanted = roles(realm, roleNames);
            List<RoleRepresentation> extra = held.listAll().stream()
                    .filter(r -> !isBuiltIn(r.getName()) && !roleNames.contains(r.getName()))
                    .toList();
            if (!wanted.isEmpty()) held.add(wanted);
            if (!extra.isEmpty()) held.remove(extra);
            return view(realm, userId);
        }
    }

    /** Unlike {@link KeycloakAdminApi#setUserEnabled}, says nothing about the e-mail. */
    public UserView setEnabled(String realmName, String userId, boolean enabled) {
        return update(realmName, userId, user -> user.setEnabled(enabled));
    }

    public UserView rename(String realmName, String userId, String firstName, String lastName) {
        return update(realmName, userId, user -> {
            user.setFirstName(firstName);
            user.setLastName(lastName);
        });
    }

    /** @return false when there was no such user */
    public boolean delete(String realmName, String userId) {
        try (Keycloak admin = session.client()) {
            admin.realm(realmName).users().get(userId).remove();
            return true;
        } catch (NotFoundException gone) {
            return false;
        }
    }

    // ── helpers ─────────────────────────────────────────────────────

    private UserView update(String realmName, String userId, Consumer<UserRepresentation> change) {
        try (Keycloak admin = session.client()) {
            RealmResource realm = admin.realm(realmName);
            UserRepresentation user = realm.users().get(userId).toRepresentation();
            change.accept(user);
            realm.users().get(userId).update(user);
            return view(realm, userId);
        }
    }

    private static List<UserRepresentation> rows(RealmResource realm, UserFilter filter, int first, int max) {
        if (filter.search() != null) {
            // Keycloak drops every other condition here; the caller applies them.
            return realm.users().search(filter.search(), first, max, false);
        }
        if (filter.attribute() != null) {
            return realm.users().searchByAttributes(first, max, filter.enabled(), false, filter.query());
        }
        if (filter.role() != null) {
            try {
                return realm.roles().get(filter.role()).getUserMembers(false, first, max);
            } catch (NotFoundException e) {
                throw noSuchRole(filter.role());
            }
        }
        return realm.users().list(first, max);
    }

    private static UserView view(RealmResource realm, String userId) {
        return UserView.of(realm.users().get(userId).toRepresentation(), effectiveRoles(realm, userId));
    }

    private static List<String> effectiveRoles(RealmResource realm, String userId) {
        return realm.users().get(userId).roles().realmLevel().listEffective().stream()
                .map(RoleRepresentation::getName)
                .toList();
    }

    private static List<RoleRepresentation> roles(RealmResource realm, List<String> names) {
        List<RoleRepresentation> roles = new ArrayList<>();
        if (names != null) names.forEach(name -> roles.add(role(realm, name)));
        return roles;
    }

    private static RoleRepresentation role(RealmResource realm, String name) {
        try {
            return realm.roles().get(name).toRepresentation();
        } catch (NotFoundException e) {
            // Its own error: a missing role must not read as a missing user.
            throw noSuchRole(name);
        }
    }

    private static BusinessException noSuchRole(String name) {
        return new BusinessException(ErrorCode.VALIDATION_ERROR, "Realm role '" + name + "' does not exist");
    }

    private static boolean isBuiltIn(String role) {
        return role.equals("offline_access") || role.equals("uma_authorization")
                || role.startsWith("default-roles-");
    }
}
