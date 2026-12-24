package zm.iam.keycloak;

import jakarta.ws.rs.NotFoundException;
import jakarta.ws.rs.core.Response;
import lombok.extern.slf4j.Slf4j;
import org.keycloak.admin.client.Keycloak;
import org.keycloak.admin.client.resource.ClientResource;
import org.keycloak.admin.client.resource.RealmResource;
import org.keycloak.admin.client.resource.UserResource;
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.representations.idm.CredentialRepresentation;
import org.keycloak.representations.idm.IdentityProviderRepresentation;
import org.keycloak.representations.idm.ProtocolMapperRepresentation;
import org.keycloak.representations.idm.RealmRepresentation;
import org.keycloak.representations.idm.RoleRepresentation;
import org.keycloak.representations.idm.UserRepresentation;
import org.keycloak.representations.idm.UserSessionRepresentation;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.keycloak.admin.client.resource.UserProfileResource;
import org.keycloak.representations.userprofile.config.UPAttribute;
import org.keycloak.representations.userprofile.config.UPAttributePermissions;
import org.keycloak.representations.userprofile.config.UPConfig;
import java.util.Set;

/**
 * Thin typed facade over the Keycloak Admin REST API — the ONLY place in
 * IAM that calls Keycloak Admin API methods directly. Reconcilers and
 * {@link zm.iam.keycloak.bootstrap.ServiceRealmProvisioner}
 * depend on this class rather than stringly-touching {@link Keycloak},
 * so we can add rate-limiting, tracing, or swap-out-the-transport
 * without ripple.
 *
 * <p>Scope in IAM-04: realm read/create/update, client CRUD, protocol
 * mapper CRUD, identity provider CRUD, realm role create-if-missing.
 * User-profile attribute handling is deferred (Keycloak's User Profile
 * API needs its own IAM ticket).
 */
@Slf4j
@Component
public class KeycloakAdminApi {

    private final KeycloakAdminSession session;

    public KeycloakAdminApi(KeycloakAdminSession session) {
        this.session = session;
    }

    // ── Realm ───────────────────────────────────────────────────────

    public Optional<RealmRepresentation> findRealm(String realmName) {
        try (Keycloak admin = session.client()) {
            return Optional.of(admin.realm(realmName).toRepresentation());
        } catch (NotFoundException e) {
            return Optional.empty();
        }
    }

    public boolean realmExists(String realmName) {
        return findRealm(realmName).isPresent();
    }

    /** Create a realm. Callers should check existence first — this method
     *  does NOT swallow "already exists" errors, so double-creates are
     *  visible. */
    public void createRealm(RealmRepresentation representation) {
        try (Keycloak admin = session.client()) {
            admin.realms().create(representation);
            log.info("[KeycloakAdminApi] Created realm '{}'", representation.getRealm());
        }
        // Without the master `admin` role (IVA-9.5) the rights over this realm
        // are ones Keycloak has just granted; the token in hand predates them.
        session.refreshRights();
    }

    /** Partial update — Keycloak's PUT on realm merges non-null fields,
     *  so we can safely send only the settings we manage. */
    public void updateRealm(String realmName, RealmRepresentation partial) {
        try (Keycloak admin = session.client()) {
            admin.realm(realmName).update(partial);
            log.info("[KeycloakAdminApi] Updated realm '{}'", realmName);
        }
    }

    // ── Clients ─────────────────────────────────────────────────────

    public List<ClientRepresentation> listClients(String realmName) {
        try (Keycloak admin = session.client()) {
            return admin.realm(realmName).clients().findAll();
        }
    }

    /** Business-clientId lookup — internal UUID is what update calls need. */
    public Optional<ClientRepresentation> findClient(String realmName, String clientId) {
        try (Keycloak admin = session.client()) {
            List<ClientRepresentation> hits = admin.realm(realmName).clients().findByClientId(clientId);
            return hits.isEmpty() ? Optional.empty() : Optional.of(hits.get(0));
        }
    }

    public void createClient(String realmName, ClientRepresentation client) {
        try (Keycloak admin = session.client()) {
            admin.realm(realmName).clients().create(client);
            log.info("[KeycloakAdminApi] Created client '{}' in realm '{}'",
                    client.getClientId(), realmName);
        }
    }

    /** {@code representation.id} MUST be the Keycloak UUID — the update
     *  endpoint keys on internal id, not business clientId. */
    public void updateClient(String realmName, ClientRepresentation representation) {
        try (Keycloak admin = session.client()) {
            RealmResource realm = admin.realm(realmName);
            ClientResource clientResource = realm.clients().get(representation.getId());
            clientResource.update(representation);
            log.info("[KeycloakAdminApi] Updated client '{}' (uuid={}) in realm '{}'",
                    representation.getClientId(), representation.getId(), realmName);
        }
    }

    // ── Protocol mappers ────────────────────────────────────────────

    public List<ProtocolMapperRepresentation> listProtocolMappers(String realmName, String clientUuid) {
        try (Keycloak admin = session.client()) {
            return admin.realm(realmName).clients().get(clientUuid).getProtocolMappers().getMappers();
        }
    }

    public void createProtocolMapper(String realmName, String clientUuid, ProtocolMapperRepresentation mapper) {
        try (Keycloak admin = session.client()) {
            admin.realm(realmName).clients().get(clientUuid).getProtocolMappers().createMapper(mapper);
            log.info("[KeycloakAdminApi] Created protocol mapper '{}' on client uuid={}",
                    mapper.getName(), clientUuid);
        }
    }

    public void updateProtocolMapper(String realmName, String clientUuid, ProtocolMapperRepresentation mapper) {
        try (Keycloak admin = session.client()) {
            admin.realm(realmName).clients().get(clientUuid).getProtocolMappers()
                    .update(mapper.getId(), mapper);
            log.info("[KeycloakAdminApi] Updated protocol mapper '{}' on client uuid={}",
                    mapper.getName(), clientUuid);
        }
    }

    public void deleteProtocolMapper(String realmName, String clientUuid, String mapperUuid, String mapperName) {
        try (Keycloak admin = session.client()) {
            admin.realm(realmName).clients().get(clientUuid).getProtocolMappers().delete(mapperUuid);
            log.info("[KeycloakAdminApi] Deleted protocol mapper '{}' (uuid={}) from client uuid={}",
                    mapperName, mapperUuid, clientUuid);
        }
    }

    // ── Identity providers ──────────────────────────────────────────

    public List<IdentityProviderRepresentation> listIdps(String realmName) {
        try (Keycloak admin = session.client()) {
            return admin.realm(realmName).identityProviders().findAll();
        }
    }

    public Optional<IdentityProviderRepresentation> findIdp(String realmName, String alias) {
        try (Keycloak admin = session.client()) {
            return Optional.of(admin.realm(realmName).identityProviders().get(alias).toRepresentation());
        } catch (NotFoundException e) {
            return Optional.empty();
        }
    }

    public void createIdp(String realmName, IdentityProviderRepresentation idp) {
        try (Keycloak admin = session.client()) {
            admin.realm(realmName).identityProviders().create(idp);
            log.info("[KeycloakAdminApi] Created IdP '{}' ({}) in realm '{}'",
                    idp.getAlias(), idp.getProviderId(), realmName);
        }
    }

    public void updateIdp(String realmName, String alias, IdentityProviderRepresentation idp) {
        try (Keycloak admin = session.client()) {
            admin.realm(realmName).identityProviders().get(alias).update(idp);
            log.info("[KeycloakAdminApi] Updated IdP '{}' in realm '{}'", alias, realmName);
        }
    }

    // ── Realm roles ─────────────────────────────────────────────────

    public boolean realmRoleExists(String realmName, String roleName) {
        try (Keycloak admin = session.client()) {
            admin.realm(realmName).roles().get(roleName).toRepresentation();
            return true;
        } catch (NotFoundException e) {
            return false;
        }
    }

    public void createRealmRole(String realmName, String roleName, String description) {
        RoleRepresentation role = new RoleRepresentation();
        role.setName(roleName);
        role.setDescription(description);
        role.setClientRole(false);
        try (Keycloak admin = session.client()) {
            admin.realm(realmName).roles().create(role);
            log.info("[KeycloakAdminApi] Created realm role '{}' in realm '{}'", roleName, realmName);
        }
    }

    /** Realm role names already granted to a user, realm-level only. */
    public List<String> userRealmRoleNames(String realmName, String userId) {
        try (Keycloak admin = session.client()) {
            return admin.realm(realmName).users().get(userId)
                    .roles().realmLevel().listEffective().stream()
                    .map(RoleRepresentation::getName)
                    .toList();
        }
    }

    /**
     * The user Keycloak creates behind a client with service accounts enabled.
     * Realm roles are granted to that user, not to the client, which is why
     * assigning a service account role needs this indirection.
     */
    public Optional<String> findServiceAccountUserId(String realmName, String clientId) {
        try (Keycloak admin = session.client()) {
            Optional<ClientRepresentation> client = admin.realm(realmName)
                    .clients().findByClientId(clientId).stream().findFirst();
            if (client.isEmpty()) {
                return Optional.empty();
            }
            UserRepresentation serviceAccount = admin.realm(realmName)
                    .clients().get(client.get().getId()).getServiceAccountUser();
            return Optional.ofNullable(serviceAccount).map(UserRepresentation::getId);
        } catch (NotFoundException e) {
            return Optional.empty();
        }
    }

    // ── IAM-10 user operations ──────────────────────────────────────

    /** Exact-email search inside a realm. Returns empty when not found. */
    public Optional<UserRepresentation> findUserByEmail(String realmName, String email) {
        try (Keycloak admin = session.client()) {
            List<UserRepresentation> hits = admin.realm(realmName).users().searchByEmail(email, true);
            return hits.isEmpty() ? Optional.empty() : Optional.of(hits.get(0));
        }
    }

    /** Create a disabled user (public register flow enables it after
     *  email verification). Returns the Keycloak UUID. */
    public String createUser(String realmName, String email, String firstName, String lastName,
                              boolean enabled) {
        UserRepresentation user = new UserRepresentation();
        user.setEmail(email);
        user.setUsername(email);
        user.setFirstName(firstName);
        user.setLastName(lastName);
        user.setEnabled(enabled);
        user.setEmailVerified(false);
        try (Keycloak admin = session.client();
             Response resp = admin.realm(realmName).users().create(user)) {
            if (resp.getStatus() == 201) {
                String location = resp.getHeaderString("Location");
                String id = location.substring(location.lastIndexOf('/') + 1);
                log.info("[KeycloakAdminApi] Created user id={} email='{}' in realm '{}' (enabled={})",
                        id, email, realmName, enabled);
                return id;
            }
            throw new KeycloakApiException(
                    "User create failed: HTTP " + resp.getStatus() + " body="
                            + (resp.hasEntity() ? resp.readEntity(String.class) : "<empty>"),
                    resp.getStatus());
        }
    }

    /** Toggle user enable/disable — post-verification flip and
     *  admin-side user management alike use this. */
    public void setUserEnabled(String realmName, String userId, boolean enabled) {
        try (Keycloak admin = session.client()) {
            UserRepresentation user = admin.realm(realmName).users().get(userId).toRepresentation();
            user.setEnabled(enabled);
            if (enabled) user.setEmailVerified(true);
            admin.realm(realmName).users().get(userId).update(user);
            log.info("[KeycloakAdminApi] User id={} enabled={} in realm '{}'", userId, enabled, realmName);
        }
    }

    /**
     * Enables a user WITHOUT marking the e-mail verified — unlike
     * {@link #setUserEnabled}, which treats enabling as the end of
     * verification. For realms that let an unconfirmed signup in
     * ({@code iam.public-auth.unverified-login-realms}). Also drops a
     * {@code VERIFY_EMAIL} required action, which would otherwise refuse the
     * password grant with "Account is not fully set up".
     */
    public void enableUserKeepingEmailUnverified(String realmName, String userId) {
        try (Keycloak admin = session.client()) {
            UserRepresentation user = admin.realm(realmName).users().get(userId).toRepresentation();
            user.setEnabled(true);
            if (user.getRequiredActions() != null) {
                user.setRequiredActions(user.getRequiredActions().stream()
                        .filter(a -> !"VERIFY_EMAIL".equals(a))
                        .toList());
            }
            admin.realm(realmName).users().get(userId).update(user);
            log.info("[KeycloakAdminApi] User id={} enabled (e-mail still unverified) in realm '{}'",
                    userId, realmName);
        }
    }

    /** Reset a user's password. {@code temporary=false} for public
     *  self-serve flows (register verification, password reset);
     *  {@code true} for admin-provisioned accounts that must change on
     *  first login. */
    public void resetUserPassword(String realmName, String userId, String newPassword, boolean temporary) {
        CredentialRepresentation cred = new CredentialRepresentation();
        cred.setType(CredentialRepresentation.PASSWORD);
        cred.setValue(newPassword);
        cred.setTemporary(temporary);
        try (Keycloak admin = session.client()) {
            admin.realm(realmName).users().get(userId).resetPassword(cred);
            log.info("[KeycloakAdminApi] Reset password for user id={} realm='{}' (temporary={})",
                    userId, realmName, temporary);
        }
    }

    /**
     * Ids of the users that carry {@code attribute=value} and have a verified
     * e-mail. Reads the matches page by page; Keycloak cannot filter on both.
     */
    public List<String> verifiedUserIdsWithAttribute(String realmName, String attribute, String value) {
        int page = 100;
        List<String> ids = new ArrayList<>();
        try (Keycloak admin = session.client()) {
            for (int first = 0; ; first += page) {
                List<UserRepresentation> hits = admin.realm(realmName).users()
                        .searchByAttributes(first, page, null, true, attribute + ":" + value);
                hits.stream().filter(u -> Boolean.TRUE.equals(u.isEmailVerified()))
                        .map(UserRepresentation::getId).forEach(ids::add);
                if (hits.size() < page) return ids;
            }
        }
    }

    /** Deletes the user's password; other ways of signing in stay. */
    public void removeUserPassword(String realmName, String userId) {
        try (Keycloak admin = session.client()) {
            UserResource user = admin.realm(realmName).users().get(userId);
            user.credentials().stream()
                    .filter(c -> CredentialRepresentation.PASSWORD.equals(c.getType()))
                    .forEach(c -> user.removeCredential(c.getId()));
            log.info("[KeycloakAdminApi] Removed the password of user id={} in realm '{}'", userId, realmName);
        }
    }

    /** Signs a user out everywhere: every session and its refresh tokens end. */
    public void signOutAllSessions(String realmName, String userId) {
        try (Keycloak admin = session.client()) {
            admin.realm(realmName).users().get(userId).logout();
            log.info("[KeycloakAdminApi] Signed out every session of user id={} in realm '{}'", userId, realmName);
        }
    }

    /** Signs a user out everywhere except in {@code keepSessionId}. */
    public void signOutOtherSessions(String realmName, String userId, String keepSessionId) {
        try (Keycloak admin = session.client()) {
            admin.realm(realmName).users().get(userId).getUserSessions().stream()
                    .map(UserSessionRepresentation::getId)
                    .filter(id -> !id.equals(keepSessionId))
                    .forEach(id -> admin.realm(realmName).deleteSession(id, false));
        }
    }

    /**
     * Applies set → append → remove to a user's attributes in that order, and
     * returns the user as it now stands.
     *
     * <p>Append is what Ivy needs on every event creation: one more id in
     * {@code eventIds}, without knowing or clobbering what is already there.
     * Reading, merging and writing in one call is what keeps two events
     * created at the same time from erasing each other — the read-modify-write
     * a caller would otherwise do outside this method has no such protection.
     *
     * <p>Appending a value that is already present is a no-op rather than a
     * duplicate: the attribute is a set of ids in all but name, and a token
     * carrying the same event twice helps nobody.
     */
    public UserRepresentation patchUserAttributes(String realmName, String userId,
                                                   Map<String, List<String>> set,
                                                   Map<String, List<String>> append,
                                                   Map<String, List<String>> remove) {
        try (Keycloak admin = session.client()) {
            UserResource resource = admin.realm(realmName).users().get(userId);
            UserRepresentation user = resource.toRepresentation();

            Map<String, List<String>> attributes = user.getAttributes() == null
                    ? new HashMap<>()
                    : new HashMap<>(user.getAttributes());

            if (set != null) {
                // Setting an attribute to nothing takes it off the user.
                set.forEach((key, values) -> {
                    if (values == null || values.isEmpty()) {
                        attributes.remove(key);
                    } else {
                        attributes.put(key, new ArrayList<>(values));
                    }
                });
            }
            if (append != null) {
                append.forEach((key, values) -> {
                    List<String> current = new ArrayList<>(
                            attributes.getOrDefault(key, List.of()));
                    values.stream().filter(v -> !current.contains(v)).forEach(current::add);
                    attributes.put(key, current);
                });
            }
            if (remove != null) {
                remove.forEach((key, values) -> {
                    List<String> current = new ArrayList<>(
                            attributes.getOrDefault(key, List.of()));
                    current.removeAll(values);
                    if (current.isEmpty()) {
                        attributes.remove(key);
                    } else {
                        attributes.put(key, current);
                    }
                });
            }

            user.setAttributes(attributes);
            resource.update(user);
            log.info("[KeycloakAdminApi] Patched attributes for user id={} realm='{}' keys={}",
                    userId, realmName, attributes.keySet());
            return resource.toRepresentation();
        }
    }

    /** Drop a single user attribute. A user who has no such attribute is
     *  left untouched — callers use this to clear a one-shot flag
     *  ({@code mustChangePassword}) and must not care whether it was set. */
    public void removeUserAttribute(String realmName, String userId, String key) {
        try (Keycloak admin = session.client()) {
            UserResource resource = admin.realm(realmName).users().get(userId);
            UserRepresentation user = resource.toRepresentation();
            Map<String, List<String>> attributes = user.getAttributes();
            if (attributes == null || !attributes.containsKey(key)) return;
            // toRepresentation may hand back an immutable map.
            Map<String, List<String>> copy = new HashMap<>(attributes);
            copy.remove(key);
            user.setAttributes(copy);
            resource.update(user);
            log.info("[KeycloakAdminApi] Removed attribute '{}' from user id={} realm='{}'",
                    key, userId, realmName);
        }
    }

    /** Assign realm-level roles to a user by role name. */
    public void addUserRealmRoles(String realmName, String userId, List<String> roleNames) {
        if (roleNames == null || roleNames.isEmpty()) return;
        try (Keycloak admin = session.client()) {
            RealmResource realm = admin.realm(realmName);
            List<RoleRepresentation> roles = roleNames.stream()
                    .map(name -> realm.roles().get(name).toRepresentation())
                    .toList();
            realm.users().get(userId).roles().realmLevel().add(roles);
            log.info("[KeycloakAdminApi] Assigned roles {} to user id={} realm='{}'",
                    roleNames, userId, realmName);
        }
    }
    /**
     * Ensures every named attribute is declared on the realm's user profile.
     *
     * <p>Nothing else in this service touched the user profile, which is why
     * attributes could be written, answered 204, and simply not be there
     * afterwards: Keycloak's declarative profile discards anything it does not
     * know. That fault emptied the old eventIds claim for every user, and it
     * was doing the same to orgId.
     *
     * <p>Additive. Attributes are removed only when they were declared by a
     * manifest and have since been dropped from it — the caller decides that;
     * this method never deletes a built-in, and username/email/firstName/
     * lastName are Keycloak's own.
     *
     * <p>An attribute in {@code lists} may hold several values. One declared
     * before as single-valued is widened; none is ever narrowed, because
     * Keycloak would then refuse the users who already hold two.
     *
     * @return the names added or widened, empty when the profile already fits
     */
    public List<String> ensureUserProfileAttributes(String realmName, List<String> attributeNames,
                                                    Set<String> lists) {
        if (attributeNames == null || attributeNames.isEmpty()) {
            return List.of();
        }
        try (Keycloak admin = session.client()) {
            UserProfileResource profile = admin.realm(realmName).users().userProfile();
            UPConfig config = profile.getConfiguration();

            List<String> existing = config.getAttributes() == null
                    ? new ArrayList<>()
                    : config.getAttributes().stream().map(UPAttribute::getName).toList();

            List<UPAttribute> attributes = config.getAttributes() == null
                    ? new ArrayList<>()
                    : new ArrayList<>(config.getAttributes());

            List<String> added = new ArrayList<>();
            for (String name : attributeNames) {
                boolean list = lists.contains(name);
                if (existing.contains(name)) {
                    if (!list) continue;
                    UPAttribute current = attributes.stream()
                            .filter(a -> name.equals(a.getName())).findFirst().orElseThrow();
                    if (current.isMultivalued()) continue;
                    current.setMultivalued(true);
                    added.add(name);
                    continue;
                }
                attributes.add(declare(name, list));
                added.add(name);
            }

            if (added.isEmpty()) {
                return List.of();
            }

            config.setAttributes(attributes);
            profile.update(config);
            log.info("[KeycloakAdminApi] Declared user-profile attributes {} on realm '{}'",
                    added, realmName);
            return added;
        }
    }

    /**
     * A custom attribute both the admin API and the user may write.
     *
     * <p>Not required, and no validators: these carry ids and flags the product
     * sets, so a validation rule here would reject a perfectly good write from
     * a service and be invisible until it did.
     */
    private static UPAttribute declare(String name, boolean list) {
        UPAttribute attribute = new UPAttribute();
        attribute.setName(name);
        attribute.setMultivalued(list);

        UPAttributePermissions permissions = new UPAttributePermissions();
        permissions.setView(Set.of("admin", "user"));
        permissions.setEdit(Set.of("admin"));
        attribute.setPermissions(permissions);

        return attribute;
    }
}
