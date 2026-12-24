package zm.iam.user;

import dasniko.testcontainers.keycloak.KeycloakContainer;
import jakarta.ws.rs.ForbiddenException;
import jakarta.ws.rs.NotAuthorizedException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.keycloak.admin.client.Keycloak;
import org.keycloak.admin.client.KeycloakBuilder;
import org.keycloak.admin.client.resource.RealmResource;
import org.keycloak.admin.client.resource.UserProfileResource;
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.representations.idm.RealmRepresentation;
import org.keycloak.representations.idm.RoleRepresentation;
import org.keycloak.representations.idm.UserRepresentation;
import org.keycloak.representations.userprofile.config.UPAttribute;
import org.keycloak.representations.userprofile.config.UPAttributePermissions;
import org.keycloak.representations.userprofile.config.UPConfig;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.Container;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.images.builder.Transferable;
import org.testcontainers.junit.jupiter.Testcontainers;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import zm.iam.provisioning.ApplyResult;
import zm.iam.provisioning.ProvisioningIT;
import zm.iam.provisioning.ProvisioningService;
import zm.iam.provisioning.dto.ClientDeclaration;
import zm.iam.provisioning.dto.ClientType;
import zm.iam.provisioning.dto.ProtocolMapperDeclaration;
import zm.iam.provisioning.dto.RealmDeclaration;
import zm.iam.provisioning.dto.ServiceProvisioningManifest;
import zm.iam.provisioning.ownership.OwnershipService;
import zm.iam.provisioning.ownership.ResourceType;
import zm.iam.security.internal.OwnedRealmsCache;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * {@code /internal/users/**} against a real Keycloak, with IAM signed in as the
 * client {@code scripts/keycloak-bootstrap.sh} leaves behind: it starts with
 * the master {@code admin} role, like the one in use today, and the script
 * takes that away. So every test here that passes also says the narrow rights
 * are enough, and the last ones say what they are not enough for (IVA-9.5).
 */
@Testcontainers
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class InternalUsersIT {

    private static final String ADMIN_CLIENT = "admin-service";
    private static final String ADMIN_SECRET = "it-secret";
    private static final String SVC = "ivy-events-be-svc";
    private static final String SVC_SECRET = "ivy-svc-it-secret";
    private static final String REALM = "event-app-it";
    /** Exists before IAM does, so its rights come from the script and not from Keycloak. */
    private static final String OLD_REALM = "older-it";
    private static final String FOREIGN_REALM = "presmetko-it";

    static final KeycloakContainer KEYCLOAK = new KeycloakContainer("quay.io/keycloak/keycloak:26.2.4")
            .withStartupTimeout(Duration.ofMinutes(5));
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:16-alpine")
            .withDatabaseName("iam_db").withUsername("iam_user").withPassword("iam_pass");

    static {
        KEYCLOAK.start();
        POSTGRES.start();
        ProvisioningIT.seedAdminServiceClient(KEYCLOAK);
        try (Keycloak root = root()) {
            RealmRepresentation old = new RealmRepresentation();
            old.setRealm(OLD_REALM);
            old.setEnabled(true);
            root.realms().create(old);
        }
        // Twice: the second run is the one that has to change nothing.
        runBootstrapScript();
        runBootstrapScript();
    }

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        r.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        r.add("spring.datasource.username", POSTGRES::getUsername);
        r.add("spring.datasource.password", POSTGRES::getPassword);
        r.add("iam.keycloak.base-url", KEYCLOAK::getAuthServerUrl);
        r.add("iam.keycloak.admin-client-id", () -> ADMIN_CLIENT);
        r.add("iam.keycloak.admin-client-secret", () -> ADMIN_SECRET);
        r.add("iam.keycloak.admin-realm", () -> "master");
        r.add("iam.keycloak.self-bootstrap-enabled", () -> "true");
        r.add("iam.security.internal.issuer-uri",
                () -> KEYCLOAK.getAuthServerUrl().replaceAll("/$", "") + "/realms/zm-services");
    }

    @LocalServerPort int port;
    @Autowired ProvisioningService provisioning;
    @Autowired OwnershipService ownership;
    @Autowired OwnedRealmsCache ownedRealms;
    @Autowired JdbcTemplate jdbc;

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static boolean seeded;
    private static String token;

    @BeforeEach
    void seed() {
        if (seeded) return;
        // What earlier versions of IAM left in every realm: packages with room for one.
        try (Keycloak root = root()) {
            UserProfileResource profile = root.realm(OLD_REALM).users().userProfile();
            UPConfig config = profile.getConfiguration();
            UPAttribute packages = new UPAttribute("packages",
                    new UPAttributePermissions(Set.of("admin", "user"), Set.of("admin")));
            packages.setMultivalued(false);
            config.addOrReplaceAttribute(packages);
            profile.update(config);
        }
        ApplyResult result = provisioning.apply(new ServiceProvisioningManifest("ivy-events-be", 1, List.of(
                realm(REALM, List.of(client("eventFE-it", ClientType.PUBLIC, null)),
                        List.of("USER", "ADMIN", "AGENCY", "AGENCY_MEMBER", "SNEAKY")),
                realm(OLD_REALM, List.of(client("eventFE-old-it", ClientType.PUBLIC, null)), List.of("USER")),
                realm("zm-services", List.of(client(SVC, ClientType.CONFIDENTIAL, List.of("iam-client"))), null))));
        assertThat(result.status()).isEqualTo(ApplyResult.Status.APPLIED);
        ownership.registerBootstrap(FOREIGN_REALM, FOREIGN_REALM, ResourceType.REALM);
        ownedRealms.invalidateAll();

        try (Keycloak root = root()) {
            RealmResource services = root.realm("zm-services");
            ClientRepresentation svc = services.clients().findByClientId(SVC).getFirst();
            svc.setSecret(SVC_SECRET);
            services.clients().get(svc.getId()).update(svc);
            // Somebody with a good token and no business here.
            ClientRepresentation stranger = new ClientRepresentation();
            stranger.setClientId("stranger-svc");
            stranger.setSecret(SVC_SECRET);
            stranger.setPublicClient(false);
            stranger.setServiceAccountsEnabled(true);
            services.clients().create(stranger).close();

            RealmResource app = root.realm(REALM);
            ClientRepresentation fe = app.clients().findByClientId("eventFE-it").getFirst();
            fe.setDirectAccessGrantsEnabled(true);
            app.clients().get(fe.getId()).update(fe);
            // A role with a harmless name that somebody turned into an administrator.
            String management = app.clients().findByClientId("realm-management").getFirst().getId();
            app.roles().get("SNEAKY").addComposites(List.of(
                    app.clients().get(management).roles().get("manage-users").toRepresentation()));
        }
        token = serviceToken(SVC);
        seeded = true;
    }

    // ── who may call ───────────────────────────────────────────────

    @Test
    @DisplayName("No token is 401; a token without iam-client and a foreign realm are 403, on every kind of call")
    void perimeter() throws Exception {
        String stranger = serviceToken("stranger-svc");
        for (String[] call : new String[][] {
                {"GET", "", null}, {"GET", "/count", null}, {"GET", "/some-id", null},
                {"POST", "", "{\"email\":\"x@example.mk\"}"},
                {"PUT", "/some-id/password", "{\"password\":\"x\"}"},
                {"GET", "/some-id/password", null},
                {"PUT", "/some-id/roles", "{\"roles\":[\"USER\"]}"},
                {"POST", "/some-id/roles", "{\"roles\":[\"USER\"]}"},
                {"PUT", "/some-id/enabled", "{\"enabled\":false}"},
                {"PUT", "/some-id/profile", "{}"},
                {"POST", "/some-id/logout", null},
                {"DELETE", "/some-id", null}}) {
            assertThat(send(null, call[0], call[1], REALM, call[2]).statusCode()).as("%s %s", call).isEqualTo(401);
            assertThat(send(stranger, call[0], call[1], REALM, call[2]).statusCode()).as("%s %s", call).isEqualTo(403);
            for (String realm : List.of(FOREIGN_REALM, "zm-services", "master")) {
                assertThat(send(token, call[0], call[1], realm, call[2]).statusCode())
                        .as("%s %s in " + realm, call).isEqualTo(403);
            }
        }
    }

    // ── what it does ───────────────────────────────────────────────

    @Test
    @DisplayName("Create → read → sign in → rename → disable → delete")
    void lifecycle() throws Exception {
        String email = email();
        JsonNode created = ok(201, "POST", "", """
                {"email":"%s","firstName":"Ana","lastName":"Anovska","emailVerified":true,
                 "attributes":{"orgId":["org-1"]},"password":"first-Pass1","realmRoles":["USER"]}""".formatted(email));
        String id = created.path("id").asString();
        assertThat(created.path("username").asString()).isEqualTo(email);
        assertThat(created.path("enabled").asBoolean()).isTrue();
        assertThat(created.path("emailVerified").asBoolean()).isTrue();
        assertThat(created.path("attributes").path("orgId").path(0).asString()).isEqualTo("org-1");
        assertThat(texts(created.path("realmRoles"))).contains("USER");
        assertThat(created.has("credentials")).isFalse();
        assertThat(signsIn(email, "first-Pass1")).isTrue();

        assertThat(ok(200, "GET", "/" + id, null)).isEqualTo(created);
        JsonNode found = ok(200, "GET", "/search?email=" + email, null);
        assertThat(found.path("count").asInt()).isEqualTo(1);
        assertThat(found.path("users").path(0)).isEqualTo(created);
        assertThat(ok(200, "GET", "/search?username=" + email, null).path("users").path(0)).isEqualTo(created);
        assertThat(ok(200, "GET", "/search?email=nobody@example.mk", null).path("count").asInt()).isZero();

        JsonNode renamed = ok(200, "PUT", "/" + id + "/profile", "{\"firstName\":\"Eva\",\"lastName\":\"Evska\"}");
        assertThat(renamed.path("firstName").asString()).isEqualTo("Eva");
        assertThat(renamed.path("attributes")).isEqualTo(created.path("attributes"));

        assertThat(ok(200, "GET", "/" + id + "/password", null).path("present").asBoolean()).isTrue();
        ok(200, "PUT", "/" + id + "/password", "{\"password\":\"second-Pass2\",\"temporary\":false}");
        assertThat(signsIn(email, "second-Pass2")).isTrue();
        assertThat(signsIn(email, "first-Pass1")).isFalse();

        ok(200, "POST", "/" + id + "/logout", null);
        assertThat(sessionsOf(id)).isZero();

        assertThat(ok(200, "PUT", "/" + id + "/enabled", "{\"enabled\":false}").path("enabled").asBoolean()).isFalse();
        assertThat(signsIn(email, "second-Pass2")).isFalse();

        assertThat(ok(200, "DELETE", "/" + id, null).path("deleted").asBoolean()).isTrue();
        assertThat(ok(200, "DELETE", "/" + id, null).path("deleted").asBoolean()).isFalse();
        HttpResponse<String> gone = send(token, "GET", "/" + id, REALM, null);
        assertThat(gone.statusCode()).isEqualTo(404);
        assertThat(gone.body()).contains("USER_NOT_FOUND");
    }

    @Test
    @DisplayName("Enabling says nothing about the e-mail; an account without a password says so")
    void enablingKeepsEmailUnverified() throws Exception {
        String id = create(email(), "\"enabled\":false");
        assertThat(ok(200, "GET", "/" + id + "/password", null).path("present").asBoolean()).isFalse();
        JsonNode on = ok(200, "PUT", "/" + id + "/enabled", "{\"enabled\":true}");
        assertThat(on.path("enabled").asBoolean()).isTrue();
        assertThat(on.path("emailVerified").asBoolean()).isFalse();
    }

    @Test
    @DisplayName("POST roles adds, PUT roles replaces, and Keycloak's built-in roles survive both")
    void roles() throws Exception {
        String id = create(email(), "\"realmRoles\":[\"USER\"]");
        assertThat(texts(ok(200, "POST", "/" + id + "/roles", "{\"roles\":[\"AGENCY\",\"USER\"]}").path("realmRoles")))
                .contains("USER", "AGENCY");
        List<String> replaced = texts(
                ok(200, "PUT", "/" + id + "/roles", "{\"roles\":[\"AGENCY_MEMBER\"]}").path("realmRoles"));
        assertThat(replaced).contains("AGENCY_MEMBER", "default-roles-" + REALM).doesNotContain("USER", "AGENCY");
        assertThat(texts(ok(200, "PUT", "/" + id + "/roles", "{\"roles\":[]}").path("realmRoles")))
                .contains("default-roles-" + REALM).doesNotContain("AGENCY_MEMBER");
        assertThat(send(token, "PUT", "/" + id + "/roles", REALM, "{}").statusCode()).isEqualTo(400);
        assertThat(send(token, "POST", "/" + UUID.randomUUID() + "/roles", REALM, "{\"roles\":[\"USER\"]}")
                .statusCode()).isEqualTo(404);
    }

    @Test
    @DisplayName("Attributes: set, set to nothing, append and remove leave the others alone")
    void attributes() throws Exception {
        String id = create(email(), "\"attributes\":{\"orgId\":[\"a\"],\"packages\":[\"P1\"]}");
        JsonNode after = ok(200, "PATCH", "/" + id + "/attributes",
                "{\"set\":{\"orgId\":[]},\"append\":{\"packages\":[\"P1\"]}}").path("attributes");
        assertThat(after.has("orgId")).isFalse();
        assertThat(texts(after.path("packages"))).containsExactly("P1");
        // A second package is kept beside the first; an attribute that is no
        // list still takes one value.
        ok(200, "PATCH", "/" + id + "/attributes", "{\"append\":{\"packages\":[\"P2\"]}}");
        assertThat(texts(ok(200, "GET", "/" + id, null).path("attributes").path("packages")))
                .containsExactlyInAnyOrder("P1", "P2");
        assertThat(send(token, "PATCH", "/" + id + "/attributes", REALM,
                "{\"set\":{\"orgId\":[\"a\",\"b\"]}}").statusCode()).isEqualTo(400);
        assertThat(ok(200, "PATCH", "/" + id + "/attributes", "{\"remove\":{\"packages\":[\"P1\",\"P2\"]}}")
                .path("attributes").has("packages")).isFalse();
        assertThat(send(token, "PATCH", "/" + UUID.randomUUID() + "/attributes", REALM,
                "{\"set\":{\"orgId\":[\"a\"]}}").statusCode()).isEqualTo(404);
    }

    @Test
    @DisplayName("Text search finds part of an e-mail and never leaves the organization or the role asked for")
    void textSearch() throws Exception {
        String word = "w" + UUID.randomUUID().toString().substring(0, 8);
        String mine = "org-" + UUID.randomUUID();
        String attribute = "\"attributes\":{\"orgId\":[\"%s\"]},\"realmRoles\":[\"%s\"]";
        String owner = create("a." + word + ".1@example.mk", attribute.formatted(mine, "AGENCY"));
        String member = create("b." + word + ".2@example.mk", attribute.formatted(mine, "AGENCY_MEMBER"));
        String foreign = create("c." + word + ".3@example.mk", attribute.formatted("org-other", "AGENCY"));

        assertThat(ids(ok(200, "GET", "?search=" + word, null))).containsExactlyInAnyOrder(owner, member, foreign);
        assertThat(ids(ok(200, "GET", "?search=" + word.toUpperCase() + "%20.2@", null))).containsExactly(member);
        assertThat(ids(ok(200, "GET", "?search=" + word + "&role=AGENCY", null)))
                .containsExactlyInAnyOrder(owner, foreign);
        String inMine = "?search=" + word + "&attribute=orgId&enabled=true&value=" + mine;
        assertThat(ids(ok(200, "GET", inMine, null))).containsExactlyInAnyOrder(owner, member);
        assertThat(ids(ok(200, "GET", inMine + "&role=AGENCY", null))).containsExactly(owner);
        assertThat(ids(ok(200, "GET", "?search=nobody-" + word, null))).isEmpty();

        JsonNode firstTwo = ok(200, "GET", "?max=2&search=" + word, null);
        assertThat(firstTwo.path("hasMore").asBoolean()).isTrue();
        assertThat(firstTwo.path("nextFirst").asInt()).isEqualTo(2);
    }

    @Test
    @DisplayName("Lists and counts by role and by attribute, page by page")
    void listing() throws Exception {
        String org = "org-" + UUID.randomUUID();
        String attribute = "\"attributes\":{\"orgId\":[\"" + org + "\"]}";
        String owner = create(email(), attribute + ",\"realmRoles\":[\"AGENCY\"]");
        String member = create(email(), attribute + ",\"realmRoles\":[\"AGENCY_MEMBER\"]");
        String off = create(email(), attribute + ",\"realmRoles\":[\"AGENCY_MEMBER\"],\"enabled\":false");
        String byOrg = "attribute=orgId&value=" + org;

        assertThat(ids(ok(200, "GET", "?" + byOrg, null))).containsExactlyInAnyOrder(owner, member, off);
        assertThat(ids(ok(200, "GET", "?" + byOrg + "&enabled=true", null))).containsExactlyInAnyOrder(owner, member);
        assertThat(ids(ok(200, "GET", "?" + byOrg + "&enabled=true&role=AGENCY", null))).containsExactly(owner);
        assertThat(ids(ok(200, "GET", "?role=AGENCY_MEMBER&max=1000", null))).contains(member, off).doesNotContain(owner);

        JsonNode noRoles = ok(200, "GET", "?role=AGENCY_MEMBER&withRoles=false&max=1000", null).path("users").path(0);
        assertThat(noRoles.path("realmRoles").isNull()).isTrue();
        assertThat(noRoles.path("attributes").has("orgId")).isTrue();

        List<String> walked = new ArrayList<>();
        int first = 0;
        JsonNode page;
        do {
            page = ok(200, "GET", "?" + byOrg + "&max=2&first=" + first, null);
            walked.addAll(ids(page));
            first = page.path("nextFirst").asInt();
        } while (page.path("hasMore").asBoolean());
        assertThat(walked).containsExactlyInAnyOrder(owner, member, off);

        assertThat(ok(200, "GET", "/count?" + byOrg, null).path("count").asInt()).isEqualTo(3);
        assertThat(ok(200, "GET", "/count?" + byOrg + "&role=AGENCY_MEMBER&enabled=true", null)
                .path("count").asInt()).isEqualTo(1);
        assertThat(ok(200, "GET", "/count", null).path("count").asInt()).isGreaterThanOrEqualTo(3);

        for (String bad : List.of("?attribute=orgId", "?attribute=orgId&value=a%20enabled:true", "?max=0",
                "?max=1001", "?first=-1", "?role=NO_SUCH_ROLE")) {
            assertThat(send(token, "GET", bad, REALM, null).statusCode()).as(bad).isEqualTo(400);
        }
    }

    @Test
    @DisplayName("A second account on the same e-mail is 409")
    void duplicate() throws Exception {
        String email = email();
        create(email, "\"enabled\":true");
        HttpResponse<String> again = send(token, "POST", "", REALM, "{\"email\":\"" + email + "\"}");
        assertThat(again.statusCode()).isEqualTo(409);
        assertThat(again.body()).doesNotContain(email);
    }

    // ── what it refuses ────────────────────────────────────────────

    @Test
    @DisplayName("Only roles from the caller's manifest can be given, on create, add and replace")
    void noEscalation() throws Exception {
        String id = create(email(), "\"realmRoles\":[\"USER\"]");
        for (String role : List.of("admin", "realm-admin", "manage-users", "create-realm", "offline_access",
                "default-roles-" + REALM, "iam-client", "SNEAKY")) {
            String body = "{\"roles\":[\"USER\",\"" + role + "\"]}";
            assertThat(send(token, "PUT", "/" + id + "/roles", REALM, body).statusCode()).as(role).isEqualTo(403);
            assertThat(send(token, "POST", "/" + id + "/roles", REALM, body).statusCode()).as(role).isEqualTo(403);
            String email = email();
            assertThat(send(token, "POST", "", REALM,
                    "{\"email\":\"" + email + "\",\"realmRoles\":[\"" + role + "\"]}").statusCode())
                    .as(role).isEqualTo(403);
            assertThat(ok(200, "GET", "/search?email=" + email, null).path("count").asInt()).isZero();
        }
        // AGENCY is declared for one realm only.
        assertThat(send(token, "POST", "", OLD_REALM,
                "{\"email\":\"" + email() + "\",\"realmRoles\":[\"AGENCY\"]}").statusCode()).isEqualTo(403);
        assertThat(texts(ok(200, "GET", "/" + id, null).path("realmRoles"))).contains("USER").doesNotContain("SNEAKY");
    }

    @Test
    @DisplayName("The password of a realm administrator is not the service's to set")
    void privilegedPassword() throws Exception {
        String id = create(email(), "\"enabled\":true");
        try (Keycloak root = root()) {
            RealmResource app = root.realm(REALM);
            String management = app.clients().findByClientId("realm-management").getFirst().getId();
            app.users().get(id).roles().clientLevel(management).add(List.of(
                    app.clients().get(management).roles().get("realm-admin").toRepresentation()));
        }
        assertThat(send(token, "PUT", "/" + id + "/password", REALM, "{\"password\":\"x-Pass-1\"}").statusCode())
                .isEqualTo(403);
        assertThat(ok(200, "GET", "/" + id + "/password", null).path("present").asBoolean()).isFalse();
    }

    @Test
    @DisplayName("Writes are in the audit log under the caller's name, without passwords or addresses")
    void audited() throws Exception {
        String email = email();
        String id = create(email, "\"password\":\"audit-Pass1\",\"realmRoles\":[\"USER\"]");
        ok(200, "PUT", "/" + id + "/enabled", "{\"enabled\":false}");
        List<String> rows = List.of();
        for (int i = 0; i < 50 && rows.size() < 2; i++) {
            Thread.sleep(100);
            rows = jdbc.queryForList("select caller || ' ' || operation || ' ' || success || ' ' || detail::text "
                    + "from audit_log where target_id = ? order by occurred_at", String.class, id);
        }
        assertThat(rows).hasSize(2).allMatch(row -> row.startsWith(SVC + " "));
        assertThat(String.join("\n", rows)).contains("CREATE true", "DISABLE true", "USER")
                .doesNotContain("audit-Pass1", email);
    }

    // ── the narrow admin client (IVA-9.5) ──────────────────────────

    @Test
    @DisplayName("The rights the script leaves are enough for a realm that was there before IAM")
    void oldRealm() throws Exception {
        String email = email();
        HttpResponse<String> created = send(token, "POST", "", OLD_REALM,
                "{\"email\":\"" + email + "\",\"realmRoles\":[\"USER\"]}");
        assertThat(created.statusCode()).as(created.body()).isEqualTo(201);
    }

    @Test
    @DisplayName("IAM's client no longer holds master admin and cannot change the master realm")
    void masterIsOutOfReach() {
        String ownId;
        RoleRepresentation adminRole;
        try (Keycloak root = root()) {
            RealmResource master = root.realm("master");
            ownId = master.users().searchByUsername("service-account-" + ADMIN_CLIENT, true).getFirst().getId();
            adminRole = master.roles().get("admin").toRepresentation();
            assertThat(master.users().get(ownId).roles().realmLevel().listEffective())
                    .extracting(RoleRepresentation::getName).contains("create-realm").doesNotContain("admin");
        }
        try (Keycloak narrow = KeycloakBuilder.builder().serverUrl(KEYCLOAK.getAuthServerUrl()).realm("master")
                .clientId(ADMIN_CLIENT).clientSecret(ADMIN_SECRET).grantType("client_credentials").build()) {
            RealmResource master = narrow.realm("master");
            RealmRepresentation change = new RealmRepresentation();
            change.setDisplayName("taken over");
            assertThatThrownBy(() -> master.update(change)).isInstanceOf(ForbiddenException.class);
            assertThatThrownBy(() -> master.users().list(0, 1)).isInstanceOf(ForbiddenException.class);
            assertThatThrownBy(() -> master.clients().findAll()).isInstanceOf(ForbiddenException.class);
            UserRepresentation user = new UserRepresentation();
            user.setUsername("intruder");
            try (var response = master.users().create(user)) {
                assertThat(response.getStatus()).isEqualTo(403);
            }
            assertThatThrownBy(() -> master.users().get(ownId).roles().realmLevel().add(List.of(adminRole)))
                    .isInstanceOf(ForbiddenException.class);
        }
    }

    // ── helpers ────────────────────────────────────────────────────

    @Test
    @DisplayName("A realm that already has packages as a single value is widened, and nothing else in it is")
    void existingRealmIsWidened() {
        try (Keycloak root = root()) {
            UPConfig config = root.realm(OLD_REALM).users().userProfile().getConfiguration();
            assertThat(config.getAttribute("packages").isMultivalued()).isTrue();
            assertThat(config.getAttribute("packages").getPermissions().getEdit()).containsExactly("admin");
            assertThat(config.getAttribute("orgId").isMultivalued()).isFalse();
            assertThat(config.getAttribute("email").isMultivalued()).isFalse();
        }
    }

    private static void runBootstrapScript() {
        try {
            // A Windows checkout may have CRLF, which bash in the container refuses.
            String script = Files.readString(Path.of("scripts/keycloak-bootstrap.sh")).replace("\r", "");
            KEYCLOAK.copyFileToContainer(Transferable.of(script), "/tmp/keycloak-bootstrap.sh");
            Container.ExecResult run = KEYCLOAK.execInContainer("env",
                    "KC_SERVER=http://localhost:8080",
                    "KC_ADMIN=" + KEYCLOAK.getAdminUsername(), "KC_ADMIN_PASSWORD=" + KEYCLOAK.getAdminPassword(),
                    "ADMIN_CLIENT_ID=" + ADMIN_CLIENT, "ADMIN_CLIENT_SECRET=" + ADMIN_SECRET,
                    "bash", "/tmp/keycloak-bootstrap.sh");
            assertThat(run.getExitCode()).as(run.getStdout() + run.getStderr()).isZero();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static Keycloak root() {
        return KeycloakBuilder.builder().serverUrl(KEYCLOAK.getAuthServerUrl()).realm("master").clientId("admin-cli")
                .username(KEYCLOAK.getAdminUsername()).password(KEYCLOAK.getAdminPassword()).build();
    }

    private static RealmDeclaration realm(String name, List<ClientDeclaration> clients, List<String> roles) {
        return new RealmDeclaration(name, null, clients, roles, null,
                roles == null ? null : List.of("orgId", "packages"));
    }

    private static ClientDeclaration client(String id, ClientType type, List<String> serviceRoles) {
        boolean service = serviceRoles != null;
        return new ClientDeclaration(id, type, !service, service ? null : List.of("https://example.mk/*"),
                service ? null : List.of("+"), service ? true : null, null, null, serviceRoles,
                service ? null : List.of(new ProtocolMapperDeclaration("packages", "packages", "packages", true, null)));
    }

    private static String serviceToken(String client) {
        try (Keycloak kc = KeycloakBuilder.builder().serverUrl(KEYCLOAK.getAuthServerUrl()).realm("zm-services")
                .clientId(client).clientSecret(SVC_SECRET).grantType("client_credentials").build()) {
            return kc.tokenManager().getAccessTokenString();
        }
    }

    private static boolean signsIn(String email, String password) {
        try (Keycloak kc = KeycloakBuilder.builder().serverUrl(KEYCLOAK.getAuthServerUrl()).realm(REALM)
                .clientId("eventFE-it").username(email).password(password).grantType("password").build()) {
            return kc.tokenManager().getAccessTokenString() != null;
        } catch (NotAuthorizedException | jakarta.ws.rs.BadRequestException refused) {
            return false;
        }
    }

    private static int sessionsOf(String userId) {
        try (Keycloak root = root()) {
            return root.realm(REALM).users().get(userId).getUserSessions().size();
        }
    }

    private static String email() {
        return "u" + UUID.randomUUID().toString().substring(0, 8) + "@example.mk";
    }

    private String create(String email, String more) throws Exception {
        return ok(201, "POST", "", "{\"email\":\"" + email + "\",\"firstName\":\"A\",\"lastName\":\"B\"," + more + "}")
                .path("id").asString();
    }

    private JsonNode ok(int status, String method, String path, String body) throws Exception {
        HttpResponse<String> response = send(token, method, path, REALM, body);
        assertThat(response.statusCode()).as(method + " " + path + " → " + response.body()).isEqualTo(status);
        return JSON.readTree(response.body()).path("data");
    }

    private HttpResponse<String> send(String bearer, String method, String path, String realm, String body)
            throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://localhost:" + port
                + "/internal/users" + path + (path.contains("?") ? "&" : "?") + "realm=" + realm));
        if (bearer != null) request.header("Authorization", "Bearer " + bearer);
        if (body != null) request.header("Content-Type", "application/json");
        request.method(method, body == null
                ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
        return HttpClient.newHttpClient().send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private static List<String> texts(JsonNode array) {
        List<String> values = new ArrayList<>();
        array.forEach(node -> values.add(node.asString()));
        return values;
    }

    private static List<String> ids(JsonNode page) {
        List<String> ids = new ArrayList<>();
        page.path("users").forEach(user -> ids.add(user.path("id").asString()));
        return ids;
    }
}
