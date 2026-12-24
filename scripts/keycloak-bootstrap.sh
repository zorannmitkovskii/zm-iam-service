#!/usr/bin/env bash
# Creates (or narrows) the Keycloak client zm-iam-service works with (IVA-9.5).
#
# The client's service account gets:
#   * create-realm in master, because IAM creates the realm of a new service;
#   * the management roles below on the "<realm>-realm" client of every realm
#     that already exists, except master. For a realm IAM creates later,
#     Keycloak itself gives the creator these rights.
# It does NOT get the master "admin" role and loses it if it had it, so a
# leaked secret of this client cannot touch the master realm or its users.
#
# Safe to repeat. Runs where kcadm.sh is: inside the Keycloak container.
#
# Environment: KC_SERVER, KC_ADMIN, KC_ADMIN_PASSWORD (a master administrator,
# used only by this script), ADMIN_CLIENT_ID, ADMIN_CLIENT_SECRET and,
# optionally, IAM_REALMS: a space-separated list, when IAM should manage only
# some of the existing realms.
set -euo pipefail

KCADM="${KCADM:-/opt/keycloak/bin/kcadm.sh}"
SERVER="${KC_SERVER:-http://keycloak:8080}"
: "${KC_ADMIN:?}" "${KC_ADMIN_PASSWORD:?}" "${ADMIN_CLIENT_ID:?}" "${ADMIN_CLIENT_SECRET:?}"
ACCOUNT="service-account-${ADMIN_CLIENT_ID}"

ROLES=(view-realm manage-realm view-users query-users manage-users
       view-clients query-clients manage-clients
       view-identity-providers manage-identity-providers)

echo "[bootstrap] Waiting for Keycloak at ${SERVER} ..."
until "${KCADM}" config credentials --server "${SERVER}" --realm master \
      --user "${KC_ADMIN}" --password "${KC_ADMIN_PASSWORD}" >/dev/null 2>&1; do
  sleep 3
done

client_uuid() {
  "${KCADM}" get clients -r master -q clientId="${ADMIN_CLIENT_ID}" --fields id --format csv --noquotes \
    | tr -d '\r' | head -n1
}

UUID="$(client_uuid)"
if [ -z "${UUID}" ]; then
  echo "[bootstrap] Creating client '${ADMIN_CLIENT_ID}'"
  "${KCADM}" create clients -r master \
    -s clientId="${ADMIN_CLIENT_ID}" -s enabled=true -s publicClient=false \
    -s serviceAccountsEnabled=true -s standardFlowEnabled=false -s directAccessGrantsEnabled=false
  UUID="$(client_uuid)"
fi
"${KCADM}" update "clients/${UUID}" -r master -s secret="${ADMIN_CLIENT_SECRET}"

# The narrow rights first and "admin" away last: a run that stops half-way
# leaves IAM with too much rather than unable to work.
"${KCADM}" add-roles -r master --uusername "${ACCOUNT}" --rolename create-realm

REALMS="${IAM_REALMS:-$("${KCADM}" get realms --fields realm --format csv --noquotes | tr -d '\r')}"
ROLE_ARGS=()
for role in "${ROLES[@]}"; do ROLE_ARGS+=(--rolename "${role}"); done
for realm in ${REALMS}; do
  [ "${realm}" = master ] && continue
  echo "[bootstrap] Management roles on realm '${realm}'"
  "${KCADM}" add-roles -r master --uusername "${ACCOUNT}" --cclientid "${realm}-realm" "${ROLE_ARGS[@]}"
done

has_admin() {
  "${KCADM}" get-roles -r master --uusername "${ACCOUNT}" | grep -Eq '"name" *: *"admin"'
}
if has_admin; then
  echo "[bootstrap] Taking the master 'admin' role from ${ACCOUNT}"
  "${KCADM}" remove-roles -r master --uusername "${ACCOUNT}" --rolename admin
  if has_admin; then
    echo "[bootstrap] FAILED: ${ACCOUNT} still holds the master 'admin' role" >&2
    exit 1
  fi
fi

echo "[bootstrap] Done: '${ADMIN_CLIENT_ID}' can create realms and manage the existing ones, not master."
