#!/usr/bin/env python3
"""Provision the `smx-admin-center-iam` service account in the `smartmetrix` realm.

Creates a confidential client with Service Accounts Enabled, grants the
`realm-management` composite role `realm-admin` (the IAM area manages
tenants/users/roles/passwords), and writes the client secret to
/opt/smx-keycloak/iam-service-account-credentials.txt (chmod 600, gitignored).

Idempotent: re-running re-fetches the secret and re-applies the role mapping.
The client secret is NEVER printed to stdout.
"""

import json
import os
import urllib.error
import urllib.parse
import urllib.request

BASE = "http://127.0.0.1:8080"
REALM = "smartmetrix"
CLIENT_ID = "smx-admin-center-iam"
TOKEN = None


def http(method, path, body=None, token=True, headers=None):
    url = BASE + path
    data = None
    h = {"Content-Type": "application/json"}
    if token and TOKEN:
        h["Authorization"] = "Bearer " + TOKEN
    if headers:
        h.update(headers)
    if body is not None:
        data = json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(req) as r:
            raw = r.read().decode()
            return r.status, (json.loads(raw) if raw else None), r.headers
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try:
            detail = json.loads(raw)
        except Exception:
            detail = raw
        return e.code, detail, e.headers


def read_admin_password():
    with open("/opt/smx-keycloak/.env") as f:
        for line in f:
            line = line.strip()
            if line.startswith("KC_BOOTSTRAP_ADMIN_PASSWORD="):
                return line.split("=", 1)[1].strip()
    raise SystemExit("KC_BOOTSTRAP_ADMIN_PASSWORD not found in .env")


def get_master_token(pw):
    data = urllib.parse.urlencode({
        "client_id": "admin-cli",
        "username": "admin",
        "password": pw,
        "grant_type": "password",
    }).encode()
    req = urllib.request.Request(
        BASE + "/realms/master/protocol/openid-connect/token",
        data=data, headers={"Content-Type": "application/x-www-form-urlencoded"})
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read())["access_token"]


def get_clients_by_id(client_id):
    st, clients, _ = http(
        "GET", f"/admin/realms/{REALM}/clients?clientId={urllib.parse.quote(client_id)}")
    if st != 200:
        raise SystemExit(f"client lookup failed: {st}")
    return [c for c in (clients or []) if c.get("clientId") == client_id]


def ensure_client():
    existing = get_clients_by_id(CLIENT_ID)
    if existing:
        print(f"[client] exists: {CLIENT_ID} ({existing[0]['id']})")
        return existing[0]
    body = {
        "clientId": CLIENT_ID,
        "name": "SMX Admin Center IAM",
        "description": ("Service account for the smx-admin-center IAM area "
                        "(tenants/users/roles/password via Keycloak Admin REST)."),
        "enabled": True,
        "publicClient": False,
        "serviceAccountsEnabled": True,
        "standardFlowEnabled": False,
        "directAccessGrantsEnabled": False,
        "implicitFlowEnabled": False,
        "clientAuthenticatorType": "client-secret",
    }
    st, _, _ = http("POST", f"/admin/realms/{REALM}/clients", body=body)
    if st != 201:
        raise SystemExit(f"[client] create failed: {st}")
    created = get_clients_by_id(CLIENT_ID)
    if not created:
        raise SystemExit("[client] created but not found on re-fetch")
    print(f"[client] created: {CLIENT_ID} ({created[0]['id']})")
    return created[0]


def get_client_secret(client_id):
    st, secret, _ = http(
        "GET", f"/admin/realms/{REALM}/clients/{client_id}/client-secret")
    if st != 200:
        raise SystemExit(f"client-secret fetch failed: {st}")
    return secret.get("value")


def ensure_service_account_role(client_id):
    st, sa_user, _ = http(
        "GET", f"/admin/realms/{REALM}/clients/{client_id}/service-account-user")
    if st != 200:
        raise SystemExit(f"service-account-user fetch failed: {st}")
    sa_user_id = sa_user["id"]

    st, rm_clients, _ = http(
        "GET", f"/admin/realms/{REALM}/clients?clientId=realm-management")
    if st != 200:
        raise SystemExit(f"realm-management lookup failed: {st}")
    rm = [c for c in rm_clients if c.get("clientId") == "realm-management"][0]

    st, role, _ = http(
        "GET", f"/admin/realms/{REALM}/clients/{rm['id']}/roles/realm-admin")
    if st != 200:
        raise SystemExit(f"realm-admin role lookup failed: {st}")

    st, _, _ = http(
        "POST",
        f"/admin/realms/{REALM}/users/{sa_user_id}/role-mappings/clients/{rm['id']}",
        body=[{"id": role["id"], "name": role["name"]}])
    if st == 204:
        print("[role] service-account -> realm-management:realm-admin")
    return sa_user_id


def ensure_admin_api_scope(client_id):
    """Keycloak >=26.8.2: the Admin REST API rejects tokens without the
    built-in `kc-admin-api` scope/audience (401). Assign it as a DEFAULT
    client scope so every client_credentials token of this client works."""
    st, scopes, _ = http("GET", f"/admin/realms/{REALM}/client-scopes")
    scope = None
    for s in scopes or []:
        if s["name"] == "kc-admin-api":
            scope = s
            break
    if scope is None:
        raise SystemExit("kc-admin-api client scope not found in realm")
    st, _, _ = http(
        "PUT",
        f"/admin/realms/{REALM}/clients/{client_id}/default-client-scopes/{scope['id']}")
    print(f"[scope] kc-admin-api -> default client scope (status {st})")


def verify_client_credentials(client_secret):
    data = urllib.parse.urlencode({
        "client_id": CLIENT_ID,
        "client_secret": client_secret,
        "grant_type": "client_credentials",
    }).encode()
    req = urllib.request.Request(
        BASE + f"/realms/{REALM}/protocol/openid-connect/token",
        data=data, headers={"Content-Type": "application/x-www-form-urlencoded"})
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read())["access_token"]


def main():
    global TOKEN
    TOKEN = get_master_token(read_admin_password())

    client = ensure_client()
    secret = get_client_secret(client["id"])
    ensure_service_account_role(client["id"])
    ensure_admin_api_scope(client["id"])

    # Verify the service account can actually administer the realm (list groups).
    sa_token = verify_client_credentials(secret)
    st, groups, _ = http(
        "GET", f"/admin/realms/{REALM}/groups", token=False,
        headers={"Authorization": "Bearer " + sa_token})
    print(f"[verify] service-account GET /groups -> {st}, "
          f"{len(groups or [])} group(s)")

    cred_path = "/opt/smx-keycloak/iam-service-account-credentials.txt"
    with open(cred_path, "w") as f:
        f.write(f"client_id: {CLIENT_ID}\n")
        f.write(f"client_secret: {secret}\n")
    os.chmod(cred_path, 0o600)
    print(f"[credentials] client_id + client_secret -> {cred_path} "
          "(chmod 600, gitignored)")
    print(f"[done] client_id={CLIENT_ID} secret=<redacted>")


if __name__ == "__main__":
    main()
