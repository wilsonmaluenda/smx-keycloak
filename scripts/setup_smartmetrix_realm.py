#!/usr/bin/env python3
"""Provision the `smartmetrix` realm in Keycloak 26 (LXC 107, 192.168.1.205).

Creates: realm, 5 realm roles, 2 tenant groups (flat `tenants/TENANT_*`),
a realm-wide `tenant` claim (Group-Membership mapper via a default client scope),
and 4 superuser accounts (temporary passwords -> forced change on first login).

No plaintext passwords are ever printed to stdout. Initial passwords are written
to /opt/smx-keycloak/initial-superuser-credentials.txt (chmod 600, gitignored).

Idempotent: safe to re-run; existing objects are detected and skipped.
"""
import json
import os
import secrets
import string
import sys
import urllib.error
import urllib.parse
import urllib.request

BASE = "http://127.0.0.1:8080"
REALM = "smartmetrix"
TOKEN = None

PASSWORD_POLICY = (
    "length(12) and upperCase(1) and lowerCase(1) and digits(1) "
    "and specialChars(1) and passwordHistory(5) and forceExpiredPasswordChange(90)"
)

ROLES = ["superadmin", "operator", "viewer", "customer-admin", "customer-user"]
GROUPS = ["tenants/TENANT_000", "tenants/TENANT_001"]

SUPERUSERS = [
    {"username": "wilson",  "email": "wilson@smartmetrix.de"},
    {"username": "maria",   "email": "maria@smartmetrix.de"},
    {"username": "patrick", "email": "patrick@smartmetrix.de"},
    {"username": "admin",   "email": "admin@smartmetrix.de"},
]


def http(method, path, body=None, headers=None, token=True):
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
            return r.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try:
            detail = json.loads(raw)
        except Exception:
            detail = raw
        return e.code, detail


def read_admin_password():
    with open("/opt/smx-keycloak/.env") as f:
        for line in f:
            line = line.strip()
            if line.startswith("KC_BOOTSTRAP_ADMIN_PASSWORD="):
                return line.split("=", 1)[1].strip()
    raise SystemExit("KC_BOOTSTRAP_ADMIN_PASSWORD not found in .env")


def get_token(pw):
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


def gen_password(length=16):
    special = "!@#$%^&*()_+-="
    alphabet = string.ascii_letters + string.digits + special
    while True:
        p = "".join(secrets.choice(alphabet) for _ in range(length))
        if (any(c.islower() for c in p) and any(c.isupper() for c in p)
                and any(c.isdigit() for c in p) and any(c in special for c in p)):
            return p


def ensure_realm():
    st, existing = http("GET", f"/admin/realms/{REALM}")
    if st == 200:
        print(f"[realm] already exists: {REALM}")
        return existing
    body = {
        "realm": REALM,
        "enabled": True,
        "displayName": "Smartmetrix",
        "passwordPolicy": PASSWORD_POLICY,
    }
    st, r = http("POST", "/admin/realms", body=body)
    if st != 201:
        raise SystemExit(f"[realm] create failed: {st} {json.dumps(r)[:400]}")
    print(f"[realm] created: {REALM}")
    return r


def ensure_role(name):
    st, roles = http("GET", f"/admin/realms/{REALM}/roles?search={name}")
    if st == 200:
        for r in roles or []:
            if r["name"] == name:
                print(f"[role] exists: {name}")
                return r
    st, r = http("POST", f"/admin/realms/{REALM}/roles", body={"name": name})
    if st == 201:
        print(f"[role] created: {name}")
        # POST returns empty body -> re-fetch by name
        st2, roles2 = http("GET", f"/admin/realms/{REALM}/roles?search={name}")
        for r in roles2 or []:
            if r["name"] == name:
                return r
        raise SystemExit(f"[role] created but not found on re-fetch: {name}")
    raise SystemExit(f"[role] create failed: {name} -> {st} {json.dumps(r)[:300]}")


def ensure_group(name):
    st, groups = http("GET", f"/admin/realms/{REALM}/groups")
    if st == 200:
        for g in groups or []:
            if g["name"] == name:
                print(f"[group] exists: {name}")
                return g
    st, r = http("POST", f"/admin/realms/{REALM}/groups", body={"name": name})
    if st == 201:
        print(f"[group] created: {name}")
        st2, groups2 = http("GET", f"/admin/realms/{REALM}/groups")
        for g in groups2 or []:
            if g["name"] == name:
                return g
        raise SystemExit(f"[group] created but not found on re-fetch: {name}")
    raise SystemExit(f"[group] create failed: {name} -> {st} {json.dumps(r)[:300]}")


def ensure_tenant_scope_and_mapper():
    # Client scope that carries the `tenant` claim realm-wide (default scope).
    st, scopes = http("GET", f"/admin/realms/{REALM}/client-scopes")
    scope = None
    for s in scopes or []:
        if s["name"] == "tenant":
            scope = s
            break
    if scope is None:
        body = {
            "name": "tenant",
            "protocol": "openid-connect",
            "attributes": {
                "include.in.token.scope": "true",
                "display.on.consent.screen": "false",
            },
        }
        st, _ = http("POST", f"/admin/realms/{REALM}/client-scopes", body=body)
        if st != 201:
            raise SystemExit(f"[scope] create failed: {st}")
        # re-fetch scope (POST returns empty body)
        _, scopes2 = http("GET", f"/admin/realms/{REALM}/client-scopes")
        scope = None
        for s in scopes2 or []:
            if s["name"] == "tenant":
                scope = s
                break
        if scope is None:
            raise SystemExit("[scope] created but not found on re-fetch")
        print("[scope] created: tenant")
    else:
        print("[scope] exists: tenant")

    scope_id = scope["id"]

    # Group-membership protocol mapper -> claim `tenant`
    st, mappers = http(
        "GET", f"/admin/realms/{REALM}/client-scopes/{scope_id}/protocol-mappers/models")
    mapper = None
    for m in mappers or []:
        if m.get("name") == "tenant" and m.get("protocolMapper") == "oidc-group-membership-mapper":
            mapper = m
            break
    if mapper is None:
        body = {
            "name": "tenant",
            "protocol": "openid-connect",
            "protocolMapper": "oidc-group-membership-mapper",
            "config": {
                "full.group.path": "false",
                "id.token.claim": "false",
                "access.token.claim": "true",
                "userinfo.token.claim": "false",
                "claim.name": "tenant",
            },
        }
        st, mapper = http(
            "POST",
            f"/admin/realms/{REALM}/client-scopes/{scope_id}/protocol-mappers/models",
            body=body)
        if st != 201:
            raise SystemExit(f"[mapper] create failed: {st} {json.dumps(mapper)[:400]}")
        print("[mapper] created: tenant (oidc-group-membership-mapper)")
    else:
        print("[mapper] exists: tenant")

    # Add scope as a realm default (applies to all clients incl. future ones)
    st, _ = http(
        "PUT", f"/admin/realms/{REALM}/default-default-client-scopes/{scope_id}")
    print(f"[scope] registered as realm default (status {st})")
    return scope_id


credentials = {}


def ensure_user(u, group_id, role_id, role_name):
    global credentials
    st, users = http(
        "GET", f"/admin/realms/{REALM}/users?username={urllib.parse.quote(u['username'])}")
    user = None
    if st == 200 and users:
        user = users[0]
        print(f"[user] exists: {u['username']} ({user['id']})")
    else:
        pw = gen_password()
        body = {
            "username": u["username"],
            "email": u["email"],
            "enabled": True,
            "emailVerified": True,
            "credentials": [{"type": "password", "value": pw, "temporary": True}],
        }
        st, _ = http("POST", f"/admin/realms/{REALM}/users", body=body)
        if st == 201:
            # location header carries the user id; fall back to lookup
            st2, users2 = http(
                "GET", f"/admin/realms/{REALM}/users?username={urllib.parse.quote(u['username'])}")
            user = users2[0]
            print(f"[user] created: {u['username']} ({user['id']})")
            credentials[u["username"]] = pw
        else:
            # 409 -> already exists (race); try lookup
            st2, users2 = http(
                "GET", f"/admin/realms/{REALM}/users?username={urllib.parse.quote(u['username'])}")
            if st2 == 200 and users2:
                user = users2[0]
                print(f"[user] exists (after 409): {u['username']}")
            else:
                raise SystemExit(f"[user] create failed: {u['username']} -> {st}")

    user_id = user["id"]
    # group membership
    st, _ = http("PUT", f"/admin/realms/{REALM}/users/{user_id}/groups/{group_id}")
    if st == 204:
        print(f"[user] {u['username']} -> group tenants/TENANT_000")
    # realm role
    st, _ = http(
        "POST", f"/admin/realms/{REALM}/users/{user_id}/role-mappings/realm",
        body=[{"id": role_id, "name": role_name}])
    if st == 204:
        print(f"[user] {u['username']} -> role {role_name}")
    return user_id


def main():
    global TOKEN
    pw = read_admin_password()
    TOKEN = get_token(pw)

    ensure_realm()
    role_ids = {name: ensure_role(name)["id"] for name in ROLES}
    group_ids = {name: ensure_group(name)["id"] for name in GROUPS}
    ensure_tenant_scope_and_mapper()

    for u in SUPERUSERS:
        ensure_user(u, group_ids["tenants/TENANT_000"],
                    role_ids["superadmin"], "superadmin")

    # Persist initial passwords (never printed)
    cred_path = "/opt/smx-keycloak/initial-superuser-credentials.txt"
    if credentials:
        with open(cred_path, "w") as f:
            for name, p in credentials.items():
                f.write(f"{name}: {p}\n")
        os.chmod(cred_path, 0o600)
        print(f"[credentials] {len(credentials)} new user(s) -> {cred_path} (chmod 600)")

    # Verification summary
    _, realm = http("GET", f"/admin/realms/{REALM}")
    _, roles = http("GET", f"/admin/realms/{REALM}/roles")
    _, groups = http("GET", f"/admin/realms/{REALM}/groups")
    _, scopes = http("GET", f"/admin/realms/{REALM}/default-default-client-scopes")

    summary = {
        "realm": realm.get("realm"),
        "enabled": realm.get("enabled"),
        "passwordPolicy": realm.get("passwordPolicy"),
        "roles": sorted([r["name"] for r in roles]),
        "groups": [g["name"] for g in groups],
        "defaultClientScopes": [s["name"] for s in scopes],
    }
    print("\n==== SUMMARY ====")
    print(json.dumps(summary, indent=2, ensure_ascii=False))

    # per-user membership verification
    for u in SUPERUSERS:
        _, users = http(
            "GET", f"/admin/realms/{REALM}/users?username={urllib.parse.quote(u['username'])}")
        if users:
            uid = users[0]["id"]
            _, grps = http("GET", f"/admin/realms/{REALM}/users/{uid}/groups")
            _, rr = http("GET", f"/admin/realms/{REALM}/users/{uid}/role-mappings/realm")
            print(f"[verify] {u['username']}: groups={[g['name'] for g in grps]} "
                  f"realmRoles={[r['name'] for r in rr]}")


if __name__ == "__main__":
    main()
