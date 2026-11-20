#!/usr/bin/env python3
"""Provision OIDC clients in the `smartmetrix` realm (Keycloak 26, LXC 107).

Creates 3 clients:
  - smx-admin-center      (PUBLIC  SPA,  Authorization Code + PKCE S256)
  - smx-clearing-manager  (CONFIDENTIAL, Authorization Code + PKCE S256)
  - smx-chatbot           (CONFIDENTIAL, Authorization Code + PKCE S256)

Public vs confidential: smx-admin-center is a browser SPA (keycloak-js). OIDC
best practice — and the previous `smx` realm — uses a PUBLIC client there: a
browser cannot hold a client secret, and keycloak-js never sends one, so a
confidential client would break the token exchange (401 unauthorized_client).
The two backend-facing clients are CONFIDENTIAL; their secrets are written to
/opt/smx-keycloak/oidc-clients.env (chmod 600, gitignored), never printed.

Idempotent: safe to re-run; existing clients are detected and skipped.
"""
import json
import os
import urllib.error
import urllib.parse
import urllib.request

BASE = "http://127.0.0.1:8080"
REALM = "smartmetrix"
TOKEN = None

CLIENTS = [
    {
        "clientId": "smx-admin-center",
        "name": "SMX Admin Center",
        "description": (
            "Frontend (React/Vite) des SMX Admin Center — OIDC Authorization "
            "Code Flow + PKCE (S256), public SPA"
        ),
        "publicClient": True,
        "redirectUris": [
            "http://192.168.1.204/*",
            "http://192.168.1.200/*",
            "http://192.168.1.200:5173/*",
            "http://localhost:5173/*",
            "http://127.0.0.1:5173/*",
        ],
        "webOrigins": [
            "http://192.168.1.204",
            "http://192.168.1.200",
            "http://192.168.1.200:5173",
            "http://localhost:5173",
            "http://127.0.0.1:5173",
        ],
        "postLogoutRedirectUris": [
            "http://192.168.1.204/*",
            "http://192.168.1.200/*",
            "http://192.168.1.200:5173/*",
            "http://localhost:5173/*",
            "http://127.0.0.1:5173/*",
        ],
    },
    {
        "clientId": "smx-clearing-manager",
        "name": "SMX Clearing Manager",
        "description": (
            "Backend des Clearing Managers — OIDC Authorization Code + PKCE "
            "(S256), confidential"
        ),
        "publicClient": False,
        "redirectUris": ["http://192.168.1.50:8081/*"],
        "webOrigins": ["http://192.168.1.50:8081"],
        "postLogoutRedirectUris": ["http://192.168.1.50:8081/*"],
    },
    {
        "clientId": "smx-chatbot",
        "name": "SMX Chatbot",
        "description": (
            "SMX Chatbot (tenant RAG) — OIDC Authorization Code + PKCE (S256), "
            "confidential"
        ),
        "publicClient": False,
        "redirectUris": ["http://192.168.1.203:8000/*"],
        "webOrigins": ["http://192.168.1.203:8000"],
        "postLogoutRedirectUris": ["http://192.168.1.203:8000/*"],
    },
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


def build_client(c):
    attrs = {"pkce.code.challenge.method": "S256"}
    if c.get("postLogoutRedirectUris"):
        attrs["post.logout.redirect.uris"] = (
            "+##" + "##".join(c["postLogoutRedirectUris"]))
    return {
        "clientId": c["clientId"],
        "name": c["name"],
        "description": c["description"],
        "enabled": True,
        "protocol": "openid-connect",
        "publicClient": c["publicClient"],
        "standardFlowEnabled": True,
        "implicitFlowEnabled": False,
        "directAccessGrantsEnabled": False,
        "serviceAccountsEnabled": False,
        "authorizationServicesEnabled": False,
        "consentRequired": False,
        # fullScopeAllowed=True ist PFLICHT: mit False wird der Client auf
        # explizite Role-Scope-Mappings eingeschränkt (die hier leer sind) und
        # der Access-Token enthält KEIN realm_access.roles/resource_access mehr
        # (Regression vs. altem `smx`-Realm). Die Frontends lesen realm_access.roles.
        "fullScopeAllowed": True,
        "redirectUris": c["redirectUris"],
        "webOrigins": c["webOrigins"],
        "attributes": attrs,
    }


def find_client(client_id):
    st, clients = http(
        "GET", f"/admin/realms/{REALM}/clients?clientId={urllib.parse.quote(client_id)}")
    if st == 200 and clients:
        return clients[0]
    return None


def main():
    global TOKEN
    pw = read_admin_password()
    TOKEN = get_token(pw)

    secrets = {}
    summary = []

    for c in CLIENTS:
        existing = find_client(c["clientId"])
        if existing is not None:
            cid = existing["id"]
            print(f"[client] exists: {c['clientId']} ({cid})")
        else:
            st, _ = http("POST", f"/admin/realms/{REALM}/clients", body=build_client(c))
            if st not in (201, 204):
                raise SystemExit(f"[client] create failed: {c['clientId']} -> {st}")
            created = find_client(c["clientId"])
            if created is None:
                raise SystemExit(f"[client] created but not found on re-fetch: {c['clientId']}")
            cid = created["id"]
            print(f"[client] created: {c['clientId']} ({cid})")

        summary.append({
            "clientId": c["clientId"],
            "id": cid,
            "publicClient": c["publicClient"],
            "standardFlowEnabled": True,
            "pkce": "S256",
        })

        if not c["publicClient"]:
            st, secret = http(
                "GET", f"/admin/realms/{REALM}/clients/{cid}/client-secret")
            if st == 200 and secret and secret.get("value"):
                secrets[c["clientId"]] = secret["value"]
                print(f"[client] {c['clientId']}: secret fetched ({secret.get('type')})")
            else:
                raise SystemExit(
                    f"[client] no secret for {c['clientId']}: {st} {json.dumps(secret)[:200]}")

    if secrets:
        env_path = "/opt/smx-keycloak/oidc-clients.env"
        with open(env_path, "w") as f:
            for name, val in secrets.items():
                key = name.replace("-", "_").upper() + "_CLIENT_SECRET"
                f.write(f"{key}={val}\n")
        os.chmod(env_path, 0o600)
        print(f"[secrets] {len(secrets)} client secret(s) -> {env_path} (chmod 600)")

    print("\n==== SUMMARY ====")
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
