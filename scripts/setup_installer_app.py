#!/usr/bin/env python3
"""Provision + verify the `installer-app` OIDC client (mobile Installer-App).

Legt idempotent an / verifiziert:
  1. Client `installer-app` (CONFIDENTIAL, Authorization Code + PKCE S256)
     mit mobilen Redirect-URIs (Custom-Scheme + Loopback fuer Dev/Start).
  2. Client-Secret -> /opt/smx-keycloak/oidc-clients.env (chmod 600, gitignored).
  3. Test-Monteur `monteur-test` (Realm-Rolle `customer-user`,
     Gruppe `tenants/TENANT_001`) NUR fuer die Verifikation.
  4. Kompletter Authorization-Code-Flow mit PKCE (headless) -> Access-Token
     dekodiert und verifiziert: realm_access.roles enthaelt `customer-user`
     und Claim `tenant` ist vorhanden.
  5. Test-Monteur wird danach wieder geloescht (Cleanup).

Secrets werden NIE nach stdout geschrieben.

Idempotent: gefahrlos erneut ausfuehrbar.
"""
import base64
import hashlib
import html
import http.cookiejar
import json
import os
import re
import secrets
import string
import urllib.error
import urllib.parse
import urllib.request

BASE = "http://192.168.1.205:8080"
REALM = "smartmetrix"
CLIENT_ID = "installer-app"
TEST_USER = "monteur-test"
TENANT_GROUP = "tenants/TENANT_001"
ROLE = "customer-user"

# Mobile Redirect-URIs (Custom-Scheme fuer Android/iOS, Loopback fuer Dev).
REDIRECT_URIS = [
    "de.smartmetrix.installer:/callback",  # Android + iOS custom scheme
    "http://localhost/*",                   # Loopback (Dev/Start)
    "http://127.0.0.1/*",                   # Loopback (Dev/Start)
]
# Test-Redirect, der von "http://localhost/*" gematcht wird (headless Flow).
TEST_REDIRECT_URI = "http://localhost/callback"

SECRETS_FILE = "/opt/smx-keycloak/oidc-clients.env"

TOKEN = None


# --------------------------------------------------------------------------
# HTTP helpers (admin REST + browser-flow mit Cookies)
# --------------------------------------------------------------------------
def admin(method, path, body=None):
    url = BASE + path
    data = None
    h = {"Authorization": "Bearer " + TOKEN}
    if body is not None:
        h["Content-Type"] = "application/json"
        data = json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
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
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read())["access_token"]


def gen_password(length=20):
    special = "!@#$%^&*()_+-="
    alphabet = string.ascii_letters + string.digits + special
    while True:
        p = "".join(secrets.choice(alphabet) for _ in range(length))
        if (any(c.islower() for c in p) and any(c.isupper() for c in p)
                and any(c.isdigit() for c in p) and any(c in special for c in p)):
            return p


# --------------------------------------------------------------------------
# Setup steps
# --------------------------------------------------------------------------
def find_client(client_id):
    st, clients = admin(
        "GET", f"/admin/realms/{REALM}/clients?clientId={urllib.parse.quote(client_id)}")
    if st == 200:
        for c in clients or []:
            if c.get("clientId") == client_id:
                return c
    return None


def ensure_client():
    existing = find_client(CLIENT_ID)
    if existing is not None:
        print(f"[client] exists: {CLIENT_ID} ({existing['id']})")
        return existing["id"]

    body = {
        "clientId": CLIENT_ID,
        "name": "SMX Installer-App (mobile)",
        "description": (
            "Mobile Installer-App (Android/iOS) — OIDC Authorization Code "
            "Flow + PKCE (S256), confidential"
        ),
        "enabled": True,
        "protocol": "openid-connect",
        "publicClient": False,
        "standardFlowEnabled": True,
        "implicitFlowEnabled": False,
        "directAccessGrantsEnabled": False,
        "serviceAccountsEnabled": False,
        "authorizationServicesEnabled": False,
        "consentRequired": False,
        # fullScopeAllowed=True ist PFLICHT: mit False enthaelt der Token
        # kein realm_access.roles mehr (leere Role-Scope-Mappings).
        "fullScopeAllowed": True,
        "redirectUris": REDIRECT_URIS,
        "webOrigins": [],
        "attributes": {
            "pkce.code.challenge.method": "S256",
        },
    }
    st, r = admin("POST", f"/admin/realms/{REALM}/clients", body=body)
    if st != 201:
        raise SystemExit(f"[client] create failed: {st} {json.dumps(r)[:400]}")
    created = find_client(CLIENT_ID)
    if created is None:
        raise SystemExit("[client] created but not found on re-fetch")
    print(f"[client] created: {CLIENT_ID} ({created['id']})")
    return created["id"]


def get_client_secret(client_uuid):
    st, secret = admin(
        "GET", f"/admin/realms/{REALM}/clients/{client_uuid}/client-secret")
    if st == 200 and isinstance(secret, dict):
        val = secret.get("value")
        if val and "*" not in val:
            return val
    st, secret = admin(
        "POST", f"/admin/realms/{REALM}/clients/{client_uuid}/client-secret")
    if st == 200 and isinstance(secret, dict) and secret.get("value"):
        return secret["value"]
    raise SystemExit(f"[client] cannot obtain secret: {st} {json.dumps(secret)[:200]}")


def write_secret(client_secret):
    entries = {}
    if os.path.exists(SECRETS_FILE):
        with open(SECRETS_FILE) as f:
            for line in f:
                line = line.strip()
                if "=" in line and not line.startswith("#"):
                    k, v = line.split("=", 1)
                    entries[k] = v
    entries["INSTALLER_APP_CLIENT_SECRET"] = client_secret
    with open(SECRETS_FILE, "w") as f:
        for k, v in sorted(entries.items()):
            f.write(f"{k}={v}\n")
    os.chmod(SECRETS_FILE, 0o600)
    print(f"[secret] INSTALLER_APP_CLIENT_SECRET -> {SECRETS_FILE} (chmod 600)")


def find_group(name):
    st, groups = admin("GET", f"/admin/realms/{REALM}/groups")
    if st == 200:
        for g in groups or []:
            if g["name"] == name:
                return g
    return None


def find_role(name):
    st, roles = admin("GET", f"/admin/realms/{REALM}/roles?search={name}")
    if st == 200:
        for r in roles or []:
            if r["name"] == name:
                return r
    return None


def ensure_test_user(user_pw):
    """Test-Monteur mit Rolle customer-user + Gruppe tenants/TENANT_001."""
    st, users = admin(
        "GET", f"/admin/realms/{REALM}/users?username={urllib.parse.quote(TEST_USER)}")
    if st == 200 and users:
        uid = users[0]["id"]
        st, _ = admin("PUT", f"/admin/realms/{REALM}/users/{uid}/reset-password",
                      body={"type": "password", "value": user_pw, "temporary": False})
        if st not in (200, 204):
            raise SystemExit(f"[user] password reset failed: {st}")
        print(f"[user] exists: {TEST_USER} (password synced)")
    else:
        body = {
            "username": TEST_USER,
            "email": f"{TEST_USER}@smartmetrix.de",
            "firstName": "Monteur",
            "lastName": "Test",
            "enabled": True,
            "emailVerified": True,
            "credentials": [{"type": "password", "value": user_pw, "temporary": False}],
        }
        st, _ = admin("POST", f"/admin/realms/{REALM}/users", body=body)
        if st != 201:
            raise SystemExit(f"[user] create failed: {st}")
        users = admin("GET", f"/admin/realms/{REALM}/users?username={urllib.parse.quote(TEST_USER)}")[1]
        print(f"[user] created: {TEST_USER}")

    uid = users[0]["id"]
    group = find_group(TENANT_GROUP)
    role = find_role(ROLE)
    if group is None or role is None:
        raise SystemExit(f"[user] group/role missing: group={bool(group)} role={bool(role)}")

    st, _ = admin("PUT", f"/admin/realms/{REALM}/users/{uid}/groups/{group['id']}")
    if st == 204:
        print(f"[user] {TEST_USER} -> group {TENANT_GROUP}")
    st, _ = admin("POST", f"/admin/realms/{REALM}/users/{uid}/role-mappings/realm",
                  body=[{"id": role["id"], "name": ROLE}])
    if st == 204:
        print(f"[user] {TEST_USER} -> role {ROLE}")
    return uid


def delete_test_user(uid):
    st, _ = admin("DELETE", f"/admin/realms/{REALM}/users/{uid}")
    print(f"[cleanup] test user deleted (status {st})")


# --------------------------------------------------------------------------
# Full Authorization Code + PKCE flow (headless)
# --------------------------------------------------------------------------
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def browser_request(opener, url, method="GET", data=None):
    h = {}
    body = None
    if data is not None:
        h["Content-Type"] = "application/x-www-form-urlencoded"
        body = urllib.parse.urlencode(data).encode()
    req = urllib.request.Request(url, data=body, method=method, headers=h)
    try:
        r = opener.open(req, timeout=25)
        return r.status, dict(r.headers), r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode(errors="replace")


def run_pkce_flow(client_secret, user_pw):
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(cj), NoRedirect())

    # PKCE: S256
    verifier = base64.urlsafe_b64encode(secrets.token_bytes(48)).rstrip(b"=").decode()
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()

    auth_url = (f"{BASE}/realms/{REALM}/protocol/openid-connect/auth?"
                + urllib.parse.urlencode({
                    "response_type": "code",
                    "client_id": CLIENT_ID,
                    "redirect_uri": TEST_REDIRECT_URI,
                    "scope": "openid",
                    "state": "installer-test",
                    "nonce": "installer-nonce",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                }))

    url = auth_url
    code = None
    for _ in range(10):
        status, headers, body = browser_request(opener, url)
        loc = headers.get("Location")

        if status == 200 and 'name="username"' in body:
            m = re.search(r'<form[^>]+id="kc-form-login"[^>]+action="([^"]+)"', body)
            if m:
                form_action = html.unescape(m.group(1))
                print("[login] login form detected; submitting credentials")
                status, headers, body = browser_request(
                    opener, form_action, method="POST",
                    data={"username": TEST_USER, "password": user_pw, "credentialId": ""})
                loc = headers.get("Location")

        if loc:
            if loc.startswith(TEST_REDIRECT_URI):
                parsed = urllib.parse.urlparse(loc)
                q = urllib.parse.parse_qs(parsed.query)
                code = q.get("code", [None])[0]
                print(f"[login] reached redirect_uri with code={bool(code)}")
                break
            url = html.unescape(loc)
            continue
        print(f"[login] unexpected stop: status={status}")
        print(body[:500])
        break

    if not code:
        raise SystemExit("[login] FAILED: no authorization code obtained")

    # Token exchange (client_secret_post)
    token_data = urllib.parse.urlencode({
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": TEST_REDIRECT_URI,
        "client_id": CLIENT_ID,
        "client_secret": client_secret,
        "code_verifier": verifier,
    }).encode()
    req = urllib.request.Request(
        BASE + f"/realms/{REALM}/protocol/openid-connect/token",
        data=token_data,
        headers={"Content-Type": "application/x-www-form-urlencoded"})
    with urllib.request.urlopen(req, timeout=25) as r:
        tokens = json.loads(r.read())

    access_token = tokens.get("access_token")
    if not access_token:
        raise SystemExit("[token] no access_token in response")
    print(f"[token] access_token obtained ({len(access_token)} chars), "
          f"refresh={'refresh_token' in tokens}, id_token={'id_token' in tokens}")
    return access_token


def b64url_decode(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def decode_jwt_payload(token):
    return json.loads(b64url_decode(token.split(".")[1]))


def main():
    global TOKEN
    pw = read_admin_password()
    TOKEN = get_token(pw)

    client_uuid = ensure_client()
    client_secret = get_client_secret(client_uuid)
    write_secret(client_secret)

    user_pw = gen_password()
    uid = ensure_test_user(user_pw)

    access_token = run_pkce_flow(client_secret, user_pw)
    payload = decode_jwt_payload(access_token)

    roles = payload.get("realm_access", {}).get("roles", [])
    tenant = payload.get("tenant")

    print("\n==== DECODED ACCESS TOKEN (claims) ====")
    for key in ("iss", "aud", "azp", "sub", "preferred_username",
                "scope", "tenant", "realm_access", "typ"):
        if key in payload:
            print(f"  {key}: {json.dumps(payload[key], ensure_ascii=False)}")

    ok = (ROLE in roles) and bool(tenant) and (TENANT_GROUP in tenant)
    print("\n==== VERIFICATION ====")
    print(f"  realm_access.roles = {roles}")
    print(f"  tenant             = {tenant}")
    print(f"  'customer-user' in roles : {ROLE in roles}")
    print(f"  'tenants/TENANT_001' in tenant: {bool(tenant) and TENANT_GROUP in tenant}")
    print(f"  azp                = {payload.get('azp')}")
    print(f"\n  RESULT: {'PASS' if ok else 'FAIL'}")

    # Cleanup test user
    delete_test_user(uid)

    if not ok:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
