#!/usr/bin/env python3
"""Federation-Test: OIDC-Test-IdP (zweiter Realm `customer-test`) als Identity
Provider im Realm `smartmetrix` anlegen + vollständigen Broker-Login testen.

Legt idempotent an:
  1. Realm `customer-test` (simuliert einen externen Kunden-IdP)
     - Client `testkunde-idp` (confidential, Auth-Code)
     - User `alice` / `alice@testkunde.example` (Test-Login)
  2. Identity Provider `customer-test` (OIDC) im Realm `smartmetrix`
  3. Mapper am IdP:
     - `tenant-group`       -> Hardcoded Group `/tenants/TENANT_001`
     - `customer-user-role` -> Hardcoded Role `customer-user`
  4. Test-Client `smx-federation-test` (public, nur für den Login-Test)

Führt anschließend einen SP-initiierten Broker-Login durch
(`kc_idp_hint=customer-test`) und verifiziert, dass der föderierte User
just-in-time angelegt wird (inkl. Gruppe + Rolle).

Secrets (alice-Passwort, IdP-Client-Secret) werden NIE nach stdout geschrieben,
sondern in /opt/smx-keycloak/federation-test-secrets.txt (chmod 600, gitignored).

Idempotent: gefahrlos erneut ausführbar.
"""
import html
import http.cookiejar
import json
import os
import re
import secrets
import string
import sys
import urllib.error
import urllib.parse
import urllib.request

BASE = "http://192.168.1.205:8080"
REALM = "smartmetrix"
TEST_REALM = "customer-test"
IDP_ALIAS = "customer-test"
IDP_CLIENT = "testkunde-idp"
TEST_USER = "alice"
TEST_EMAIL = "alice@testkunde.example"
TENANT_GROUP = "/tenants/TENANT_001"
TENANT_ROLE = "customer-user"
TEST_CLIENT = "smx-federation-test"
REDIRECT_URI = "http://localhost:9999/callback"
SECRETS_FILE = "/opt/smx-keycloak/federation-test-secrets.txt"

TOKEN = None


# --------------------------------------------------------------------------
# HTTP helpers (admin REST + browser-flow with cookies)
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


def read_secrets():
    if not os.path.exists(SECRETS_FILE):
        return {}
    out = {}
    with open(SECRETS_FILE) as f:
        for line in f:
            line = line.strip()
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                out[k] = v
    return out


def write_secrets(entries):
    os.makedirs(os.path.dirname(SECRETS_FILE), exist_ok=True)
    with open(SECRETS_FILE, "w") as f:
        for k, v in sorted(entries.items()):
            f.write(f"{k}={v}\n")
    os.chmod(SECRETS_FILE, 0o600)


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
def ensure_test_realm():
    st, existing = admin("GET", f"/admin/realms/{TEST_REALM}")
    if st == 200:
        print(f"[realm] exists: {TEST_REALM}")
        return
    body = {
        "realm": TEST_REALM,
        "enabled": True,
        "displayName": "Testkunde GmbH (Test-IdP)",
        "registrationAllowed": False,
        "loginWithEmailAllowed": True,
        "duplicateEmailsAllowed": False,
    }
    st, r = admin("POST", "/admin/realms", body=body)
    if st != 201:
        raise SystemExit(f"[realm] create failed: {st} {json.dumps(r)[:300]}")
    print(f"[realm] created: {TEST_REALM}")


def find_client(realm, client_id):
    st, clients = admin("GET", f"/admin/realms/{realm}/clients?clientId={urllib.parse.quote(client_id)}")
    if st == 200:
        for c in clients or []:
            if c.get("clientId") == client_id:
                return c
    return None


def ensure_test_idp_client():
    c = find_client(TEST_REALM, IDP_CLIENT)
    if c is None:
        body = {
            "clientId": IDP_CLIENT,
            "name": "Testkunde IdP Client",
            "enabled": True,
            "publicClient": False,
            "standardFlowEnabled": True,
            "directAccessGrantsEnabled": True,
            "serviceAccountsEnabled": False,
            "redirectUris": [f"{BASE}/realms/{REALM}/broker/{IDP_ALIAS}/endpoint"],
            "webOrigins": [],
            "protocol": "openid-connect",
        }
        st, _ = admin("POST", f"/admin/realms/{TEST_REALM}/clients", body=body)
        if st != 201:
            raise SystemExit(f"[client] create failed: {st}")
        c = find_client(TEST_REALM, IDP_CLIENT)
        if c is None:
            raise SystemExit("[client] created but not found")
        print(f"[client] created: {IDP_CLIENT} in {TEST_REALM}")
    else:
        print(f"[client] exists: {IDP_CLIENT} in {TEST_REALM}")
    return c["id"]


def get_client_secret(realm, client_uuid):
    # Try to reuse the current secret; regenerate only if masked/absent.
    st, secret = admin("GET", f"/admin/realms/{realm}/clients/{client_uuid}/client-secret")
    if st == 200 and isinstance(secret, dict):
        val = secret.get("value")
        if val and "*" not in val:
            return val
    st, secret = admin("POST", f"/admin/realms/{realm}/clients/{client_uuid}/client-secret")
    if st == 200 and isinstance(secret, dict) and secret.get("value"):
        return secret["value"]
    raise SystemExit(f"[client] cannot obtain secret: {st} {json.dumps(secret)[:200]}")


def ensure_test_user(alice_pw):
    st, users = admin("GET", f"/admin/realms/{TEST_REALM}/users?username={urllib.parse.quote(TEST_USER)}")
    if st == 200 and users:
        uid = users[0]["id"]
        # enforce a known password (idempotent; admin can reset without the old pw)
        st, _ = admin("PUT", f"/admin/realms/{TEST_REALM}/users/{uid}/reset-password",
                      body={"type": "password", "value": alice_pw, "temporary": False})
        if st not in (200, 204):
            raise SystemExit(f"[user] password reset failed: {st}")
        print(f"[user] exists: {TEST_USER} in {TEST_REALM} (password synced)")
        return
    body = {
        "username": TEST_USER,
        "email": TEST_EMAIL,
        "firstName": "Alice",
        "lastName": "Test",
        "enabled": True,
        "emailVerified": True,
        "credentials": [{"type": "password", "value": alice_pw, "temporary": False}],
    }
    st, _ = admin("POST", f"/admin/realms/{TEST_REALM}/users", body=body)
    if st != 201:
        raise SystemExit(f"[user] create failed: {st}")
    print(f"[user] created: {TEST_USER} in {TEST_REALM}")


def idp_body(client_secret):
    return {
        "alias": IDP_ALIAS,
        "displayName": "Testkunde GmbH (OIDC)",
        "providerId": "oidc",
        "enabled": True,
        "trustEmail": True,
        "firstBrokerLoginFlowAlias": "first broker login",
        "config": {
            "clientId": IDP_CLIENT,
            "clientSecret": client_secret,
            "authorizationUrl": f"{BASE}/realms/{TEST_REALM}/protocol/openid-connect/auth",
            "tokenUrl": f"{BASE}/realms/{TEST_REALM}/protocol/openid-connect/token",
            "logoutUrl": f"{BASE}/realms/{TEST_REALM}/protocol/openid-connect/logout",
            "userInfoUrl": f"{BASE}/realms/{TEST_REALM}/protocol/openid-connect/userinfo",
            "jwksUrl": f"{BASE}/realms/{TEST_REALM}/protocol/openid-connect/certs",
            "issuer": f"{BASE}/realms/{TEST_REALM}",
            "defaultScopes": "openid email profile",
            "clientAuthMethod": "client_secret_basic",
            "syncMode": "IMPORT",
            "useJwksUrl": "true",
            "validateSignature": "true",
            "backchannelSupported": "false",
            "disableUserInfo": "false",
            "loginHint": "",
            "uiLocales": "",
            "prompt": "",
        },
    }


def ensure_idp(client_secret):
    st, existing = admin("GET", f"/admin/realms/{REALM}/identity-provider/instances/{IDP_ALIAS}")
    if st == 200:
        # full-replace (PUT), keeping every config field + fresh secret
        st, _ = admin("PUT", f"/admin/realms/{REALM}/identity-provider/instances/{IDP_ALIAS}",
                      body=idp_body(client_secret))
        if st not in (200, 204):
            raise SystemExit(f"[idp] update failed: {st}")
        print(f"[idp] updated: {IDP_ALIAS} (clientSecret synced)")
        return
    st, r = admin("POST", f"/admin/realms/{REALM}/identity-provider/instances",
                  body=idp_body(client_secret))
    if st != 201:
        raise SystemExit(f"[idp] create failed: {st} {json.dumps(r)[:400]}")
    print(f"[idp] created: {IDP_ALIAS}")


def ensure_idp_mappers():
    st, mappers = admin("GET", f"/admin/realms/{REALM}/identity-provider/instances/{IDP_ALIAS}/mappers")
    existing = {m.get("name"): m for m in (mappers or [])} if st == 200 else {}

    def ensure_mapper(name, mapper_type, config):
        cur = existing.get(name)
        if cur and cur.get("identityProviderMapper") == mapper_type:
            print(f"[mapper] exists (correct type): {name}")
            return
        if cur:
            # stale mapper with a different (wrong) provider id -> remove + recreate
            mid = cur.get("id")
            st, _ = admin("DELETE", f"/admin/realms/{REALM}/identity-provider/instances/{IDP_ALIAS}/mappers/{mid}")
            print(f"[mapper] removed stale: {name} (old type {cur.get('identityProviderMapper')}, status {st})")
        body = {
            "name": name,
            "identityProviderAlias": IDP_ALIAS,
            "identityProviderMapper": mapper_type,
            "config": config,
        }
        st, r = admin("POST", f"/admin/realms/{REALM}/identity-provider/instances/{IDP_ALIAS}/mappers", body=body)
        if st not in (200, 201):
            raise SystemExit(f"[mapper] create failed: {name} -> {st} {json.dumps(r)[:300]}")
        print(f"[mapper] created: {name}")

    ensure_mapper("tenant-group", "oidc-hardcoded-group-idp-mapper",
                  {"group": TENANT_GROUP, "syncMode": "INHERIT"})
    ensure_mapper("customer-user-role", "oidc-hardcoded-role-idp-mapper",
                  {"role": TENANT_ROLE, "syncMode": "INHERIT"})


def ensure_test_client():
    c = find_client(REALM, TEST_CLIENT)
    if c is not None:
        print(f"[test-client] exists: {TEST_CLIENT}")
        return
    body = {
        "clientId": TEST_CLIENT,
        "name": "Federation Test Client (test-only)",
        "enabled": True,
        "publicClient": True,
        "standardFlowEnabled": True,
        "directAccessGrantsEnabled": False,
        "serviceAccountsEnabled": False,
        "redirectUris": [REDIRECT_URI],
        "webOrigins": [],
        "protocol": "openid-connect",
    }
    st, _ = admin("POST", f"/admin/realms/{REALM}/clients", body=body)
    if st != 201:
        raise SystemExit(f"[test-client] create failed: {st}")
    print(f"[test-client] created: {TEST_CLIENT}")


# --------------------------------------------------------------------------
# Full SP-initiated broker login (kc_idp_hint) + verification
# --------------------------------------------------------------------------
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def browser_request(opener, url, method="GET", data=None):
    h = {}
    if data is not None:
        h["Content-Type"] = "application/x-www-form-urlencoded"
        data = urllib.parse.urlencode(data).encode()
    req = urllib.request.Request(url, data=data, method=method, headers=h)
    try:
        r = opener.open(req, timeout=25)
        return r.status, dict(r.headers), r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode(errors="replace")


def test_broker_login(alice_pw):
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(cj), NoRedirect())

    auth = (f"{BASE}/realms/{REALM}/protocol/openid-connect/auth?"
            + urllib.parse.urlencode({
                "response_type": "code",
                "client_id": TEST_CLIENT,
                "redirect_uri": REDIRECT_URI,
                "scope": "openid",
                "state": "fedtest",
                "nonce": "fednonce",
                "kc_idp_hint": IDP_ALIAS,
            }))

    url = auth
    hops = []
    final_code = None
    login_form_action = None

    for _ in range(12):
        status, headers, body = browser_request(opener, url)
        hops.append((url, status, headers.get("Location")))
        loc = headers.get("Location")

        # login form? (customer-test realm)
        if status == 200 and 'name="username"' in body:
            m = re.search(r'<form[^>]+id="kc-form-login"[^>]+action="([^"]+)"', body)
            if m:
                login_form_action = html.unescape(m.group(1))
                print("[login] login form detected; submitting credentials")
                status, headers, body = browser_request(
                    opener, login_form_action, method="POST",
                    data={"username": TEST_USER, "password": alice_pw, "credentialId": ""})
                loc = headers.get("Location")
                hops.append((login_form_action, status, loc))

        if loc:
            if loc.startswith(REDIRECT_URI):
                # final: code is in the Location query
                parsed = urllib.parse.urlparse(loc)
                q = urllib.parse.parse_qs(parsed.query)
                final_code = q.get("code", [None])[0]
                print(f"[login] reached redirect_uri with code={bool(final_code)}")
                break
            url = html.unescape(loc)
            continue
        # no redirect and no form -> dead end
        print(f"[login] unexpected stop: status={status}")
        print(body[:500])
        break

    if not final_code:
        print("\n[login] FAILED: no authorization code obtained.")
        for u, s, l in hops:
            print(f"   {s}  {u[:90]}")
            if l:
                print(f"        -> {l[:120]}")
        raise SystemExit(1)

    # Verify federated user was JIT-created with correct group + role
    print("\n[verify] checking federated user ...")
    st, users = admin("GET", f"/admin/realms/{REALM}/users?username={urllib.parse.quote(TEST_USER)}")
    if st != 200 or not users:
        raise SystemExit("[verify] FAILED: federated user not found")
    uid = users[0]["id"]
    st, fed = admin("GET", f"/admin/realms/{REALM}/users/{uid}/federated-identity")
    st, grps = admin("GET", f"/admin/realms/{REALM}/users/{uid}/groups")
    st, roles = admin("GET", f"/admin/realms/{REALM}/users/{uid}/role-mappings/realm")

    fed_links = [f.get("identityProvider") for f in (fed or [])]
    group_names = [g.get("name") for g in (grps or [])]
    role_names = [r.get("name") for r in (roles or [])]

    print(f"  user id       : {uid}")
    print(f"  email         : {users[0].get('email')}")
    print(f"  federationLink: {fed_links}")
    print(f"  groups        : {group_names}")
    print(f"  realmRoles    : {role_names}")

    ok = (IDP_ALIAS in fed_links
          and "tenants/TENANT_001" in group_names
          and TENANT_ROLE in role_names)
    if ok:
        print("\n[verify] PASS: federated user JIT-angelegt, Gruppe + Rolle korrekt.")
    else:
        print("\n[verify] FAILED: Gruppierung/Rolle fehlt.")
        raise SystemExit(1)


def main():
    global TOKEN
    pw = read_admin_password()
    TOKEN = get_token(pw)

    ensure_test_realm()
    idp_client_uuid = ensure_test_idp_client()
    client_secret = get_client_secret(TEST_REALM, idp_client_uuid)

    sec = read_secrets()
    alice_pw = sec.get("alice_password") or gen_password()
    ensure_test_user(alice_pw)

    ensure_idp(client_secret)
    ensure_idp_mappers()
    ensure_test_client()

    write_secrets({
        "alice_password": alice_pw,
        "testkunde_idp_client_secret": client_secret,
    })
    print(f"[secrets] written to {SECRETS_FILE} (chmod 600)")

    print("\n==== BROKER LOGIN TEST ====")
    test_broker_login(alice_pw)


if __name__ == "__main__":
    main()
