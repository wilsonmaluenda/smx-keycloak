#!/usr/bin/env python3
"""Read-only verification of the `tenant` claim mapper config and the
superuser credential file (names only, never values). Uses urllib (no curl,
no credential file piping)."""
import json
import urllib.parse
import urllib.request

BASE = "http://127.0.0.1:8080"
REALM = "smartmetrix"


def read_admin_password():
    with open("/opt/smx-keycloak/.env") as f:
        for line in f:
            line = line.strip()
            if line.startswith("KC_BOOTSTRAP_ADMIN_PASSWORD="):
                return line.split("=", 1)[1].strip()
    raise SystemExit("no admin pw")


def get_token(pw):
    data = urllib.parse.urlencode({
        "client_id": "admin-cli", "username": "admin",
        "password": pw, "grant_type": "password",
    }).encode()
    req = urllib.request.Request(
        BASE + "/realms/master/protocol/openid-connect/token",
        data=data, headers={"Content-Type": "application/x-www-form-urlencoded"})
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read())["access_token"]


def get(path, token):
    req = urllib.request.Request(
        BASE + path, headers={"Authorization": "Bearer " + token})
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read())


tok = get_token(read_admin_password())
scopes = get(f"/admin/realms/{REALM}/client-scopes", tok)
scope = [s for s in scopes if s["name"] == "tenant"][0]
mappers = get(
    f"/admin/realms/{REALM}/client-scopes/{scope['id']}/protocol-mappers/models", tok)
print("== tenant scope mappers ==")
print(json.dumps(mappers, indent=2, ensure_ascii=False))

print("\n== default client scopes (contains 'tenant'?) ==")
dsc = get(f"/admin/realms/{REALM}/default-default-client-scopes", tok)
print([s["name"] for s in dsc])

print("\n== credential file (usernames only) ==")
try:
    with open("/opt/smx-keycloak/initial-superuser-credentials.txt") as f:
        names = [line.split(":")[0].strip() for line in f if line.strip()]
    print(names)
except FileNotFoundError:
    print("(no credential file)")
