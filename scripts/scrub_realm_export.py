#!/usr/bin/env python3
"""Scrub secrets from the Keycloak realm export (structure-only, no secrets).

Removes/replaces:
  - user `credentials` (password hashes + salt)  -> placeholder marker
  - realm key provider `privateKey` (rsa signing/encryption)  -> REDACTED
  - realm key provider `secret`   (aes + hmac keys)           -> REDACTED
Keeps: certificate (public), kid, algorithm, keyUse, priority + all structure
(realm, roles, groups, users+membership, client scopes, mappers, password policy).
"""
import json

SRC = "/opt/smx-keycloak/realm/smartmetrix-realm.json"
RED = "REDACTED"

with open(SRC) as f:
    d = json.load(f)

# 1. user credential hashes -> placeholder
for u in d.get("users", []):
    if "credentials" in u:
        u["credentials"] = [{
            "type": "password",
            "placeholder": True,
            "note": "set via admin-cli; initial pw in initial-superuser-credentials.txt (gitignored)",
        }]
    for k in ("federationLink", "serviceAccountClientId", "origin", "self",
              "createdTimestamp", "notBefore"):
        u.pop(k, None)

# 2. realm key providers -> redact privateKey + secret (keep public cert/kid)
for kp in d.get("components", {}).get("org.keycloak.keys.KeyProvider", []) or []:
    cfg = kp.get("config", {})
    if "privateKey" in cfg:
        cfg["privateKey"] = [RED]
    if "secret" in cfg:
        cfg["secret"] = [RED]

# 3. any client secret (future-proof; none present today)
for c in d.get("clients", []):
    c.pop("secret", None)

with open(SRC, "w") as f:
    json.dump(d, f, indent=2, ensure_ascii=False)

# report + assertion
raw = open(SRC).read()
print("realm:", d.get("realm"), "| enabled:", d.get("enabled"))
print("passwordPolicy:", d.get("passwordPolicy"))
realm_roles = d.get("roles", {}).get("realm", []) if isinstance(d.get("roles"), dict) else d.get("roles", [])
print("roles:", sorted(r.get("name") if isinstance(r, dict) else r for r in realm_roles))
print("groups:", [g.get("name") if isinstance(g, dict) else g for g in d.get("groups", [])])
print("users:", [(u.get("username"), u.get("groups"), u.get("realmRoles")) for u in d.get("users", [])])
print("clientScopes:", [s.get("name") for s in d.get("clientScopes", [])])
# Verify no secret CONTENT remains (key names like "privateKey"/"secret" are
# legit structure; only their VALUES must be redacted). Real leaks would be
# PEM private keys or password-hash data.
markers = [
    "BEGIN PRIVATE KEY", "BEGIN RSA PRIVATE KEY", "BEGIN EC PRIVATE KEY",
    "BEGIN OPENSSH PRIVATE KEY", "secretData", "credentialData",
    "hashIterations", "\"salt\":",
]
leftovers = [m for m in markers if m in raw]
print("secret content leftovers:", leftovers if leftovers else "NONE (clean)")
# show key provider config to confirm redaction
for kp in d.get("components", {}).get("org.keycloak.keys.KeyProvider", []):
    print("  keyprovider", kp.get("name"), "->",
          {k: (v if k in ("kid", "priority", "algorithm", "keyUse", "certificate") else v)
           for k, v in kp.get("config", {}).items() if k in ("privateKey", "secret", "kid")})
assert not leftovers, f"secrets remain: {leftovers}"
print("SCRUB OK")
