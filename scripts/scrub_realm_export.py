#!/usr/bin/env python3
"""Scrub secrets from a Keycloak realm export (structure-only, no secrets).

Usage:
    python3 scripts/scrub_realm_export.py [realm.json ...]

Default: realm/smartmetrix-realm.json

Removes/replaces:
  - user `credentials` (password hashes + salt)          -> placeholder marker
  - realm key provider `privateKey` (rsa signing/enc)    -> REDACTED
  - realm key provider `secret` (aes + hmac)             -> REDACTED
  - client `secret`                                      -> REDACTED
  - identity provider `config.clientSecret` (OIDC)       -> REDACTED
  - any identity-provider config key containing secret/private -> REDACTED

Keeps: certificates (public), kid, algorithm, keyUse, priority + all structure
(realm, roles, groups, users+membership, client scopes, IdP mappers, flows).
"""
import json
import sys

RED = "REDACTED"
DEFAULT = "/opt/smx-keycloak/realm/smartmetrix-realm.json"
FILES = sys.argv[1:] or [DEFAULT]


def scrub(path):
    with open(path) as f:
        d = json.load(f)

    # 1. user credential hashes -> placeholder
    for u in d.get("users", []):
        if "credentials" in u:
            u["credentials"] = [{
                "type": "password",
                "placeholder": True,
                "note": "set via admin-cli; initial pw in a gitignored credentials file",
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

    # 3. client secrets
    for c in d.get("clients", []):
        c.pop("secret", None)
        attrs = c.get("attributes", {})
        for k in list(attrs.keys()):
            if "secret" in k.lower() or "private" in k.lower():
                attrs[k] = RED

    # 4. identity-provider secrets (OIDC clientSecret, SAML signing keys, etc.)
    for idp in d.get("identityProviders", []):
        cfg = idp.get("config", {}) or {}
        for k in list(cfg.keys()):
            if "secret" in k.lower() or "private" in k.lower():
                cfg[k] = RED

    with open(path, "w") as f:
        json.dump(d, f, indent=2, ensure_ascii=False)

    # report + assertion
    raw = open(path).read()
    realm_roles = d.get("roles", {}).get("realm", []) if isinstance(d.get("roles"), dict) else d.get("roles", [])
    print("=" * 60)
    print("file:", path)
    print("realm:", d.get("realm"), "| enabled:", d.get("enabled"))
    print("passwordPolicy:", d.get("passwordPolicy"))
    print("roles:", sorted(r.get("name") if isinstance(r, dict) else r for r in realm_roles))
    print("groups:", [g.get("name") if isinstance(g, dict) else g for g in d.get("groups", [])])
    print("users:", [(u.get("username"), u.get("groups")) for u in d.get("users", [])])
    print("identityProviders:", [i.get("alias") for i in d.get("identityProviders", [])])
    print("identityProviderMappers:", [m.get("name") for m in d.get("identityProviderMappers", [])])

    markers = [
        "BEGIN PRIVATE KEY", "BEGIN RSA PRIVATE KEY", "BEGIN EC PRIVATE KEY",
        "BEGIN OPENSSH PRIVATE KEY", "secretData", "credentialData",
        "hashIterations", '"salt":',
    ]
    leftovers = [m for m in markers if m in raw]
    # also ensure no non-redacted clientSecret leaked in IdP config
    for idp in d.get("identityProviders", []):
        cfg = idp.get("config", {}) or {}
        for k, v in cfg.items():
            if "secret" in k.lower() and v != RED:
                leftovers.append(f"identityProviders[{idp.get('alias')}].{k}")
    print("secret content leftovers:", leftovers if leftovers else "NONE (clean)")
    if leftovers:
        raise SystemExit(f"secrets remain: {leftovers}")
    print("SCRUB OK")


for path in FILES:
    scrub(path)
