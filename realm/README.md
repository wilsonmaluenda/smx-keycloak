# Realm `smartmetrix` — Struktur-Export (keine Secrets)

Dieser Ordner enthält den **strukturbereinigten** Realm-Export von Keycloak
(LXC 107, `192.168.1.205:8080`, `quay.io/keycloak/keycloak:26.8`).

> **Wichtig:** Der Export ist bewusst **ohne Secrets** — Passwort-Hashes und
> Realm-Private-Keys sind durch Platzhalter (`REDACTED`) ersetzt. Ein Re-Import
> aus dieser Datei erzeugt daher **neue** Realm-Keys und User ohne Passwörter.
> Für ein exaktes Restore bitte den Live-Export aus dem laufenden System ziehen.

## Was angelegt wurde

| Objekt | Name | Anmerkung |
|---|---|---|
| Realm | `smartmetrix` | enabled, displayName „Smartmetrix" |
| Rollen (Staff) | `superadmin`, `operator`, `viewer` | Realm-Rollen |
| Rollen (Kunden) | `customer-admin`, `customer-user` | Realm-Rollen |
| Gruppe (Tenant, intern) | `tenants/TENANT_000` | interner SMX-Tenant |
| Gruppe (Tenant, Beispiel) | `tenants/TENANT_001` | Beispiel-Kunde |
| Client-Scope + Mapper | `tenant` | `oidc-group-membership-mapper` → Claim `tenant` |
| Superuser (TENANT_000, `superadmin`) | `wilson`, `maria`, `patrick`, `admin` | `admin` = Break-glass |

## Tenant-Modell

Tenants werden als **Gruppen** `tenants/<TENANT_ID>` modelliert (flach, eine
Gruppe je Tenant). Der `tenant`-Claim wird über einen Realm-weiten Default
Client-Scope `tenant` mit einem **Group-Membership-Protocol-Mapper** erzeugt:

* `claim.name` = `tenant`
* `full.group.path` = `false`  → Claim-Wert = Gruppenname, z. B. `tenants/TENANT_000`
* `access.token.claim` = `true`, `id.token.claim`/`userinfo.token.claim` = `false`

Apps lesen den Tenant fürs RLS-Mapping aus dem Token: `tenant` → `["tenants/TENANT_000"]`
(für den nackten Tenant-Key ggf. das Präfix `tenants/` strippen).

## Passwort-Policy (Realm → Authentication → Password Policy)

```
length(12) and upperCase(1) and lowerCase(1) and digits(1) and specialChars(1) and passwordHistory(5) and forceExpiredPasswordChange(90)
```

* Mindestlänge **12**, je mind. 1 Groß-/Kleinbuchstabe, Ziffer, Sonderzeichen
* **Keine Wiederverwendung** der letzten **5** Passwörter (`passwordHistory(5)`)
* **Passwort-Ablauf** nach 90 Tagen (`forceExpiredPasswordChange(90)`)
* **Zwang beim ersten Login:** die 4 Initial-Passwörter sind `temporary=true`
  gesetzt → Keycloak erzwingt beim ersten Login die Passwort-Änderung
  (Required Action `UPDATE_PASSWORD`).

## Initial-Passwörter (NICHT im Repo)

Die Initial-Passwörter der 4 Superuser liegen ausschließlich in
`/opt/smx-keycloak/initial-superuser-credentials.txt` (chmod 600, **gitignored**).
E-Mail-Adressen sind Platzhalter (`@smartmetrix.de`) und gegen die echten
Gesellschafter-Adressen zu ersetzen.

## Re-Import (Struktur)

```bash
docker exec -i keycloak /opt/keycloak/bin/kc.sh import --file /opt/keycloak/data/import/smartmetrix-realm.json
```

## Reproduktion (Live-Setup)

Das Setup lässt sich per Admin-REST-API reproduzieren: `scripts/setup_smartmetrix_realm.py`
(liest `KC_BOOTSTRAP_ADMIN_PASSWORD` aus `.env`, idempotent). Der Export wird mit
`scripts/scrub_realm_export.py` um Secrets bereinigt.

## Federation (LDAP / SAML / OIDC)

Föderations-Konzept und Anleitung: **`../docs/federation.md`**.

Dateien in diesem Ordner:

| Datei | Zweck |
|---|---|
| `smartmetrix-realm.json` | Struktur-Export des zentralen Realms (inkl. Test-IdP `customer-test` + Mapper, Secrets REDACTED) |
| `customer-realm-template.json` | Import-Vorlage für föderierte Großkunden-Realms (Rollen `customer-admin`/`customer-user`, Passwort-Policy, Platzhalter-IdP) |
| `customer-test-realm.json` | Test-IdP-Realm (zweiter Realm, simuliert einen externen Kunden-IdP; Client `testkunde-idp`, User `alice`; Secrets REDACTED) |

Test-IdP live anlegen + Broker-Login verifizieren:
`python3 scripts/setup_federation_test.py`
