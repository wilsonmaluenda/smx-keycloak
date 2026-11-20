# Federation & Identity-Integration (LDAP / SAML 2.0 / OIDC)

Dieses Dokument beschreibt das **Föderations-Grundgerüst** des Smartmetrix-Keycloak
(LXC 107, `http://192.168.1.205:8080`). Kunden sollen sich mit **ihrem** Identity
Provider (IdP) anmelden können — sei es ein on-prem Active Directory, Entra ID,
AD FS, Google oder Okta.

> Referenz: Realm `smartmetrix` (siehe `../realm/README.md`). Tenant-Modell als
> flache Gruppen `tenants/<TENANT_ID>`; der `tenant`-Claim wird über einen
> Group-Membership-Mapper erzeugt.

---

## 1. Ziel & zwei Wege im Überblick

| Szenario | Mechanismus in Keycloak | Typischer Fall |
|---|---|---|
| **On-prem Active Directory** | **User Federation** → LDAP-Provider | Kunde betreibt eigenes AD im eigenen Rechenzentrum |
| **Cloud-/SaaS-IdP** (Entra ID, AD FS, Google, Okta) | **Identity Providers** → SAML 2.0 **oder** OIDC | Kunde hat bereits einen föderierbaren IdP |

Beide Wege führen auf dasselbe Ergebnis: Ein externer Benutzer meldet sich über
seinen IdP an, Keycloak **provisioniert den Benutzer just-in-time** und ordnet ihn
über Mapper einer **Tenant-Gruppe / Rolle** zu.

---

## 2. Hybrid-Realm-Regel (Entscheidung)

```
Kunde hat eigenen IdP (AD/Entra/Okta/...)?
├── NEIN (kleiner Kunde, kein IdP)
│     → Gruppe `tenants/<TENANT_ID>` im gemeinsamen Realm `smartmetrix`
│       (lokaler Keycloak-User, Login direkt gegen smartmetrix)
│
└── JA (föderierter Großkunde)
      → eigener Realm `customer-<KUNDE>` (Vorlage: ../realm/customer-realm-template.json)
        - eigener Realm = eigene Isolation (Clients, Rollen, Sessions, Brute-Force, Tokens)
        - der Kunden-IdP wird als Identity Provider IN DIESEM Realm konfiguriert
        - JIT-Provisioning + Mapper weisen `customer-admin` / `customer-user` zu
```

**Warum pro Großkunde ein eigener Realm?** Ein Realm ist die härtere
Isolationsgrenze als eine Gruppe: getrennte Clients/Secrets, getrennte
Login-Themes, getrennte Passwort-/Session-Policies, getrenntes Admin-Recht
(`customer-admin` sieht nur seinen Realm), sauberes Offboarding (Realm deaktivieren
= kompletter Zugangs-Entzug). Kleine Kunden ohne eigenen IdP bleiben als Gruppe im
`smartmetrix`-Realm, um die Betriebskosten niedrig zu halten.

---

## 3. Weg 1 — On-prem AD → User Federation (LDAP)

Keycloak verbindet sich **read-only** (bzw. mit schreibendem Bind bei Bedarf) auf
das Kunden-AD und bildet dessen Benutzer/Gruppen auf Keycloak-User/Gruppen ab.
Die AD-Benutzer werden **bei Bedarf importiert** (lazy sync) oder periodisch
synchronisiert; sie bleiben im AD, Keycloak speichert nur den „Link" (Federation).

### 3.1 Provider anlegen

Admin-Konsole → Realm `smartmetrix` (bzw. `customer-<KUNDE>`) → **User federation** →
**Add Ldap providers** → `ldap`.

Kern-Parameter:

| Feld | Bedeutung / Beispiel |
|---|---|
| **Vendor** | `Active Directory` (andere: Red Hat DS, Tivoli, Novell, Other) |
| **Connection URL** | `ldaps://dc01.kunde.de:636` (immer LDAPS in Produktion) |
| **Bind DN** | `CN=svc-keycloak,OU=Service,DC=kunde,DC=de` (Dienstkonto, read-only) |
| **Bind Credential** | Passwort des Dienstkontos (Secret → siehe §7) |
| **Users DN** | `OU=Users,DC=kunde,DC=de` (Suchbasis für Benutzer) |
| **User Object Classes** | `person, organizationalPerson, user` |
| **Username LDAP attribute** | `sAMAccountName` (AD) bzw. `uid` (LDAP) |
| **RDN LDAP attribute** | `cn` |
| **UUID LDAP attribute** | `objectGUID` (AD) bzw. `entryUUID` |
| **Edit Mode** | `READ_ONLY` (Default; WRITEABLE nur wenn Keycloak Passwörter verwalten soll) |
| **Sync Registrations** | aus (Anlage im AD, nicht in Keycloak) |
| **Periodic Full Sync** | an, Intervall nach Kundenwunsch (z. B. 3600 s) |
| **Periodic Changed Sync** | an |

### 3.2 Mapper (AD-Attribut → Keycloak-Feld / Gruppe)

Unter dem LDAP-Provider → **Mappers** die nötigen Zuordnungen anlegen:

| Mapper-Typ | Zweck | Beispiel-Config |
|---|---|---|
| `user-attribute-ldap-mapper` | LDAP-Attribut → User-Attribut | `mail` → `email`, `givenName` → `firstName` |
| `group-ldap-mapper` | AD-Gruppen → Keycloak-Gruppen | Groups DN `OU=Groups,...`, Preserve Group Inheritance |
| `role-ldap-mapper` | AD-Gruppen → Keycloak-Realm-Rollen | `CN=smx-customer-admin,...` → `customer-admin` |
| `hardcoded-ldap-group-mapper` | *alle* User dieses AD → eine feste Gruppe | `tenants/<TENANT_ID>` |

> **Tenant-Zuordnung:** Für einen Kunden, dessen komplettes AD *einem* Tenant
> gehört, genügt ein `hardcoded-ldap-group-mapper` auf `tenants/<TENANT_ID>`.
> Mehrere Tenants pro AD → `group-ldap-mapper` + „Preserve Group Inheritance"
> und die AD-Gruppennamen auf `tenants/*` mappen.

### 3.3 Sync erzwingen (CLI)

```bash
# Benutzer synchronisieren (löst auch Mapper-Gruppen-Rollen-Zuordnung aus)
docker exec -i keycloak /opt/keycloak/bin/kcadm.sh ...
# oder via Admin-REST:
POST /admin/realms/{realm}/user-storage/{providerId}/sync?action=triggerFullSync
```

---

## 4. Weg 2 — Identity Providers (SAML 2.0 / OIDC)

Für Cloud-/SaaS-IdPs wird unter **Identity providers** ein Provider vom Typ
`SAML v2.0` oder `OpenID Connect v1.0` angelegt. Keycloak agiert als **Broker**:
der Kunde loggt sich bei *seinem* IdP ein, Keycloak vertraut dem zurückgegebenen
Assertion/ID-Token und stellt sein eigenes Token aus.

### 4.1 OIDC (OpenID Connect) — empfohlen wo verfügbar

Anzulegende Felder (Admin-Konsole → Identity providers → `oidc`):

| Feld | Bedeutung |
|---|---|
| **Alias** | eindeutig, z. B. `customer-acme-oidc` (Referenz für Mapper + `kc_idp_hint`) |
| **Display name** | „Acme Entra ID" (Button auf dem Login) |
| **Client ID** | vom Kunden-IdP vergeben (z. B. Entra-App-Registration `Application (client) ID`) |
| **Client Secret** | vom Kunden-IdP vergeben (Secret → §7) |
| **Authorization URL** | `…/authorize` |
| **Token URL** | `…/token` |
| **Logout URL** | `…/logout` |
| **Issuer** | `issuer` aus Discovery (z. B. `https://login.microsoftonline.com/<tenant>/v2.0`) |
| **Default Scopes** | `openid email profile` |
| **Client authentication** | `Client secret sent as basic auth` (Default) |
| **Use JWKS URL** | an → **JWKS URL** eintragen (Discovery `jwks_uri`) |
| **Validate Signatures** | an |

### 4.2 SAML 2.0 (AD FS u. a.)

Anzulegende Felder (Identity providers → `saml`):

| Feld | Bedeutung |
|---|---|
| **Alias** | z. B. `customer-acme-saml` |
| **Service Provider Entity ID** | Keycloak-EntityID (bleibt unverändert) |
| **Single Sign-On Service URL** | SAML-Endpoint des IdP (aus dessen Metadata) |
| **Single Logout Service URL** | optional |
| **X509 Certificate** | Signing-Zertifikat des IdP (aus `federationmetadata.xml`) |
| **NameID Policy Format** | z. B. `urn:oasis:names:tc:SAML:2.0:nameid-format:persistent` (E-Mail/UPN bei Entra/AD FS) |
| **Want AuthnRequests Signed** | je nach IdP |

### 4.3 Standard-Endpoints (Referenz)

| IdP | Typ | Discovery / Endpoints |
|---|---|---|
| **Entra ID (v2)** | OIDC | Issuer `https://login.microsoftonline.com/{tenantId}/v2.0`; Discovery `…/v2.0/.well-known/openid-configuration` |
| **AD FS 2016+** | OIDC/SAML | OIDC-Discovery `https://{adfs}/adfs/.well-known/openid-configuration`; SAML-Metadata `https://{adfs}/federationmetadata/2007-06/federationmetadata.xml` |
| **Google** | OIDC | Issuer `https://accounts.google.com`; Discovery `https://accounts.google.com/.well-known/openid-configuration` |
| **Okta** | OIDC/SAML | Issuer `https://{subdomain}.okta.com/oauth2/{authServerId}`; Discovery `…/.well-known/openid-configuration`; SAML-Metadata `…/app/{app}/sso/saml/metadata` |

> Immer den **Discovery-Endpoint** des Kunden-IdP abrufen und die Endpoints daraus
> übernehmen — nicht die obigen Werte blind kopieren.

---

## 5. Just-in-time-Provisioning (First-Login-Flow)

Keycloak legt föderierte Benutzer **beim ersten Login** automatisch an. Zuständig
ist der Authentication-Flow **`first broker login`** (Realm → Authentication →
First broker login):

```
Review Profile  →  Create User If Unique  →  Confirm Link Existing Account
```

* **`Create User If Unique`** erzeugt den Keycloak-User aus den vom IdP gelieferten
  Claims (username, email, firstName, lastName) und verknüpft ihn per
  `federationLink` mit dem IdP.
* **`Review Profile`** zeigt nur dann ein Formular, wenn Pflichtfelder (email,
  username, firstName, lastName) fehlen — bei vollständigen IdP-Claims wird der
  Schritt automatisch übersprungen.
* Die **Tenant-Gruppe/Rolle** wird dabei NICHT vom Flow, sondern von den
  **IdP-Mappern** (§6) gesetzt — diese laufen beim Broker-Login *und* bei
  periodischen IdP-Syncs.

Zusätzlich existiert der periodische **IdP-Sync** (Realm → Identity providers →
Settings → `Sync mode`):

| Sync Mode | Verhalten |
|---|---|
| `IMPORT` | User werden bei Login angelegt/aktualisiert; kein Löschen, kein periodischer Sync |
| `FORCE` | periodischer Sync zusätzlich: aktualisiert Gruppen/Rollen auch ohne Login |
| `LEGACY` | wie IMPORT (deprecated) |

Für das Grundgerüst genügt `IMPORT` (JIT beim Login). `FORCE` aktivieren, sobald
der Kunde erwartet, dass Rollen-/Gruppenänderungen im IdP auch ohne erneuten Login
durchschlagen sollen.

---

## 6. Rollen- & Gruppen-Mapping (Mapper)

Mapper laufen am **Identity Provider** (bzw. LDAP-Provider). Sie bilden
IdP-Claims/-Gruppen auf Keycloak-Gruppen/-Rollen ab.

| Mapper | Zweck | Beispiel |
|---|---|---|
| **Hardcoded Group** (`oidc-hardcoded-group-mapper`) | alle User dieses IdP → feste Gruppe | Group = `/tenants/TENANT_001` |
| **Hardcoded Role** (`oidc-hardcoded-role-mapper`) | alle User dieses IdP → feste Rolle | Role = `customer-user` |
| **Advanced Claim to Group** | IdP-Gruppen-Claim → Keycloak-Gruppe | Claim `groups`, Wert `tenants/TENANT_001` |
| **Advanced Claim to Role** / **OIDC Role** | IdP-Rollen-Claim → Keycloak-Rolle | Claim `roles`, Wert `customer-admin` |
| **Username/Email importer** (Default) | `sub`/`preferred_username`/`email` → User | automatisch vorhanden |

### 6.1 „Email → Tenant-Gruppe" konkret

Das Grundgerüst demonstriert die pragmatische Variante (siehe §8): Ein **eigener
IdP = ein Tenant**, daher genügt ein **Hardcoded-Group-Mapper** auf
`tenants/<TENANT_ID>`. Die **E-Mail** wird gleichzeitig über den Default-Email-Importer
auf den föderierten User geschrieben (`user.email` = IdP-`email`), sodass der User
im richtigen Tenant *und* mit korrekter E-Mail angelegt wird.

Für **domain-basierte** Zuordnung innerhalb eines einzigen Multi-Tenant-IdPs
(mehrere Kunden-Domains an einem IdP) gibt es zwei saubere Wege — beide **ohne**
die in Keycloak 26 entfernten JavaScript-Mapper:

1. **Advanced Claim to Group** — der IdP liefert einen Gruppen-Claim (z. B. `groups`),
   der bereits die Tenant-Gruppe enthält; Keycloak mappt `Claim-Wert → Gruppe`.
   (Empfohlen: die Domain-Logik gehört in den IdP, nicht in Keycloak.)
2. **Eigener Mapper (SPI)** — ein kleiner Java-Mapper, der `email`-Domain → Gruppe
   auflöst. Nur nötig, wenn der IdP keine Gruppen liefern kann. Für das
   Grundgerüst bewusst out-of-scope.

### 6.2 Rollen-Mapping für Großkunden-Realm

Im föderierten Kunden-Realm (`customer-<KUNDE>`, §2) werden die IdP-Gruppen auf
die Realm-Rollen `customer-admin` / `customer-user` gemappt:

* IdP-Gruppe „Admin" → Realm-Rolle `customer-admin`
* IdP-Gruppe „User"  → Realm-Rolle `customer-user`

via `oidc-role-idp-mapper` / `saml-role-idp-mapper` (Claim `groups` bzw.
SAML-Attribut `http://schemas.microsoft.com/ws/2008/06/identity/claims/groups`).

---

## 7. Security & Operative Hinweise

* **Keine Secrets im Repo.** Client-Secrets, Bind-Credentials, Passwörter und
  Private-Keys gehören NIE nach Git. Sie liegen lokal in `.env` /
  `federation-test-secrets.txt` (chmod 600, gitignored).
* **Scrub vor Export-Commit.** `kc.sh export` leakt Realm-Private-Keys,
  User-Passwort-Hashes **und** IdP-`clientSecret`. Vor jedem Commit:
  `python3 scripts/scrub_realm_export.py <datei.json>`.
* **TLS erzwingen.** LDAP nur über `ldaps://`; SAML/OIDC-Endpoints des Kunden nur
  `https://`. Produktionsbetrieb: `sslRequired=external` + Reverse-Proxy mit TLS.
* **Erst-Login-Verifikation.** Den ersten Broker-Login eines Kunden manuell
  verifizieren (User angelegt, Tenant-Gruppe + Rolle korrekt), bevor der Kunde
  freigeschaltet wird.
* **Idempotenz.** `scripts/setup_federation_test.py` ist idempotent und kann für
  jeden neuen Kunden als Vorlage kopiert werden.

---

## 8. Test-IdP `customer-test` (Demo + Wiederholungsanleitung)

Als Test-IdP wurde ein **zweiter Keycloak-Realm `customer-test`** angelegt, der
einen externen Kunden-IdP simuliert:

| Objekt | Wert |
|---|---|
| Realm (Test-IdP) | `customer-test` („Testkunde GmbH (Test-IdP)") |
| Client (Test-IdP) | `testkunde-idp` (confidential, Auth-Code) |
| Test-User (Test-IdP) | `alice` / `alice@testkunde.example` |
| IdP in smartmetrix | alias `customer-test` (OIDC, JIT `IMPORT`) |
| Mapper | `tenant-group` → Hardcoded Group `/tenants/TENANT_001`; `customer-user-role` → Rolle `customer-user` |
| Test-Client smartmetrix | `smx-federation-test` (public, redirect `http://localhost:9999/callback`, **nur Test**) |

**Login-Test (SP-initiated):**

```bash
python3 scripts/setup_federation_test.py --login
```

Der Test führt einen vollständigen Broker-Login durch (`kc_idp_hint=customer-test`),
meldet `alice` an und verifiziert anschließend über die Admin-API, dass der
föderierte User automatisch angelegt wurde inkl. Gruppe `tenants/TENANT_001` und
Rolle `customer-user`.

**Für einen echten Kunden wiederholen (Checkliste):**

1. **Hybrid-Frage klären:** eigener IdP? → eigener Realm (Vorlage, §2), sonst Gruppe in `smartmetrix`.
2. **IdP-seitig beim Kunden:** OIDC-App-Registration (oder SAML-RP) anlegen,
   Redirect/Callback-URI = `https://<keycloak>/realms/<realm>/broker/<alias>/endpoint`.
3. **Keycloak:** Identity Provider anlegen (§4), Endpoints aus Discovery übernehmen.
4. **Mapper** (§6) für Tenant-Gruppe + Rollen anlegen.
5. **Test-Login** (§8), Erst-Login verifizieren (User + Gruppe + Rolle).
6. **Secrets** in `.env`/gitignored ablegen, Realm-Export scrubben + committen.

---

## 9. Kunden-Realm-Vorlage

`../realm/customer-realm-template.json` ist die Import-Vorlage für einen
föderierten Großkunden-Realm. Enthalten:

* Realm `customer-<KUNDE>` (Platzhalter), `enabled`, `sslRequired=external`
* Standard-**Passwort-Policy** (identisch zu `smartmetrix`)
* Realm-Rollen **`customer-admin`** / **`customer-user`**
* **Platzhalter-IdP** (`identityProviders[0]`, OIDC) + Beispiel-Mapper —
  vor Import ausfüllen oder entfernen

Import (Struktur) analog `../realm/README.md`:

```bash
docker exec -i keycloak /opt/keycloak/bin/kc.sh import --file /opt/keycloak/data/import/customer-realm-template.json
```

> Vorlage **immer erst** anpassen (Realm-Name, IdP-Endpoints, Secrets) und danach
> **scrubben** (Secrets), bevor sie in ein echtes Deployment wandert.
