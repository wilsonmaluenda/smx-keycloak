# SMX Keycloak (LXC 107 — 192.168.1.205)

Zentrales Keycloak für die SMX-Plattform. Läuft im **Produktionsmodus**
(`command: start`, nicht `start-dev`) mit eigener PostgreSQL-16-Datenbank.

## Komponenten

- `keycloak-pg` — PostgreSQL 16, DB `keycloak`, Daten-Volume `keycloak-pgdata`.
- `keycloak` — `quay.io/keycloak/keycloak:26.8`, Port `8080:8080`.

## Setup

```bash
cd /opt/smx-keycloak
cp .env.example .env      # dann echte Werte setzen (starke Passwörter!)
docker compose up -d
docker logs -f keycloak   # warten bis "Running the server in production mode"
```

## Zugriff

- Admin Console: `http://192.168.1.205:8080/admin` — Bootstrap-Admin: Benutzername
  `admin`, Passwort aus `.env` (`KC_BOOTSTRAP_ADMIN_PASSWORD`), wird nur bei leerer
  DB angelegt.
- Root `/` leitet per `302` auf `/admin/` weiter — die Welcome-Seite wurde in
  Keycloak 26.0 entfernt (kein `200` mehr auf `/`).
- Health-Endpoints (`/health`, `/health/ready`) liegen in Keycloak 26 auf dem
  **Management-Interface** (Port `9000`, standardmäßig NICHT nach außen gemappt).
  Zum Exponieren unter `keycloak.ports` zusätzlich `"9000:9000"` ergänzen.

## Hinweise zu Keycloak 26.8

- Keycloak 26.x nutzt `KC_*`-Env-Vars (die alten `KEYCLOAK_*` sind deprecated).
- Der alte `--proxy=edge`-Parameter wurde in 26.0 **entfernt**. Ersatz:
  `KC_PROXY_HEADERS=xforwarded` (+ `KC_HTTP_ENABLED=true`, da `start`
  HTTP standardmäßig deaktiviert).
- `start` ist Produktionsmodus; `start-dev` nutzt H2 und ist NICHT
  produktivtauglich.

## Secrets

Passwörter liegen ausschließlich in `.env` (gitignored). `.env.example`
enthält nur Platzhalter.
