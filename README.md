# SchoolConnect
A unified interface for accessing and interacting with digital school services.

Einheitliche Go-Schnittstelle zu bayerischen Schulplattformen. Jede Plattform ist ein Plugin. CLI, REST und MCP greifen auf dieselbe Plugin Runtime zu.

## Architektur (Ports & Adapters, Core stdlib)

```text
CLI ─┐
REST ├──→ Runtime (internal/app) ──→ plugins/* (Handler)
MCP ─┘
```

- `internal/domain`: Ports — `Plugin`, `Function`, `Param`, `Result`. Einheitliche Typen, keine Logik.
- `internal/app`: `Runtime` — `Register()`, `Call(plugin, fn, args)`, `CallMCP(toolName, args)`. Einziger Dispatch-Punkt, besitzt Credential-Merge + synthetische `auth`/`logout`.
- `internal/core`: geteilte Infra — `config`, `logging` (slog), `errors` (Codes), `session` (file-backed Credential-Store je Tenant, 0600), `tenant` (Tenant-Normierung + Context), `httpclient`. Keine Plattformlogik.
- `internal/adapters`: `cli`, `rest`, `mcp`. Generisch: rendern alle registrierten Funktionen, enthalten keine Plugin-Details.
- `plugins/<id>`: kapselt vollständig Auth, Sessions (pro Tenant getrennt), API-Zugriff, Datenmodelle, Business-Logik, Mapping auf `domain.Result`.

**Kernregel: Plattformlogik → Plugin. Infra → Core. Adapter nie pro Plugin anfassen.**

Eine `domain.Function` wird automatisch zu allen drei Schnittstellen:

| Definition | CLI | REST | MCP |
|---|---|---|---|
| `<plugin>.<fn>` + `Params` | `tool <plugin> <fn> [--p v]` | `GET\|POST /api/<plugin>/<fn>` | Tool `<plugin>_<fn>` (`-`→`_`), `required` aus `Param.Required` |

MCP-Namen immer exakt über `Runtime.CallMCP()` auflösen (String-Split ist wegen `-`/`_` mehrdeutig).

## Multi-Tenant (mehrere Nutzer/Gruppen auf einem Server)

Jeder Tenant hat **getrennte Credentials** (`credentials.json`: `{"<tenant>": {"<plugin>": {...}}}`) und **getrennte Login-Sessions** (eigener Cookie-Jar/Token pro Tenant im Plugin, max. 32 im Speicher). Der Tenant ist **kein Funktions-Parameter**, sondern reist im Context mit: Adapter → Runtime → Plugin. Datenfunktionen deklarieren weiter keine Credential-Params.

Tenant-Namen: `a-z, 0-9, -, _`, max. 64 Zeichen (lower-case normalisiert). Default-Tenant ist `default` — normale Einzelnutzung läuft ohne jede Angabe wie bisher.

Alt-Format ohne Tenant-Ebene wird einmalig unter `_legacy` migriert (beim ersten Schreibzugriff ins neue Format überführt).

| Schnittstelle | Tenant-Quelle | Verhalten |
|---|---|---|
| CLI | `--tenant <name>` (überall in der Arg-Liste) oder `SC_TENANT`, sonst `default` | `auth/logout/tool` arbeiten je Tenant isoliert |
| REST | Header `X-SC-Tenant`, optional signiert via `X-SC-Tenant-Sig` (HMAC-SHA256 über den Tenant, Hex; nur wenn `SC_TENANT_SHARED_SECRET` gesetzt) | Mit `SC_REQUIRE_TENANT=true` verlangen Login-Plugins einen gültigen Tenant (sonst `401 tenant_required`); öffentliche Plugins (`NeedsAuth==false`), `/healthz` und `/api`-Index bleiben immer frei — kein Plugin-Switch im Adapter |
| MCP | Prozess-weit via `SC_TENANT` (sonst `default`) — ein Prozess = ein Tenant | Tool-Schemas unverändert, kein Tenant-Argument pro Tool |

Sicherheit: Mit `SC_REQUIRE_TENANT=true` schaltet die Runtime in den **sicheren Modus** und ignoriert `EnvCredentials` (`SCHUELERPORTAL_SECRET`, `MEBIS_SECRET`, `BYCS_DRIVE_SECRET`) — sonst würde ein global gesetztes Secret über Tenant-Grenzen leaken. Merge-Reihenfolge sonst wie bisher: Param-Defaults < Store(Tenant) < Env < explizite Parameter.

```bash
# Single-User (wie bisher, Default-Tenant):
/tmp/schoolconnect auth mebis --username <kennung>
/tmp/schoolconnect tool mebis courses

# CLI mit Tenant:
/tmp/schoolconnect --tenant klasse-10b auth mebis --username <kennung>
SC_TENANT=klasse-10b /tmp/schoolconnect tool mebis courses
/tmp/schoolconnect logout mebis --tenant klasse-10b

# REST multi-tenant (Tenant-Pflicht nur für Login-Plugins):
SC_REQUIRE_TENANT=true /tmp/schoolconnect serve
curl -H 'X-SC-Tenant: klasse-10b' localhost:8080/api/mebis/courses
curl localhost:8080/healthz                                        # ohne Tenant ok
curl 'localhost:8080/api/lernplan-bayern/search?schulart=Gymnasium&lehrplankapitel=kap4&fach=Deutsch&jahrgangsstufe=9'  # ohne Tenant ok (öffentlich)

# REST mit HMAC-Signatur (optional, Secret auf dem Server):
SC_REQUIRE_TENANT=true SC_TENANT_SHARED_SECRET=s3cret /tmp/schoolconnect serve
SIG=$(python3 -c "import hmac,hashlib; print(hmac.new(b's3cret', b'klasse-10b', hashlib.sha256).hexdigest())")
curl -H 'X-SC-Tenant: klasse-10b' -H "X-SC-Tenant-Sig: $SIG" localhost:8080/api/mebis/courses

# MCP mit Tenant (ein Prozess = ein Tenant):
SC_TENANT=klasse-10b /tmp/schoolconnect mcp
```

Env-Übersicht: `REST_ADDR` (Default `:8080`), `SCHOOLCONNECT_CONFIG_DIR` (Default `~/.config/schoolconnect`), `LOG_LEVEL`, `SC_TENANT` (CLI/MCP), `SC_REQUIRE_TENANT=true` (REST-Pflicht, Default `false`), `SC_TENANT_SHARED_SECRET` (HMAC, optional), `SC_CORS_ORIGINS` (kommagetrennte Origins für Browser-Frontends, z.B. `http://localhost:5173`; `*` = alle; Default aus). ByCS Messenger zusätzlich: `MATRIX_HOMESERVER` (Default `https://matrix.messenger.bycs.de`), `MAS_BASE_URL` (Default `https://mas.messenger.bycs.de`), `BYCS_MESSENGER_SCOPE` (Default `openid email urn:matrix:client:api:*`; Device-Scope wird automatisch ergänzt, `profile` wird von MAS nicht unterstützt), `BYCS_MESSENGER_PICKLE_SECRET` (stabiler Crypto-Pickle-Key; sonst wird `<config>/bycs-messenger/pickle.key` erzeugt).

## Schnellstart

Voraussetzung: Go ≥ 1.26. Der Core ist stdlib; der ByCS-Messenger nutzt `maunium.net/go/mautrix`, `modernc.org/sqlite` (reines Go) und `github.com/rs/zerolog`. Deshalb **immer mit `-tags goolm` und `CGO_ENABLED=0`** bauen — die libolm-/cgo-Variante wird nicht benötigt.

```bash
go vet -tags goolm ./...
CGO_ENABLED=0 go build -tags goolm -o /tmp/schoolconnect ./cmd/schoolconnect
/tmp/schoolconnect list
```

## Schnittstellen

Alle drei greifen auf dieselbe Runtime zu — eine `domain.Function` ist automatisch überall verfügbar.

```bash
# CLI: alle Funktionen auflisten
/tmp/schoolconnect list

# CLI: Funktion aufrufen
/tmp/schoolconnect tool lernplan-bayern search --schulart Gymnasium --lehrplankapitel kap4 --fach Deutsch --jahrgangsstufe 9

# REST-API starten (:8080, via REST_ADDR änderbar)
#   GET|POST /api/<plugin>/<funktion>?param=...
/tmp/schoolconnect serve

# MCP-Server via stdio (JSON-RPC, für Claude Desktop / MCP-Clients)
/tmp/schoolconnect mcp
```

REST-Beispiel:

```bash
curl 'http://localhost:8080/api/lernplan-bayern/search?schulart=Gymnasium&lehrplankapitel=kap4&fach=Deutsch&jahrgangsstufe=9'
```

MCP-Beispiel (`tools/call`):

```json
{"jsonrpc": "2.0", "id": 2, "method": "tools/call",
 "params": {"name": "lernplan_bayern_search",
  "arguments": {"schulart": "Gymnasium", "lehrplankapitel": "kap4", "fach": "Deutsch", "jahrgangsstufe": "9"}}}
```

## Plugins

| Plugin | ID | Status | Funktionen |
|---|---|---|---|
| Lernplan Bayern (LehrplanPLUS) | `lernplan-bayern` | ✅ live (echter Web-Zugriff) | `search`, `details` |
| Schülerportal | `schuelerportal` | ✅ live (Login: `auth`) | `auth`, `logout`, `profil`, `stundenplan`, `hausaufgaben`, `vertretungsplan`, `unterricht`, `termine`, `news`, `screen-news`, `ausweis`, `nav`, `schule`, `changelog`, `chats`, `chat`, `chat-mitglieder`, `chat-anfrage-ziele`, `hausaufgabe`, `hausaufgaben-archiv` |
| mebis (ByCS-Lernplattform, Moodle) | `mebis` | ✅ live (Login: `auth`) | `auth`, `logout`, `courses`, `abschnitte`, `inhalt`, `fetch` |
| ByCS Drive (Dateicloud, OCIS) | `bycs-drive` | ✅ live (Login: `auth`) | `auth`, `logout`, `spaces`, `list`, `fetch` |
| ByCS Messenger (Matrix) | `bycs-messenger` | ✅ live (Authorization Code + PKCE: `auth-browser`; Device-Code-Fallback: `auth`/`auth-poll`) | `auth-browser`, `auth-browser-complete`, `auth`, `auth-poll`, `status`, `logout`, `folders`, `rooms`, `messages`, `receive`, `send`, `download`, `verify-recovery`, `wortliste` |

## ByCS Messenger (Device-Code + Matrix E2EE)

`bycs-messenger` hat **kein** Passwort-Login. Bevorzugt ist **Authorization Code + PKCE** wie beim offiziellen Client; der Device-Code-Flow bleibt als Fallback für headless/remote. Der Tenant ist Pflicht (REST: `X-SC-Tenant`, z.B. die JWT-`user_id`); ohne Tenant antworten alle Funktionen mit `401 tenant_required`. Tokens, Crypto-DB und die gecachten OAuth-Clients liegen unter `<config>/bycs-messenger/<tenant>/` bzw. `<config>/bycs-messenger/mas-client*.json` (Verzeichnis 0700, Dateien 0600).

```bash
# Bevorzugt, lokal: startet einen Loopback-Listener, öffnet den Browser und
# tauscht den Code automatisch. Danach ist die Session gespeichert.
/tmp/schoolconnect tool bycs-messenger auth-browser --tenant 42 --wait true

# Ohne Listener / auf einem anderen Rechner: URL ausgeben, im Browser öffnen,
# die komplette Redirect-URL (auch wenn die Seite nicht lädt) zurückgeben:
/tmp/schoolconnect tool bycs-messenger auth-browser --tenant 42
/tmp/schoolconnect tool bycs-messenger auth-browser-complete --tenant 42   --redirect_url 'http://127.0.0.1:53682/callback?code=…&state=…'

# Fallback für headless/remote (Device Code):
/tmp/schoolconnect tool bycs-messenger auth --tenant 42
/tmp/schoolconnect tool bycs-messenger auth-poll --tenant 42
# Räume/Verlauf:
/tmp/schoolconnect tool bycs-messenger rooms --tenant 42
/tmp/schoolconnect tool bycs-messenger messages --tenant 42 --room_id '!abc:matrix.messenger.bycs.de' --limit 50
# Einmalig: Secret Storage entsperren – mit der Sicherheits-Passphrase (die Wörter
# aus dem ByCS Messenger) oder dem Recovery-Key. Verifiziert das Gerät und speichert
# den Key-Backup-Schlüssel (verschlüsselt mit dem Pickle-Key) im Crypto-Store:
/tmp/schoolconnect tool bycs-messenger verify-recovery --tenant 42 --key 'wort1 wort2 wort3 wort4'

# Wortliste des 4-Wort-Schlüssels (alle vier Spalten nutzen dieselbe Liste):
# nach Spalte, Wortanfang und/oder Länge filtern, um Tippfehler zu vermeiden.
/tmp/schoolconnect tool bycs-messenger wortliste --tenant 42 --spalte 1 --praefix kaf
```

Ein abgelaufener oder widerrufener Login ist kein manueller Sonderfall: Datenfunktionen starten automatisch einen neuen Device-Login (oder pollen einen laufenden) und geben den Login-Link als `401`-Meldung zurück. Nach der Browser-Bestätigung reicht derselbe Aufruf erneut – der Login wird dabei abgeschlossen. MAS rotiert Refresh-Tokens bei jedem Refresh; wird die Grant-Familie serverseitig widerrufen (z. B. durch Logout, ein anderes Gerät oder eine Richtlinie), ist eine erneute ByCS-SSO-Bestätigung nötig. Ein Passwort wird dafür nie gespeichert.

### Session-Lebensdauer

- **Access-Token:** ~180 s. Das Plugin refresht proaktiv mit 60 s Marge über den zentralen `tokenManager`; mautrix refresht nie selbst.
- **Refresh-Token:** MAS rotiert bei jedem Refresh. Reuse wertet MAS als kompromittierte Session und widerruft die Grant-Familie. Deshalb läuft Refresh nur unter `flock(<tenant>/session.lock)` mit erneutem Lesen von `session.json`.
- **Inaktivität:** MAS beendet offenbar inaktive Sessions. Beobachtet: 36 Minuten Dauerbetrieb mit 17 Rotationen und 0 Fehlern; nach ~34 Minuten Pause (Mac-Sleep) wurde der Refresh mit `invalid_grant` abgelehnt.
- **Auto-Reauth:** Bei `invalid_grant`/`M_UNKNOWN_TOKEN` startet das Plugin automatisch einen neuen Device-Login (oder pollt ihn) und liefert den Link. Nach der Browser-Bestätigung reicht der nächste Datenaufruf.
- **Keepalive:** `status` prüft die Session am Server (`checked: true`, `whoami`) und eignet sich als Keepalive. Ein periodischer `status`-Call (z. B. jede Minute) hält die Session auch bei Inaktivität am Leben.

Anhänge (Dateien, Bilder, Videos, Audio) erscheinen in `messages` unter `file` (`name`, `mimetype`, `size`, `encrypted`). Herunterladen und bei E2EE entschlüsseln (SHA-256 wird geprüft, Dateien werden mit 0600 gespeichert):

```bash
# eine Datei
/tmp/schoolconnect tool bycs-messenger download --tenant 42 --room_id '!abc…' --event_id '$evt…' --ziel ~/Downloads/
# alle Anhänge einer Verlaufsseite
/tmp/schoolconnect tool bycs-messenger messages --tenant 42 --room_id '!abc…' --limit 100 --dateien ~/Downloads/messenger
```

Für REST/MCP liefert `download` mit `base64=true` den Inhalt als `content_base64`, statt auf der Server-Platte zu speichern.

Danach liefert `messages` Klartext auch für den alten Verlauf: Fehlt für ein `m.room.encrypted`-Event der Raumschlüssel lokal, lädt das Plugin genau diese Session aus dem Key-Backup nach (`GET /room_keys/keys/{room}/{session}`), importiert sie und entschlüsselt erneut – wie der offizielle Web-Client. Ein Komplett-Import des Backups ist optional (`--full_import true`). Nicht entschlüsselbare Events tragen `decrypt_error`. Passphrase/Recovery-Key werden nie gespeichert.

### Frontend-API: Ordnerstruktur, Empfangen, Senden

Alle drei Funktionen stehen wie jede Funktion automatisch als REST-Endpunkt (`/api/bycs-messenger/<fn>`, Header `X-SC-Tenant`) und MCP-Tool bereit. Für Browser-Frontends auf einer anderen Origin `SC_CORS_ORIGINS` setzen.

| Funktion | Zweck | Wichtige Parameter | Antwort |
|---|---|---|---|
| `folders` | Ordnerstruktur wie im Messenger: Spaces (Schule → Klasse/Kurs → Räume) als Baum, Räume ohne Space, Direktnachrichten, Favoriten, Niedrige Priorität, Einladungen | – | `{spaces[{id,kind,name,children[…]}], rooms[], direct[], favourites[], low_priority[], invites[]}`; Knoten mit `unread`, `highlights`, `last_activity`, `last_event_id`, `encrypted`, `joined`, `heroes` und `member_names` (Hero-ID → Anzeigename aus `m.room.member`; DMs ohne `m.room.name` erhalten daraus ihren `name`, z. B. „Julian Traetow“) |
| `read` | Raum als gelesen markieren: Read Receipt (`m.read`) und Fully-Read-Marker für das neueste bzw. angegebene Event; senkt `unread`/`highlights` beim nächsten `folders`-Sync | `room_id`, optional `event_id` | `{room_id, event_id, read, fully_read}` |
| `receive` | Long-Poll auf neue Ereignisse (Nachrichten, Bearbeitungen, Reaktionen, Löschungen, Mitgliederwechsel), entschlüsselt | `since` (Cursor), `timeout` (ms, max 55000), `room_id` (optional) | `{next_batch, events[…], limited[{room_id,prev_batch}], invites[], left[]}` |
| `send` | Text (optional `html`, `reply_to`) und/oder Datei senden; in E2EE-Räumen Megolm-verschlüsselt, Datei AES-verschlüsselt | `room_id`, `text`, `html`, `reply_to`, `datei` (Pfad) **oder** `datei_base64` + `dateiname`, `mimetype`, `txn_id` | `{room_id, encrypted, sent[{event_id, kind}]}` |

Events haben in `messages` und `receive` dasselbe Format: `event_id`, `room_id`, `sender`, `timestamp`, `type`, `body`, `msgtype`, `decrypted`, optional `formatted_body`, `reply_to`, `edit_of`, `reaction_to`/`reaction`, `thread_root`, `redacts`, `membership`, `file`, `decrypt_error`.

Typischer Frontend-Ablauf:

```bash
H='-H X-SC-Tenant:42 -H Content-Type:application/json'
curl -s $H localhost:8080/api/bycs-messenger/folders                       # Sidebar
curl -s $H 'localhost:8080/api/bycs-messenger/messages?room_id=!abc…'       # Verlauf öffnen
curl -s $H localhost:8080/api/bycs-messenger/receive                        # → {next_batch:"s1…", initial:true}
curl -s $H 'localhost:8080/api/bycs-messenger/receive?since=s1…'            # wartet ≤25 s → neue events + next_batch; Schleife
curl -s $H -X POST localhost:8080/api/bycs-messenger/send \
  -d '{"room_id":"!abc…","text":"Hallo","txn_id":"ui-123"}'
curl -s $H -X POST localhost:8080/api/bycs-messenger/send \
  -d '{"room_id":"!abc…","datei_base64":"JVBERi0…","dateiname":"Brief.pdf"}'
curl -s $H -X POST localhost:8080/api/bycs-messenger/read \
  -d '{"room_id":"!abc…","event_id":"$evt…"}'                              # als gelesen markieren
```

`read` ohne `event_id` nimmt automatisch das neueste Event des Raums. Danach liefert der nächste `folders`-Sync für diesen Raum `unread`/`highlights` ohne die quittierten Benachrichtigungen.

`next_batch` immer aus der letzten Antwort weiterreichen; pro Tenant sollte nur **eine** `receive`-Schleife laufen (der Server bestätigt mit jedem `since` die zugestellten Raumschlüssel). Bei `limited` lädt das Frontend die Lücke über `messages?from=<prev_batch>`. `txn_id` macht Wiederholungen nach Netzfehlern idempotent. Beim Senden in E2EE-Räumen wird die Megolm-Session automatisch rotiert, wenn jemand den Raum verlassen hat oder ein neues Gerät dazukam.

CLI: `tool bycs-messenger send --tenant 42 --room_id '!abc…' --text 'Hallo' --datei ./Brief.pdf`.

REST identisch: `POST /api/bycs-messenger/auth-browser`, `POST /api/bycs-messenger/auth-browser-complete`, `POST /api/bycs-messenger/auth`, `POST /api/bycs-messenger/auth-poll`, `GET /api/bycs-messenger/rooms`, `GET /api/bycs-messenger/messages?room_id=…` — jeweils mit `X-SC-Tenant`-Header. Der Login fordert `urn:matrix:client:api:*` plus eine pro Login erzeugte `urn:matrix:client:device:<id>` an; ohne diese Scopes liefert MAS keinen als Matrix-Token nutzbaren Access-Token bzw. keine `device_id`.

## Auth (einmal anmelden, überall angemeldet)

Plugins mit Login deklarieren `AuthParams()` (z.B. `schule`/`username`/`password`);
die Runtime generiert daraus automatisch `<plugin>.auth` + `<plugin>.logout` —
identisch in CLI, REST und MCP. Erfolgreiche Logins landen pro Tenant in
`~/.config/schoolconnect/credentials.json` (0600, via `SCHOOLCONNECT_CONFIG_DIR`
umleitbar; Format `{"<tenant>": {"<plugin>": {...}}}`, Alt-Bestände unter
`_legacy`) und werden bei jedem Call automatisch injiziert. Datenfunktionen
brauchen daher keine Credential-Params. Quelle der Credentials, aufsteigend:
Param-Defaults < Store(Tenant) < Env (`SCHUELERPORTAL_SECRET`, `MEBIS_SECRET`,
`BYCS_DRIVE_SECRET` — Format parst das Plugin: `user:pass`,
`host:user:pass` bzw. JSON; entfällt im sicheren Multi-Tenant-Modus,
siehe oben) < explizite Parameter. `auth`-Antworten enthalten pro Tenant
`tenant` plus nur Key-Namen, nie Secret-Werte.

```bash
# Interaktiv (fehlende Pflichtwerte werden abgefragt, Passwort ohne Echo):
/tmp/schoolconnect auth schuelerportal
# oder direkt:
/tmp/schoolconnect auth schuelerportal --schule indomagy --username ich@mail --password geheim
# prüfen (Antwort enthält nur Key-Namen, nie Secret-Werte):
/tmp/schoolconnect tool schuelerportal profil
# abmelden:
/tmp/schoolconnect logout schuelerportal        # = tool schuelerportal logout
```

REST und MCP nutzen denselben Flow ohne Adapter-Sondercode:

```bash
curl -X POST localhost:8080/api/schuelerportal/auth \
  -H 'Content-Type: application/json' \
  -d '{"schule":"indomagy","username":"ich@mail","password":"geheim"}'
curl 'localhost:8080/api/schuelerportal/stundenplan?tag=mo'
```

```json
{"jsonrpc": "2.0", "id": 2, "method": "tools/call",
 "params": {"name": "schuelerportal_auth",
  "arguments": {"schule": "indomagy", "username": "ich@mail", "password": "geheim"}}}
```

### schuelerportal: Schülerportal-Zugriff

Echter Zugriff auf `https://api.schueler.schule-infoportal.de/<schule>/…`
(Laravel-Sanctum-XSRF-Flow, aus HAR-Mitschnitt rekonstruiert). `schule` ist das
Schulkürzel im API-Pfad. Nach `auth` genügen:

```bash
/tmp/schoolconnect tool schuelerportal stundenplan --tag mo
/tmp/schoolconnect tool schuelerportal hausaufgaben
/tmp/schoolconnect tool schuelerportal vertretungsplan --datum 2026-09-15
/tmp/schoolconnect tool schuelerportal unterricht --datum 2026-09-15
/tmp/schoolconnect tool schuelerportal termine --von 2026-09-14 --bis 2026-09-18
/tmp/schoolconnect tool schuelerportal news --limit 5
/tmp/schoolconnect tool schuelerportal chats
```

Lesend, ohne Login: `schule` (Schuldaten; wird auch vor `auth` gebraucht).
Alle Datenfunktionen reichen die Portal-Payloads unverändert durch (keine
Feld-Umbenennung), damit neue Portal-Felder ohne Codeänderung sichtbar sind.

### mebis: ByCS-Lernplattform (Moodle)

Echter Zugriff auf `https://lernplattform.bycs.de` (Keycloak-SSO via
`lernplattform-v2`, danach Moodle-AJAX mit `sesskey`). Nach `auth` genügen:

```bash
/tmp/schoolconnect tool mebis auth --username <kennung>   # Passwort wird abgefragt
/tmp/schoolconnect tool mebis courses --query w-seminar
/tmp/schoolconnect tool mebis abschnitte --course <id>          # Übersicht: Nr, Titel, Modultypen
/tmp/schoolconnect tool mebis inhalt --course <id> --abschnitt "12/1" --typ Datei --query exposé
/tmp/schoolconnect tool mebis fetch --modul 85090819 --ziel ~/Downloads/
```

`inhalt` filtert optional nach Abschnittstitel (`--abschnitt`), Modultyp
(`--typ`, z.B. `Datei`/`resource`/`H5P`/`Forum`) und Modulname (`--query`).
`fetch` lädt Datei-Module (`resource`, auch via `--url`); Verzeichnisse
(`folder`) listen ihre Dateien — dann per `--datei <name>` eine wählen.

```bash
/tmp/schoolconnect tool mebis eintrag --modul 77848858 --text "Meine Notizen ..."
/tmp/schoolconnect tool mebis h5p-abschliessen --modul 77849530
```

`eintrag` schreibt/aktualisiert einen Tagebuch-Eintrag (`mod_journal`, kein
stabiler Webservice — postet wie ein Browser-Submit gegen `edit.php`).
`h5p-abschliessen` sendet für eine H5P.DragQuestion-Zuordnungsaufgabe eine
perfekte Musterlösung an `setFinished` (Abschlussvoraussetzung "Eine
Bewertung erhalten"); andere H5P-Typen werden abgelehnt.

### bycs-drive: ByCS Drive (Dateicloud)

Echter Zugriff auf `https://<host>` (ownCloud OCIS, z.B.
`0978.drive.bycs.de`; Login via Browser-Flow: `authorize` + PKCE →
Identity-Broker → Keycloak-Form auf `auth.bycs.de`). `host` akzeptiert
`0978`, `0978.drive.bycs.de` oder volle URLs (Default: `0978`). Nach `auth`
genügen:

```bash
/tmp/schoolconnect tool bycs-drive auth --username <kennung>   # Passwort wird abgefragt
/tmp/schoolconnect tool bycs-drive spaces                       # persönlich + Projekt-Spaces (mit Quota)
/tmp/schoolconnect tool bycs-drive spaces --query 1k1
/tmp/schoolconnect tool bycs-drive list --space 1k1_wi          # Wurzel: Ordner + Dateien (eine Ebene)
/tmp/schoolconnect tool bycs-drive list --space 1k1_wi --pfad /2.Halbjahr --query pdf
/tmp/schoolconnect tool bycs-drive fetch --space 1k1_wi --pfad /2.Halbjahr/Blatt.pdf --ziel ~/Downloads/
```

`list` nimmt Space-ID *oder* Namen-Teiltreffer (`--space 1k1_wi`), `--pfad`
steigt beliebig tief ab, Ordner stehen vor Dateien. `fetch` speichert mit
Originalnamen (`--ziel` als Datei oder Ordner; fehlende Ordner werden
angelegt).

### lernplan-bayern: LehrplanPLUS-Suche

Echter Zugriff auf `https://www.lehrplanplus.bayern.de` (öffentlich, kein Login). `search` löst Klarnamen oder IDs auf, ruft `GET /suche/kapitel` auf und parst die Trefferliste.

Alle 4 Params sind Pflicht:

```bash
/tmp/schoolconnect tool lernplan-bayern search \
  --schulart Gymnasium --lehrplankapitel kap4 --fach Deutsch --jahrgangsstufe 9
# → {"count": 1, "kap": "kap4", "url": "/fachlehrplan/gymnasium/9/deutsch", ...}
```

| Param | Werte (Name oder ID) |
|---|---|
| `schulart` | `Gymnasium` (24431), `Realschule` (24430), `Grundschule` (24427), `Mittelschule` (24428), `Förderschule` (24429), `Wirtschaftsschule` (24432), `Fachoberschule` (43644), `Berufsoberschule` (43645) |
| `lehrplankapitel` | `kap4` Fachlehrpläne, `kap2` Fachprofile, `kap3` Jahrgangsstufenprofile, `kap0`/`kap1`/`kap2fuez` |
| `fach` | `Deutsch` (23885), `Mathematik` (23880), … (139 Fächer, Name oder ID) |
| `jahrgangsstufe` | `1`–`13` (Name oder ID, z.B. `9`) |

Kapitel-Filterlogik (aus `data-usable` in `/wizard`): `kap4` nutzt alle Filter, `kap2` ignoriert die Jahrgangsstufe, `kap3` ignoriert das Fach.

`details` lädt eine Ergebnis-URL und gibt die Seite strukturiert zurück — Inhaltsverzeichnis plus Abschnitte mit Kompetenzerwartungen:

```bash
/tmp/schoolconnect tool lernplan-bayern details \
  --url /fachlehrplan/gymnasium/9/deutsch --abschnitt "1.1"
# → {title, inhaltsverzeichnis[], abschnitte[{code, titel, uebergeordnet, text, kompetenzen[]}], ...}
```

`--abschnitt` filtert optional nach Code (`1.1`) oder Stichwort (`Sprechen`).

## Neues Plugin / neue Funktion

1. Vorlage kopieren (Referenz: `plugins/lernplan-bayern/plugin.go`; mit Login: `plugins/schuelerportal/plugin.go`).
2. `ID()`, `Name()`, `Description()`, `Functions()`, `Authenticate()` implementieren — mit Login zusätzlich `AuthParams()` + optional `EnvCredentials()` (Format parst das Plugin; Core bleibt generisch).
3. Nur `Params` mit `Name/Description/Required/Default/Aliases/Secret` deklarieren — Adapter generieren sich daraus. Credential-Params gehören nur in `AuthParams()`, nie an Datenfunktionen.
4. Handler gibt plain `any` zurück, Fehler als `error` (Core mappt auf Codes/HTTP-Status).
5. Eine Zeile in `cmd/schoolconnect/main.go`: `rt.Register(<neu>.New(hc))`. Sonst nichts ändern.

Weitere Details für Agenten: siehe `AGENTS.md`.
