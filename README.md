# SOURCEKIT — Browser-in-the-Middle PhaaS and the CyberHost/SourceUse Ecosystem

**Threat research snapshot:** 2026-12-24  
**Classification:** TLP:CLEAR  
**Indicators:** all defanged; see [`IOCs.md`](./IOCs.md)  
**Safety note:** This is defensive research. Do not access or scan the described infrastructure.

---

## Executive summary

**SOURCEKIT** is a live Phishing-as-a-Service platform built around a **Browser-in-the-Middle (BitM)** model. Instead of collecting credentials on a static clone, it runs a real Chromium browser session inside a Docker container and streams it to the operator (noVNC) or replays it (rrweb). The victim sees a convincing remote browser; the operator sees and controls the real session, including input, cookies, 2FA codes, downloaded files, and live browser state.

Three customer-facing tiers were observed:

| Tier | Role | Hosting observed |
|---|---|---|
| **Owner Panel** | Manages tenants/customers, orders, subscriptions, Cloudflare token pools, target configs, nginx/SSL, hub bridge | `91.92.40[.]58:10001`, `admin[.]secportal[.]cyou` |
| **Operator Panel** | Per-tenant console: targets, links, BitM containers, live sessions, captured data, SMTP campaigns, fake-update pages, Telegram alerts | `www[.]secportal[.]cyou`, `91.92.40[.]58:10000` |
| **Sales Portal** | Public commercial site: $1,000/month operator license, BTC/LTC payment flow | `91.92.40[.]58:3000` |

SOURCEKIT is integrated with a broader cybercrime hosting/payment platform discovered during analysis: **CyberHost / SourceUse** at `sourceuse[.]site` (`api[.]sourceuse[.]site` → `185.216.68[.]187`). The hub exposes a FastAPI backend with **514 documented paths** and hosts multiple products used in the same criminal supply chain.

The intended victim-facing flow is:

`lure email/link` → `tenant domain` → `Dockerized Chrome (noVNC/rrweb)` → `credential + 2FA + cookie + keylog capture` → `session takeover / post-exploitation`.

---

## Research scope and confidence

This research is **static-first**:

- Unauthenticated `GET` requests only for public web assets and the public OpenAPI description.
- No JavaScript, browser, container, or executable was run during collection.
- No authentication bypass, credential guessing, purchase, or state-changing API was attempted.
- Passive enrichment: DNS/WHOIS/RIPE/Team Cymru, TLS certificate inspection, Certificate Transparency (crt.sh), public repository inspection.

**What was obtained:** complete SOURCEKIT owner/operator/sales front-end bundles (HTML, JS, CSS, images), the public CyberHost OpenAPI specification, and the CyberHost public frontend chunks.

**What was not obtained:** server backend source, Docker images (`evilnovnc`, `evilnginx`), the 29 fake-update template files, the Source B2B Sender extension ZIP, `source-bait-killer.exe`, the SourceUse panel, or any victim/session records. These remain behind authentication, subscription, or license gates.

**Confidence:** high for front-end architecture, exposed endpoints, data models, and advertised capabilities; moderate for server-side runtime behavior inferred from client/API contracts; unverified for victim statistics and backend enforcement.

---

## Infrastructure overview

### Core SOURCEKIT infrastructure

| Component | Indicator | Notes |
|---|---|---|
| Owner Panel | `hxxp://91.92.40[.]58:10001/` / `hxxps://admin[.]secportal[.]cyou/` | Same 40,730-byte app, `SOURCEKIT // Owner Panel` |
| Operator Panel | `hxxps://www[.]secportal[.]cyou/` / `hxxp://91.92.40[.]58:10000/` | Same 141,882-byte app, `SOURCEKIT Panel` |
| Sales Portal | `hxxp://91.92.40[.]58:3000/` | `SOURCEKIT // SYSTEM ACCESS`, $1,000/month tier |
| Associated domain | `secportal[.]cyou` (wildcard TLS) | Apex, `admin`, `www` |
| Dead/historical domains | `sourcekit[.]su`, `panel[.]sourcekit[.]su`, `sourcekit[.]systems` | NXDOMAIN at collection time |
| Hub bridge | `hxxps://api[.]sourceuse[.]site` | CyberHost API; owner panel stores hub URL + shared provision key |
| Test-mode lead | `130.12.180[.]148`, `130.12.180[.]100` | AS197769 (VPS Dedicated LLC); shown as isolated test server / origin IP examples |
| Historical fallback IP | `213.177.179[.]183` | Hardcoded fallback in owner TOTP setup; may be stale |
| SourceUse panel lead | `hxxp://91.92.40[.]28:7777` | Example panel URL in hub admin UI; timed out from collection host |

**IP/ASN notes:**

- Primary SOURCEKIT host `91.92.40[.]58` is in `91.92.40[.]0/24`, announced by **AS197170** (`TECHTIES-AS`, TechTies Inc., SC) and also by **AS209630** (`KREDIT-AS`, LLC VASH KREDIT BANK, UA). The original intel listed Sweden; RIPE/Team Cymru show Seychelles (SC) for the organisation and NL for the inetnum.
- CyberHost hub `185.216.68[.]187` is in **AS200019** (AlexHost S.R.L., MD), PTR `187.68.216.185.ro.ovo.sc`.
- `130.12.180[.]0/24` belongs to **AS197769** (`VPSDEDICATED-AS`, VPS Dedicated LLC, US). `130.12.180[.]100` has PTR `mail[.]groupcoperniicus[.]com`.

### Architecture

```text
                    ┌─────────────────────────────────────────────┐
  Sales portal      │ Owner Panel                                 │
  :3000  ─────────► │ admin[.]secportal[.]cyou / 91.92.40[.]58:10001 │
  $1,000/mo BTC/LTC │ tenants · orders · CF tokens · target config│
                    └───────────────┬─────────────────────────────┘
                                    │ HOSTING_HUB_BRIDGE
                                    │ x-provision-key (shared secret)
                                    ▼
                    ┌─────────────────────────────────────────────┐
                    │ CyberHost / SourceUse hub                   │
                    │ hxxps://api[.]sourceuse[.]site → 185.216.68[.]187 │
                    │ domains · cPanel/WHM · Cloudflare · payments│
                    │ /api/admin/sk/{ping,lookup,extend,          │
                    │                 swap-domain,notify}         │
                    └───────────────┬─────────────────────────────┘
                                    │ provisions domains, DNS, CF, SSL
                                    ▼
                    ┌─────────────────────────────────────────────┐
  Operator Panel ──►│ SourceKit tenant                            │
  www[.]secportal[.]cyou│ POST /api/platform/start { target_url }     │
                    │ Docker images: evilnovnc + evilnginx        │
                    └───────────────┬─────────────────────────────┘
                                    │ one container per victim session
                                    ▼
   Victim ──► https://<tenant-domain>/... ──► nginx ──► containerized Chrome
                                                        │ noVNC or rrweb stream
                                                        │ captures: credentials,
                                                        │ 2FA, cookies, keylogs,
                                                        │ downloads, screenshots
                                                        ▼
                    Operator console ◄── /api/sessions, /api/captured
                    commands: redirect · fake_notification · alert ·
                              confirm · execute(JS) · inject(HTML) · broadcast
```

### Extended product suite (CyberHost / SourceUse)

The hub front-end exposes a set of criminal products beyond SOURCEKIT:

| Product | Function | Notable detail |
|---|---|---|
| **SourceUse** | Remote access / control-panel plans | "Run ScreenConnect or any file that needs admin (UAC) on your victims"; API returns account username/password and a one-click SSO URL |
| **Source B2B Sender** | Chrome/Edge browser extension | Sends personalized emails inside an already-authenticated webmail tab (Gmail, Outlook, Yahoo, AOL), no SMTP/app password; single-device lease; $99/30 days |
| **Bait-Killer** | Windows tool for attackers' ScreenConnect VPS | `source-bait-killer.exe`; one-time license, offline activation |
| **SourceKrait** | Cookie/prelander pages | "prelander + mirror sign-in on your own domain · captures to your telegram"; payload URL, cookie domain, letter templates |
| **Store** | Marketplace of phishing pages | Per-buyer unique variant generation, embedded config tokens, page fingerprinting, cPanel auto-deploy, payload-file bundling |
| **Pages** | Phishing page hosting | 30-day free trial including first domain; project/ZIP uploads and deployment |
| **Redirect** | Clean redirect-link hosting | Integrates 12 providers: Cloudflare Pages/Workers, Netlify, Firebase Hosting, GCS, AWS S3, Surge.sh, Render, Fly.io, Bunny.net, Azure Static Web Apps, GitLab Pages |
| **Hosting** | cPanel/WHM + planned DirectAdmin | Domains, Cloudflare accounts, origin IP pools, SSL, registrars (Kehr, NameSilo, NiceNIC) |

### Anti-detection and resilience features

- **"Cloak Fortress"** — Cloudflare Origin CA certificates (15-year) deliberately used instead of Let's Encrypt to avoid public **Certificate Transparency** leakage; admin verification compares crt.sh results against installed certs.
- **Origin firewall** — `backend/deploy/cloak_firewall.sh` installs `ipset`/`iptables` rules restricting origin ports `:80/:443` to Cloudflare edge ranges. Public origin IPs are kept as a bypass for domains detached from Cloudflare.
- **Cloudflare fleet** — roughly 15–20 Cloudflare accounts, per-account origin IPs, token rotation, bulk domain evacuation, retire/unretire/flag workflows, weekly checks for warning pages and errors 1014/1020.
- **Geo-cloaking** — per-cPanel `target_countries` ISO list controls which countries can see a page.
- **Bot filtering** — operator-configurable user-agent blacklist/whitelist, DDoS protection, "hide connection check" (skips the target's bot-check page), fake slider/wave CAPTCHA styles.
- **Page varianting** — store pages are generated per buyer with hidden tokens and fingerprinting.
- **Dynamic domain rotation** — owner-panel Cloudflare token pool, tenant `replace-domain`, and hub `swap-domain` that returns a new Cloudflare token and points DNS at the panel.

---

## Attack chain (end-to-end)

### 1. Access and payment

- Customer chooses the **$1,000/month** operator tier on the sales portal.
- Payment is via self-hosted **BTCPay Server** (BTC/LTC) or a manual BTC/LTC wallet modal; the API creates invoices and polls payment status.
- Owner approves the order; the owner panel creates the tenant account and generates a TOTP enrollment.

### 2. Tenant, domain, and infrastructure provisioning

- Owner panel manages:
  - customer account, package tier, subscription expiry;
  - assigned IP address(es);
  - **Cloudflare API token pool** — one token is consumed per purchase;
  - nginx config, SSL certificate (Let's Encrypt/certbot);
  - target configs (arbitrary `targetUrl`).
- The **CyberHost bridge** (`/api/bridge`, `x-provision-key`) keeps the hub tenant and the SOURCEKIT tenant in sync and supports `swap-domain` to allocate a fresh domain plus Cloudflare token.
- The hub provisions cPanel hosting, domains through registrars, DNS, and Cloudflare.

### 3. Target selection and phishing link generation

- Operator selects a predefined provider or custom target:
  - Gmail, Outlook, Yahoo, AOL login URLs are hardcoded in the operator bundle;
  - custom target configs can point at any site.
- Link generation chooses a tenant domain and subdomain (`random` or custom word) and returns the phishing URL.
- The **URL masker** builds a credibility-enhancing URL using the userinfo trick `https://<fake-domain>@<real-domain>/...`, with brand-specific fake domains (Google, Microsoft, Facebook, Apple, Amazon, Netflix, PayPal, etc.) and optional shorteners.

### 4. Lure delivery

Two delivery paths are built into the operator panel:

- **Integrated SMTP campaigns** — per-tenant SMTP host/port/user/password, sender name, rate limit, manual/CSV recipient lists, subject + HTML body, campaign tracking and logs.
- **Fake software-update pages** — 29 template slots (icon map covers Windows, Chrome, Firefox, Edge, Apple, Flash, Adobe, Java, VPN, Android, WhatsApp, Steam, Discord, Spotify, Netflix, Zoom, Telegram, Coinbase, MetaMask, Binance, PayPal, Amazon, Facebook, Instagram, Twitter, TikTok). Each campaign specifies:
  - `payloadUrl` — direct download for `.exe`, `.apk`, `.dmg`;
  - `redirectUrl` — legitimate site after download starts;
  - `deviceFilter` — windows / mac / android / ios gate;
  - `fallbackUrl` — non-matching devices sent to a cookie prelander.

### 5. Victim lands in a BitM session

- Victim opens the tenant link.
- The platform starts/uses containers from images **`evilnovnc`** and **`evilnginx`**.
- A real Chromium browser renders the target site inside a Docker container.
- The operator watches through:
  - **noVNC** at `/<sessionId>/vnc_lite.html?view=1`; or
  - an **rrweb** transport at `/<sessionId>/`.
- Nothing needs to be recreated statically: the victim sees the real live site and its real bot-check/loading behavior (which can be hidden by the "hide connection check" option).

### 6. Harvesting

While the victim interacts with the real browser, the platform records and exposes:

- Username and password
- 2FA/TOTP codes and extra tokens
- Cookies (bulk download and per-session)
- Keystrokes/keylogs, including typing pauses (`[PAUSE:x]`) and auto-detected phone/password fields
- Screenshots
- Downloaded victim files (list and download endpoints)
- Session metadata: IP, city/country, timezone, language, device type, screen resolution, activity status, duration

Captured records expose status fields such as `has_credentials`, `has_cookies`, `has_keylogs`, `is_duplicate`, and `result` (`successful`/`valid`/`invalid`).

### 7. Operator interaction and session takeover

The operator can send per-session commands:

| Command | Data | Effect |
|---|---|---|
| `redirect` | `{url, delay}` | Navigate victim browser |
| `fake_notification` | `{app, title, body, onclick_url, timeout}` | Spoof desktop/browser notification with click-through |
| `alert` | `{message}` | Show alert |
| `confirm` | `{message, yes_url, no_url}` | Show confirm dialog and route answer |
| `execute` | `{code}` | **Run arbitrary JavaScript in the victim's browser** |
| `inject` | `{html}` | **Inject arbitrary HTML into the page** |

Broadcast variants can push redirects/notifications to all active sessions.

`POST /api/sessions/{id}/open-account` reopens a victim session using stolen cookies, and the session can be resumed via `rrweb`.

### 8. Secondary payload / credential abuse

- Fake-update pages deliver operator-supplied payloads (`.exe`, `.apk`, `.dmg`) to selected OS families.
- `SourceKrait` pages can deliver a `payload_url` to PC visitors while collecting cookies/credentials and sending Telegram notifications.
- `SourceUse` is advertised for running ScreenConnect or any admin/UAC payload on victims.
- For webmail targets, stolen credentials and cookies allow direct account takeover, bypassing password/MFA prompts via live cookies.

### 9. Retaliation resistance, rotation, and operations

- Cloudflare token pool, domain replacement, hub `swap-domain`, nginx re-deploy, and SSL regeneration.
- "Cloak Fortress" origin hiding, geo-cloaking, UA filtering, CAPTCHA, DDoS protection.
- Telegram alerts (built-in bot or operator's own bot token) and Telegram OTP login for the panel; one-click SSO between owner and operator.
- Dead-drop/broadcast Telegram messaging by the hub admin to user segments.
- Synthetic-stat generator code exists in the operator bundle (base 847,293 infections with seeded growth, fake live target feed, fake online counter); it is currently unreferenced in the active init path, but documents the capability.

---

## Technical evidence highlights

### Operator API surface

```text
POST /api/platform/build
POST /api/platform/start            { target_url }
POST /api/platform/stop
GET  /api/platform/status
GET  /api/platform/containers
GET/POST/DELETE /api/sessions...
POST /api/sessions/{id}/command
POST /api/sessions/command/broadcast
POST /api/sessions/{id}/open-account
GET  /api/sessions/{id}/data/credentials
GET  /api/sessions/{id}/data/cookies
GET  /api/sessions/{id}/data/keylogs
GET  /api/sessions/{id}/data/downloads
GET  /api/sessions/{id}/data/screenshot
GET  /api/captured
GET/PUT /api/email/config
POST /api/email/send-campaign
GET  /api/fakeupdate/templates
POST /api/fakeupdate/generate
POST /api/mask-url
GET/PUT /api/telegram/settings
GET  /api/customer/domains
POST /api/customer/links
```

### Owner API surface

```text
POST /api/login
GET/POST /api/customers
POST /api/customers/{id}/deploy-nginx
POST /api/customers/{id}/generate-ssl
POST /api/customers/{id}/replace-domain
POST /api/customers/{id}/reset-totp
GET/POST /api/cf-pool, /api/cf-pool/add
GET /api/orders, /api/orders/stats
POST /api/orders/{id}/verify|approve|reject
GET/POST /api/bridge, /api/bridge/test
GET/POST /api/configs
```

### SOURCEKIT bridge endpoints (CyberHost side)

```text
GET  /api/admin/sk/ping
GET  /api/admin/sk/lookup?username=
POST /api/admin/sk/extend
POST /api/admin/sk/swap-domain
POST /api/admin/sk/notify
```

Header: `x-provision-key`.  
Descriptions: extension sync, domain swap with origin IP, notification delivery.

### Fake-update workflow

- Templates are previewed at `/modules/fakeupdate/{templateId}.html?cid=preview`.
- Generated links use `https://<sub>.<tenant-domain>/modules/fakeupdate/...`.
- Device gating sends non-matching OS visitors to an attacker-chosen prelander before the page loads.
- Campaign stats expose `pageViews`, `downloadClicks`, `downloadCompletes`, `filteredOut`, `fallbackUrl`.

---

## Detection and hunting

Full indicators are in [`IOCs.md`](./IOCs.md). Key hunting ideas:

### Network / HTTP

- Domains: `secportal[.]cyou`, `sourceuse[.]site`, and subdomains `admin`, `www`, `api`.
- Historical: `sourcekit[.]systems`, `sourcekit[.]su`, `panel[.]sourcekit[.]su`.
- Paths:
  - `/api/fakeupdate/`, `/modules/fakeupdate/`
  - `/api/sessions/`, `/api/captured/`
  - `/vnc_lite.html`, per-session `/<id>/`
  - `/api/platform/`, `/api/cf-pool`, `/api/bridge`
  - `/api/admin/sk/`, `/api/krait/`, `/api/ext/`, `/api/baitkiller/`
- TLS: Let's Encrypt wildcard for `secportal[.]cyou`; CN `api[.]sourceuse[.]site`.

### Page/asset signatures

- `SOURCEKIT // Owner Panel`
- `SOURCEKIT // SYSTEM ACCESS`
- `SOURCEKIT Panel`
- `SOURCEKIT CREDENTIAL_HARVESTER`
- `evilnovnc`, `evilnginx`
- `HOSTING_HUB_BRIDGE`
- `Source B2B Sender`, `SourceKrait`, `SourceUse`, `source-bait-killer`

### Behavioral / endpoint signs

- Chromium/Xvfb/noVNC/websockify chains launched inside short-lived Docker containers.
- Reverse proxy hosts fronting containers with routes like `/<uuid>/vnc_lite.html`.
- Outbound Telegram Bot API traffic from panel hosts, plus alert bots.
- Newly registered `.cyou` domains, Cloudflare-only origins, wildcard Cloudflare Origin CA certs and absent CT logs (origin-cloak pattern).
- SMTP fan-out with rotating subjects/bodies from webmail sessions (Source B2B Sender signature).
- CRLF/HTML-encoded phishing lures leading to `/modules/fakeupdate/…` with `.exe`/`.apk`/`.dmg` downloads.

### YARA

A YARA rule set (`sourcekit_and_hub.yar`) is part of the larger analysis bundle. It matches SOURCEKIT-specific strings plus `evilnovnc`/`evilnginx` to avoid false positives with Apple's Swift SourceKit.

---

## MITRE ATT&CK mapping (indicative)

| Technique | Relevance |
|---|---|
| T1566 / T1566.002 — Phishing / Spearphishing Link | SMTP campaigns, fake-update lures, tenant links |
| T1185 — Browser Session Hijacking | Browser-in-the-middle session control; `open-account` cookie reuse |
| T1539 — Steal Web Session Cookie | Cookie capture and download endpoints |
| T1056.001 — Input Capture: Keylogging | Keylog capture and typing-pause tracking |
| T1550 — Use Alternate Authentication Material | Session cookie reuse to bypass MFA |
| T1071 — Application Layer Protocol | Telegram Bot API notifications, HTTP APIs |
| T1102 — Web Service | Telegram, Cloudflare, Streamable, redirect hosts |
| T1583 — Acquire Infrastructure | Domains, Cloudflare token pool, cPanel hosting |
| T1090 — Proxy | BitM containerized browser as a proxy for victim traffic |
| T1567 — Exfiltration Over Web Service | Captured credentials/cookies/files delivered through panel APIs and Telegram |

---

## Defensive guidance

- Block the high-confidence domains/IPs in [`IOCs.md`](./IOCs.md) at DNS, proxy, and mail gateways; historical/NXDOMAIN domains are still useful for retro-hunting.
- Monitor for the listed HTTP paths and page titles; alert on `/modules/fakeupdate/` and per-session `/vnc_lite.html` patterns.
- Enforce **phishing-resistant MFA** (passkeys/FIDO2) and conditional access; BitM defeats OTP by relaying the real session.
- Protect/limit browser session cookies (bind to device/IP where possible, short lifetimes); revoke sessions on suspected compromise.
- Inspect Cloudflare/CT visibility: absence of CT entries with Cloudflare Origin CA is a potential origin-cloaking signal.
- Block or inspect uploads/downloads from newly registered domains and fake-update patterns (`.exe`, `.apk`, `.dmg` lures).
- If account compromise is suspected: revoke active sessions and refresh tokens, reset passwords, review MFA methods, mailbox forwarding rules, OAuth consents, and recent downloads.
- Share IOCs with hosting providers, Cloudflare abuse, registrars, and CERTs for takedown.

---

## What remains unverified

- Server-side source code, backend runtime behavior, and database contents were not observed.
- The actual number and contents of fake-update templates: UI says **29**; 28 icon keys are present in the client.
- Whether the `evilnovnc` image is a direct build of the public EvilnoVNC project or a custom fork; the naming and capabilities match strongly.
- The synthetic-stat generator functions in the operator bundle are currently **unreferenced**; do not treat them as proof that live statistics are fake. The sales site's "99.7% success", "500+ operators", "2M+ credentials", "0 detection" claims are unsubstantiated marketing.
- Individual/operator attribution beyond hosting, ASN, domains, and handles.

---

## Related files

- [`IOCs.md`](./IOCs.md) — sanitized, defanged indicators and hashes.
