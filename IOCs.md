# SOURCEKIT & CyberHost/SourceUse — Sanitized IOCs

**Snapshot date:** 2026-12-24 UTC  
**Classification:** TLP:CLEAR  
**Defang convention:** `[.]` replaces dots in domains/IPs; `hxxp`/`hxxps` replace `http`/`https`; Telegram handles are written without clickable links.  
**Safety:** This file is for defensive hunting/blocking. Do not access, scan, or interact with any of the actor-controlled infrastructure listed here.

---

## 1. Confidence and status key

| Status | Meaning |
|---|---|
| **Live** | Responded during collection (2026-12-23/24 UTC) |
| **NXDOMAIN** | Did not resolve during collection; keep for historical hunting |
| **Timeout** | No response from collection host |
| **Passive only** | Identified from passive DNS/WHOIS or UI references; not contacted |

All indicators were collected through unauthenticated GET requests, public datasets, or passive DNS/WHOIS. No authentication was attempted.

---

## 2. Actor-controlled domains

| Domain | Role | Status | Confidence |
|---|---|---|---|
| `secportal[.]cyou` | SOURCEKIT apex domain; A record to `91.92.40[.]58`; wildcard TLS | Live | High |
| `admin[.]secportal[.]cyou` | SOURCEKIT Owner Panel | Live | High |
| `www[.]secportal[.]cyou` | SOURCEKIT Operator Panel | Live | High |
| `sourceuse[.]site` | CyberHost/SourceUse hub site (Cloudflare-fronted) | Live | High |
| `www[.]sourceuse[.]site` | Same hub content | Live | High |
| `api[.]sourceuse[.]site` | CyberHost FastAPI; public OpenAPI; resolves to `185.216.68[.]187` | Live | High |
| `sourcekit[.]su` | Associated domain from original reporting | NXDOMAIN | High (historical) |
| `panel[.]sourcekit[.]su` | Panel URL referenced inside SOURCEKIT owner JS/HTML | NXDOMAIN | High (historical) |
| `sourcekit[.]systems` | Sales/marketing domain linked from sales page footer | NXDOMAIN | High (historical) |

---

## 3. IP addresses

| IP | Role | ASN / Organisation | Status | Confidence |
|---|---|---|---|---|
| `91.92.40[.]58` | SOURCEKIT Owner Panel (port 10001), Operator backend (port 10000), Sales portal (port 3000); nginx vhosts 80/443 | AS197170 `TECHTIES-AS` — TechTies Inc., SC; prefix also originated by AS209630 (Kredit Bank, UA) | Live | High |
| `185.216.68[.]187` | CyberHost/SourceUse hub API (`api[.]sourceuse[.]site`) | AS200019 AlexHost S.R.L., MD / OvO Systems Ltd (SC) | Live | High |
| `91.92.40[.]28` | SourceUse panel example URL (`hxxp://91.92.40[.]28:7777`) in CyberHost admin UI | AS197170 | Timeout | Medium |
| `213.177.179[.]183` | Hardcoded fallback IP in SOURCEKIT owner TOTP setup helper | AS208137 FPS12 / Feo Prest SRL, RO | Passive only; may be stale | Medium |
| `130.12.180[.]148` | CyberHost "isolated test server" (Apache, NO LiteSpeed); WHM/SSH host example | AS197769 `VPSDEDICATED-AS` — VPS Dedicated LLC, US | Passive only | Medium (possible test infrastructure) |
| `130.12.180[.]100` | Example public origin IP in CyberHost admin IP pool; PTR `mail[.]groupcoperniicus[.]com` | AS197769 `VPSDEDICATED-AS` — VPS Dedicated LLC, US | Passive only | Medium (possible test infrastructure) |

### ASN / network context

| ASN | Name | Country | Notes |
|---|---|---|---|
| AS197170 | TECHTIES-AS — TechTies Inc. | SC | Originates `91.92.40[.]0/24`; RIPE org country Seychelles, inetnum country NL, abuse `abuse@tech-ties[.]net` |
| AS209630 | KREDIT-AS — LLC VASH KREDIT BANK | UA | Secondary origin for `91.92.40[.]0/24` |
| AS200019 | AlexHost — ALEXHOST S.R.L. | MD | Hosts `185.216.68[.]187` (contextual hosting provider) |
| AS208137 | FPS12 — Feo Prest SRL | RO | Hosts `213.177.179[.]183` (contextual hosting provider) |
| AS197769 | VPSDEDICATED-AS — VPS Dedicated LLC | US | Hosts `130.12.180[.]0/24` (possible test-mode infrastructure) |

> Note: `AS200019`, `AS208137`, and `AS197769` are hosting providers. Avoid blanket ASN blocks; use IP/domain indicators with context.

---

## 4. URLs / endpoints (defanged)

### SOURCEKIT panels and assets

```text
hxxp://91.92.40[.]58:10001/
hxxp://91.92.40[.]58:10001/app.js?v=14
hxxp://91.92.40[.]58:10001/styles.css?v=13
hxxps://admin[.]secportal[.]cyou/
hxxps://www[.]secportal[.]cyou/
hxxps://www[.]secportal[.]cyou/app.js?v=29
hxxps://www[.]secportal[.]cyou/styles.css?v=27
hxxps://secportal[.]cyou/
hxxp://91.92.40[.]58:10000/
hxxp://91.92.40[.]58:10000/app.js
hxxp://91.92.40[.]58:3000/
```

### Sales portal payment endpoints (not called during collection)

```text
hxxp://91.92.40[.]58:3000/api/payment/create-invoice
hxxp://91.92.40[.]58:3000/api/payment/status/{orderId}
```

### CyberHost / SourceUse hub

```text
hxxps://api[.]sourceuse[.]site/openapi.json
hxxps://api[.]sourceuse[.]site/docs
hxxps://api[.]sourceuse[.]site/redoc
hxxps://api[.]sourceuse[.]site/api/health
hxxps://api[.]sourceuse[.]site/api/catalog/plans
hxxps://api[.]sourceuse[.]site/api/catalog/tlds
hxxps://api[.]sourceuse[.]site/api/ext/packs
hxxps://sourceuse[.]site/
hxxps://www[.]sourceuse[.]site/
hxxps://sourceuse[.]site/app
hxxps://sourceuse[.]site/app/buy
hxxps://sourceuse[.]site/store
hxxp://91.92.40[.]28:7777
```

### Defunct / historical URLs

```text
hxxps://panel[.]sourcekit[.]su
hxxps://sourcekit[.]systems
```

---

## 5. HTTP paths of interest

Use these for proxy/WAF/NDR hunting. They are not unique to SOURCEKIT alone (some are generic API names), so correlate with the domains/IPs above.

### SOURCEKIT Owner Panel

```text
/api/auth/status
/api/login
/api/logout
/api/stats
/api/customers
/api/customers/{id}
/api/customers/{id}/assign
/api/customers/{id}/reset-totp
/api/customers/{id}/deploy-nginx
/api/customers/{id}/generate-ssl
/api/customers/{id}/cf-token/replace
/api/customers/{id}/extend
/api/customers/{id}/replace-domain
/api/customers/{id}/enable-fake-updates
/api/customers/{id}/disable-fake-updates
/api/customers/extend-all
/api/enable-fake-updates-all
/api/cf-pool
/api/cf-pool/add
/api/orders
/api/orders/stats
/api/orders/{id}/verify
/api/orders/{id}/approve
/api/orders/{id}/reject
/api/configs
/api/configs/{id}
/api/requests
/api/requests/{id}
/api/available-ips
/api/nginx-configs
/api/bridge
/api/bridge/test
/api/support
/api/support/reply
/api/support/close
```

### SOURCEKIT Operator Panel

```text
/api/platform/status
/api/platform/build
/api/platform/start
/api/platform/stop
/api/platform/containers
/api/sessions
/api/sessions/{id}
/api/sessions/{id}/open-account
/api/sessions/{id}/command
/api/sessions/command/broadcast
/api/sessions/{id}/data/credentials
/api/sessions/{id}/data/cookies
/api/sessions/{id}/data/keylogs
/api/sessions/{id}/data/downloads
/api/sessions/{id}/data/screenshot
/api/sessions/{id}/download/{filename}
/api/sessions/kill-container/{id}
/api/sessions/force-kill-all
/api/captured
/api/captured/{sessionId}
/api/captured/{sessionId}/cookies
/api/email/config
/api/email/test-smtp
/api/email/parse-csv
/api/email/send-campaign
/api/email/stop-campaign
/api/email/campaign-status
/api/email/logs
/api/fakeupdate/templates
/api/fakeupdate/generate
/api/fakeupdate/campaigns
/api/fakeupdate/stats/{campaignId}
/api/mask-url
/api/telegram/settings
/api/telegram/test
/api/customer/links
/api/customer/domains
/api/customer/cf-token
/api/customer/requests
/api/customer/support
/api/customer/captcha
/api/customer/security
/api/proxy/status
/api/proxy/test
/api/proxy/toggle
/api/auth/telegram/request
/api/auth/telegram/verify
/api/sso/login
/ws  →  /api/ws (WebSocket)
```

### Victim-facing paths

```text
/{sessionId}/
/{sessionId}/vnc_lite.html?view=1
/modules/fakeupdate/{templateId}.html?cid=preview
/modules/fakeupdate/...
```

### CyberHost hub — SOURCEKIT bridge + high-value paths

```text
/api/admin/sk/ping
/api/admin/sk/lookup?username=
/api/admin/sk/extend
/api/admin/sk/swap-domain
/api/admin/sk/notify
/api/admin/krait/buyers
/api/admin/krait/settings
/api/admin/krait/cf-tokens
/api/admin/sourceuse/settings
/api/ext/download?t=<jwt>
/api/ext/packs
/api/ext/assets
/api/baitkiller/download?t=<jwt>
/api/baitkiller/purchase
/api/krait/templates
/api/krait/page/{product_id}
/api/store/products
/api/store/download/{purchase_id}
/api/store/wizard/{product_id}
/api/link/mine
/api/link/templates
/api/public/pages/license/{license_key}
/api/public/link/r/{public_id}
/api/auth/request-otp
/api/auth/verify-otp
/api/domain-registration/available-zones        # undocumented in public OpenAPI
/api/admin/test-mode                            # undocumented root path
```

---

## 6. Telegram / contact handles

| Handle | Link (defanged) | Role | Confidence |
|---|---|---|---|
| `@sourcekit` | `t[.]me/sourcekit` | Order/payment reference contact in owner panel | High |
| `@sourcekit01` | `t[.]me/sourcekit01` | Support contact on sales page and in owner TOTP setup | High |
| `@SourcekitAlertsBot` | `t[.]me/SourcekitAlertsBot` | Built-in SOURCEKIT operator alert bot | Medium |
| `@sourcetools_bot` | `t[.]me/sourcetools_bot` | CyberHost/SourceUse Telegram login OTP bot | High |
| `@redirectmiddle` | `t[.]me/redirectmiddle` | Bait-Killer support; default SourceKrait Telegram signature | High |

Not malicious IOCs: `@BotFather`, `@Lovable` (legitimate/platform handles referenced in UI).

---

## 7. Server-side component / file names

| Name | Type | Notes | Obtained |
|---|---|---|---|
| `evilnovnc` | Docker image | BitM/noVNC browser session engine | No |
| `evilnginx` | Docker image | Per-tenant nginx ingress/routing | No |
| `source-bait-killer.exe` / `source-bait-killer.zip` | Windows binary/ZIP | "SOURCE Bait-Killer" for ScreenConnect VPS; JWT-gated | No |
| `Source B2B Sender` | Chrome/Edge extension ZIP | Bulk webmail sender; JWT + subscription gated | No |
| `SourceKrait` | Web page product / API | Cookie/lure/payload pages with Telegram exfil | No |
| `SourceUse` | Remote-access service | ScreenConnect / UAC delivery to victims | No |
| `cloak_firewall.sh` | Deployment script | `backend/deploy/cloak_firewall.sh`; ipset/iptables origin cloak | No |

---

## 8. Public tutorial media IDs (contextual, not malicious)

Referenced by the CyberHost frontend (hosted on Streamable):

```text
hxxps://streamable[.]com/e/zprtwe    # Bait-Killer setup walkthrough
hxxps://streamable[.]com/e/7t0swi    # Redirect product intro
hxxps://streamable[.]com/e/aq4rh8    # Store tutorial
hxxps://streamable[.]com/e/un4so6    # Tutorial embed
hxxps://streamable[.]com/e/0a9wn8    # "How to claim your free hosting"
```

These are legitimate video hosting URLs referenced by the platform; do not block `streamable[.]com`.

---

## 9. Artifact hashes (analysis samples)

These are hashes of the public client-side artifacts collected for static analysis (not of victim payloads).

| Artifact | Size (bytes) | SHA-256 |
|---|---:|---|
| `owner_panel_index.html` | 40,730 | `e1d80808e7bb1b7053fa2b2de45a75b867b4624eae78dd9bbbb5988a10049f1d` |
| `operator_www_https.html` | 141,882 | `49bf797d38b1281614ff7a181a2584bebba2fd239e4d8d725ca9ca214ba4c464` |
| `owner_app.js` | 64,970 | `75a616a8ce3cd0d3c581909320b8926e99d941a435041e827c18185e32bbcd11` |
| `operator_app.js` | 185,714 | `b0b553a1cd3d10f262fa11c7657db678a67077605da2820c7472e06279681168` |
| `sales_portal_index.html` | 81,484 | `9ae61255651e9b52242322fddb69b96ca87f303fc5dccfc476f686a8614fc109` |
| `hub_cyberhost_openapi.json` | 533,048 | `ca906c0fca1f0ca749822c6f46121747d9f5d995b335954ffd5f2ac1f03c01aa` |
| `sourceuse index-FsuXDKZ0.js` | 420,603 | `2f2e91eeca41eb7fd50581d728e153de448111fa910e7526c58f97388c1f5737` |
| `sourceuse app.sk-CKaFM6Wk.js` | 14,077 | `71ed6b3c393536dc3cd509db4b6d40dfd17e3023898d36da5556253b09453bed` |
| `sourceuse app.extension-CvEnxA33.js` | 12,784 | `75d8475ef25a4aaad406c36c896b5e21aa442bf370225952fbef1385db00a1e2` |
| `sourceuse app.baitkiller-C16mNcWV.js` | 9,515 | `711491d9335687d24b85dc4698353be82b327409cdc1a74f8a579566a664a8c0` |
| `owner_logo.png` / `operator_logo.png` | 1,044,554 | `11284e03f74d788426cf9f22485e9cdc65d6121e3a0a05c12451ab70bf456dd7` |

---

## 10. Contextual / non-IOC infrastructure

Do **not** block these solely on the basis of this report:

- **Cloudflare IP ranges / nameservers** for `secportal[.]cyou`, `sourceuse[.]site`.
- **Legitimate redirect hosting providers** abused by the hub: Cloudflare Pages/Workers, Netlify, Firebase Hosting, Google Cloud Storage, AWS S3, Surge.sh, Render, Fly.io, Bunny.net, Azure Static Web Apps, GitLab Pages.
- **Streamable** (tutorial videos), **Lovable** (site builder), **Telegram Bot API**, **OxaPay** (payment processor), **crt.sh** (certificate transparency), **ip-api[.]com**, **ipapi[.]co**, **api[.]ipify[.]org**, **api[.]qrserver[.]com** (client-side utilities referenced by the UI).
- `nsdrive[.]net` — legacy nameserver hostname referenced in an API description; not an actor domain.
- `abuse@tech-ties[.]net` — abuse contact listed in RIPE for TechTies Inc.

---

## 11. Timeline

| Date (UTC) | Indicator/event |
|---|---|
| 2026-03-09 18:51:09 | Timestamp in `owner_logo.png` (`tIME` chunk) |
| 2026-05-08 | `sourceuse[.]site` domain creation date |
| 2026-05-09 | Earliest CT entries for `sourceuse[.]site` |
| 2026-05-20 | TechTies Inc. RIPE organisation created |
| 2026-05-29 | AS197170 allocated |
| 2026-06-10 | Route `91.92.40[.]0/24` created (AS197170 / AS209630) |
| 2026-10-09 | `api[.]sourceuse[.]site` Let's Encrypt certificate issued |
| 2026-11-15 | SOURCEKIT owner panel assets Last-Modified |
| 2026-11-16 | `*.secportal[.]cyou` Let's Encrypt wildcard certificate issued |
| 2026-12-23/24 | Collection window for this snapshot |

---

## 12. Hunting notes

- **High-confidence blocking:** `secportal[.]cyou` and `*.secportal[.]cyou`, `91.92.40[.]58`, `sourceuse[.]site` / `api[.]sourceuse[.]site`, `185.216.68[.]187`, historical `sourcekit[.]su` / `sourcekit[.]systems`.
- **Monitor with context:** `91.92.40[.]28`, `213.177.179[.]183`, `130.12.180[.]148`, `130.12.180[.]100`, Telegram handles.
- **TLS hunting:** `secportal[.]cyou` wildcard Let's Encrypt cert; `api[.]sourceuse[.]site` CN and Let's Encrypt cert.
- **Signature strings for portal assets:** `SOURCEKIT // Owner Panel`, `SOURCEKIT // SYSTEM ACCESS`, `SOURCEKIT Panel`, `evilnovnc`, `evilnginx`, `HOSTING_HUB_BRIDGE`.
- **Origin cloaking clues:** Cloudflare Origin CA certs absent from CT logs, origins reachable only from Cloudflare IP ranges, recently registered domains on `Cloudflare` fronting.

**Corrections/caveats from original reporting:**

- Original intel listed Sweden; RIPE/Team Cymru show TechTies Inc. as **Seychelles (SC)**, `91.92.40[.]0/24` inetnum country **NL**, with a secondary origin AS209630 (UA).
- `panel[.]sourcekit[.]su`, `sourcekit[.]su`, `sourcekit[.]systems` were NXDOMAIN during collection.
- CyberHost victim/marketing stats are unverified. The operator bundle contains unreferenced synthetic-stat generator code; do not treat that as proof of live statistics.
