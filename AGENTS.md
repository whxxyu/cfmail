# AGENTS.md — Operating & Engineering Guide for CFMail.app

This file gives AI agents exact, unambiguous instructions to **operate CFMail.app** (create addresses, receive OTPs & Magic Links, manage domains) and **develop/deploy changes safely** without breaking security invariants or UI precision.

---

## 1. Quick Orientation

**CFMail.app** is a private, receive-only, multi-domain OTP & Magic Link mail workspace:
- **Ingress**: Cloudflare Email Routing → Cloudflare Email Worker (`worker/cfmail-ingest.js`) → HMAC-SHA256 signed `POST /api/ingest` (zero port-25 exposure).
- **Backend**: FastAPI + SQLite WAL (`app/`), default bind `127.0.0.1:8095`.
- **Storage Security**: `text_body`, `html_body`, and `otp_code` are encrypted at rest with **AES-256-GCM** (`enc:v1:...`).
- **Frontend**: Vanilla HTML/CSS/JS (`static/index.html`, `static/app.css`, `static/app.js`) with **OLED Cyber Cobalt (Dark)** & **Daylight Cobalt (Light)** dual theme, SSE live updates, OTP & Magic Link spotlight cards, and Pixel Guard.

---

## 2. Using CFMail as an Agent (OTP & Magic Link Automation)

### Loading Credentials Safely
Read secrets at runtime from the local gitignored `.env` (never hardcode or print secrets into logs/commits):
- `CFMAIL_API_TOKEN` — bearer token for all `/api/*` endpoints.
- `CFMAIL_HOST` / `CFMAIL_PORT` — local bind (`http://127.0.0.1:8095` by default).

> **Local vs Public HTTPS**:
> - When running on the same host, call `http://127.0.0.1:8095` directly (fastest, zero Cloudflare proxy overhead).
> - When calling over public HTTPS via Python (`urllib`/`requests`) or scripts, **always send a custom `User-Agent` header** (Cloudflare Bot Fight Mode blocks default Python user agents with `403`).

### Mandatory Strict-Mode Rule
**ALWAYS register an address via `POST /api/inboxes` BEFORE triggering an external service to email it.**
CFMail enforces **Strict Mode**: emails sent to unregistered, deleted, or expired addresses receive `404` from `/api/ingest`, and the Cloudflare Email Worker immediately rejects them at SMTP edge with `550 5.1.1 Address not found or expired`.

### Exact Automation Workflows

#### A. List Active Domains
```bash
curl -s "http://127.0.0.1:8095/api/domains" \
  -H "Authorization: Bearer $CFMAIL_API_TOKEN"
```

#### B. Create / Register an Address
```bash
# Random 10-char address on a specific domain (omit prefix for random, omit domain for default)
curl -s -X POST "http://127.0.0.1:8095/api/inboxes" \
  -H "Authorization: Bearer $CFMAIL_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"domain":"mail.example.com","prefix":"agent-signup"}'
# -> {"email":"agent-signup@mail.example.com","domain":"mail.example.com","pinned":false,"expires_at":...}
```

#### C. Wait for an OTP Code (Zero-Latency Long-Poll)
Use `GET /api/otp` with `wait=1..60` (backed by `asyncio.Event`, wakes up immediately on ingest):
```bash
curl -s "http://127.0.0.1:8095/api/otp?to=agent-signup@mail.example.com&wait=45" \
  -H "Authorization: Bearer $CFMAIL_API_TOKEN"
```
- When requesting a **second/fresh OTP** on the same address, pass `&since_id=<previous_message_id>` so it waits for a newer email instead of returning the old code.
- Returns `404` on timeout (`No OTP found` / `OTP timeout`).

#### D. Receive a Magic Link / Non-OTP Email
`/api/otp` only matches emails that contain an extracted `otp_code`. For **Magic Links, verification buttons, or general emails**, poll `GET /api/messages` and read `magic_link` (already cleaned, HTML-unescaped, and filtered from homepage/unsubscribe/DTD/asset URLs):
```bash
# Poll message list (summary already includes magic_link and otp_code; pass &unread=true for unread only)
curl -s "http://127.0.0.1:8095/api/messages?to=agent-signup@mail.example.com&limit=5" \
  -H "Authorization: Bearer $CFMAIL_API_TOKEN"

# Fetch full decrypted body, links, magic_link, and sanitized HTML
curl -s "http://127.0.0.1:8095/api/messages/<id>" \
  -H "Authorization: Bearer $CFMAIL_API_TOKEN"
```

#### E. Pin, Clean Up, Retention & Domain Management
| Action | Request |
| :--- | :--- |
| Keep address permanently (immune to expiry) | `PATCH /api/inboxes/{email}` with `{"pinned": true}` |
| Delete address + cascade messages (re-enables SMTP reject) | `DELETE /api/inboxes/{email}` |
| Delete single message | `DELETE /api/messages/{id}` |
| Mark all unread messages as read (optional `{"to": ...}` / `{"domain": ...}`) | `POST /api/messages/read-all` with `{}` |
| Change default retention for **new** addresses (`24`, `168`, `720` hours) | `PATCH /api/settings` with `{"retention_hours": 168, "apply_existing": false}` |
| Auto-scan active Cloudflare zones (shows `registered` status for 1-click add) | `GET /api/domains/scan` |
| Add domain + 1-click Cloudflare Email Routing provisioning | `POST /api/domains` with `{"domain": "new.example.com", "auto_cloudflare": true}` |
| Remove domain (minimum 1 active domain required) | `DELETE /api/domains/{domain}` |
| Health & system metrics | `GET /health` (unauthenticated) / `GET /api/stats` (authenticated) |

---

## 3. Repository Map

```text
cfmail/
├── app/
│   ├── main.py          # FastAPI routes, HMAC-SHA256 replay guard, SSE, long-poll OTP, CSP, rate limits
│   ├── config.py        # .env loader (os.environ.setdefault) and Settings dataclass
│   ├── crypto.py        # AES-256-GCM encryption/decryption (enc:v1:...)
│   ├── db.py            # SQLite WAL schema, per-address expires_at, pinned immunity, dynamic magic_link
│   ├── parser.py        # RFC822 MIME parser, safe CSS/HTML nh3 sanitizer, Pixel Guard, OTP & Magic Link extractor
│   └── cloudflare.py    # Cloudflare Email Routing + MX/SPF DNS + Catch-All Worker provisioning
├── static/
│   ├── index.html       # OS-window Web UI shell + cache-busted asset links (?v=...)
│   ├── app.css          # OLED Cyber Cobalt (Dark) & Daylight Cobalt (Light) responsive styles
│   └── app.js           # SSE client, OTP/Magic Link cards, linkified text, HTML iframe toggle, modals
├── worker/
│   └── cfmail-ingest.js # Cloudflare Email Worker (HMAC-SHA256 + timestamp, 3x retry, 404 -> 550 reject)
├── deploy/              # Production systemd, SQLite hot backup timer, and Nginx templates
├── docs/                # Sanitized 2x Retina Desktop & Mobile screenshots (RFC 2606 demo domains only)
├── tests/
│   └── test_cfmail.py   # Unit test suite (crypto, parser, Magic Link, Pixel Guard, CSS, strict expiry)
├── .github/workflows/ci.yml
├── .env.example
└── requirements.txt
```

---

## 4. Non-Negotiable Architecture & Security Invariants

Do **NOT** violate these when modifying the codebase:

1. **Receive-Only & Zero Port-25**: Never introduce outbound SMTP or port-25 listeners.
2. **Webhook Integrity**: `POST /api/ingest` must verify `HMAC-SHA256(secret, "<unix_ts>." + raw_body)` in constant time with a ±300s timestamp window and enforce `Message-ID` SHA-256 deduplication.
3. **Strict Mode & Independent Per-Address Expiry**:
   - Every inbox row stores its own `expires_at`. Changing `retention_hours` defaults to `apply_existing=false` so existing addresses keep their original expiry.
   - `pinned = 1` addresses and their messages are never purged by `cleanup_expired()`.
   - Deleting an inbox cascades to its messages and causes future mail to bounce `404` → `550 5.1.1`.
4. **Sender vs Recipient Parsing (`app/parser.py`)**:
   - `sender`: **Prefer RFC822 `From:` header** over `envelope_from` so VERP bounce addresses (e.g. Mailgun `bounce+...@mg.*`) do not mask real senders.
   - `recipient`: **Prefer SMTP `envelope_to`** over `To:` header so catch-all / BCC delivery routes accurately.
5. **HTML Sanitization, Safe CSS & Pixel Guard (`app/parser.py` + `static/app.js`)**:
   - Never allow `<script>`, event handlers, `allow-scripts`, or `allow-same-origin` on `iframe.body-iframe`. Keep `sandbox="allow-popups allow-popups-to-escape-sandbox"`.
   - Safe `<style>` and inline `style` rules may be preserved **only after stripping** `@import`, `@charset`, `url(...)`, `expression(...)`, `javascript:`, `behavior:`, `-moz-binding`, and `position: fixed`.
   - 1×1 tracking pixels (`width/height <= 2` or tracker URLs like `/open.gif`, `/pixel`, `/beacon`) must be **permanently neutralized** to `_TRANSPARENT_GIF` (never placed in `data-cfmail-src`).
   - Non-pixel external images stay blocked by default (`src=_TRANSPARENT_GIF`, `data-cfmail-src=<url>`) and only load when the user clicks **Tampilkan Gambar** (with `<meta name="referrer" content="no-referrer">`).
   - Inline `cid:` / image attachments (`image/png|jpeg|gif|webp`, capped at 2 MB total per email) resolve to `data:` URIs directly.
   - Filter XML/DTD boilerplate hosts (`w3.org`, `schemas.*`) and static asset extensions (`.png`, `.svg`, `.dtd`, etc.) out of clickable `links`.
6. **Public Repository Hygiene**:
   - **NEVER** commit `.env`, `cfmail.db*`, tokens, encryption keys, private IPs, or personal domains.
   - All tests, sample configs, and `docs/` screenshots must use RFC 2606 example domains (`example.com`, `example.org`, `example.net`).

---

## 5. Frontend, UX & CDN Cache Rules

- **Cloudflare CDN Cache-Busting (Critical)**: Cloudflare caches `/static/app.css` and `/static/app.js` at the edge for hours. **ALWAYS write `static/app.css` and `static/app.js` FIRST, and bump the `?v=...` query string in `static/index.html` LAST** (never bump `index.html` before the updated JS/CSS is saved, or a concurrent request will poison the CDN edge cache for that version string).
- **UI/UX Guarantees**:
  - Keep branding strictly `CFMail.app` (menubar) and `Cloudflare Mail.app` (forge window).
  - Do **not** add a top "Latest OTP" banner or duplicate `+ Domain` button inside `Cloudflare Mail.app` (window titles must stay symmetrical and centered).
  - Preserve **OLED Cyber Cobalt** (Dark) + **Daylight Cobalt** (Light) crisp geometry (`14px` windows, `9px` inputs/buttons, zero cloudy haze).
  - Preserve **Separated Pinned + 5 Recent Strips & Searchable Pickers** in `Cloudflare Mail.app` (conditional `★ Pinned` 1-line strip when ≥1 address is pinned; `● Alamat (N) ▾` → `Addresses.app` + 5 newest non-pinned chips in a 1-line horizontal scroll strip with desktop mouse-wheel scroll; domain switcher `@domain ▾` → `SelectDomain.app`), clean domain switching, and 2-tap inline delete confirmation (`armOrConfirm`).
  - Preserve **Draft 5 Inbox UX**: Gmail Search Pill (`≡` slide-over drawer with `Utama`, `Semua Kotak Masuk`, `Belum Dibaca`, `Kode OTP`, `Magic Link`, plus conditional **Tandai semua dibaca** action and `✓✓` quick button when unread > 0), active-filter reset chip (`✕`) hidden in default mode, and conditional Smart Alert bar (`● N baru di ... [Buka →]`).
  - Preserve **Cloudflare Auto-Scan** inside `DomainManager.app` (`GET /api/domains/scan` → 1-click `+ Tambah` for active unregistered zones without manual typing, keeping manual add as fallback).
  - Keep `.gen-btn` flush right on desktop, `iframe.body-iframe` flex full-height inside `.viewer-body`, mobile inputs `>= 16px` (prevents iOS auto-zoom), and zero horizontal overflow down to `360px`.
  - Avoid inline `onclick="..."` with dynamic URLs/strings; attach `addEventListener` cleanly and linkify plain-text URLs via DOM nodes (`createTextNode` + `createElement("a")`).

---

## 6. Verification & Deployment Checklist

Run these checks before every commit or deployment:

```bash
# 1. Python unit tests (must pass 100%)
.venv/bin/python -m unittest discover -s tests -v

# 2. Frontend & Worker JavaScript syntax validation (matches GitHub Actions CI)
node --check static/app.js
node --check worker/cfmail-ingest.js

# 3. Ensure no secrets or local DB files are staged
git status -s
```

### Applying Changes on Production Host
- **Static-only changes (`static/*`)**: FastAPI serves `static/` directly — bumping `?v=...` in `static/index.html` takes effect immediately with zero restart.
- **Backend changes (`app/*`)**:
  ```bash
  systemctl restart cfmail
  systemctl is-active cfmail
  curl -sf http://127.0.0.1:8095/health
  ```
- **Worker changes (`worker/cfmail-ingest.js`)**: Re-deploy to the `cfmail-ingest` Cloudflare Email Worker keeping `WEBHOOK_URL` and `WEBHOOK_SECRET` bindings intact.
- **After pushing to GitHub**: Verify the `CI` workflow in `.github/workflows/ci.yml` completes with `success`.
