<div align="center">

# CFMail.app

**Private, Receive-Only, Multi-Domain OTP Mail Workspace**
*Powered by Cloudflare Email Routing, Email Workers, FastAPI, and SQLite WAL.*

[![CI](https://github.com/whxxyu/cfmail/actions/workflows/ci.yml/badge.svg)](https://github.com/whxxyu/cfmail/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776ab?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Cloudflare Workers](https://img.shields.io/badge/Cloudflare%20Workers-F38020?logo=cloudflare&logoColor=white)](https://developers.cloudflare.com/email-routing/)
[![Encryption](https://img.shields.io/badge/At--Rest-AES--256--GCM-10b981)](#security-architecture)
[![License: MIT](https://img.shields.io/badge/License-MIT-6366f1.svg)](LICENSE)

</div>

---

## Preview

### Desktop Workspace — OLED Cyber Cobalt & Daylight Cobalt
<p align="center">
  <img src="docs/desktop.png" alt="CFMail.app Desktop — OLED Cyber Cobalt (Dark)" width="100%" />
</p>
<p align="center">
  <img src="docs/desktop-light.png" alt="CFMail.app Desktop — Daylight Cobalt (Light)" width="100%" />
</p>

### Mobile Responsive (Android & iOS — Dark & Light)
<p align="center">
  <table>
    <tr>
      <td align="center"><b>OLED Cyber Cobalt — Inbox</b></td>
      <td align="center"><b>Daylight Cobalt — OTP Viewer</b></td>
    </tr>
    <tr>
      <td><img src="docs/mobile-inbox.png" alt="CFMail.app Mobile Dark Inbox" width="320" /></td>
      <td><img src="docs/mobile-viewer.png" alt="CFMail.app Mobile Light Viewer" width="320" /></td>
    </tr>
  </table>
</p>

---

## Why CFMail?

Most self-hosted temporary email setups require opening inbound **port 25**, managing Postfix/Dovecot, and fighting SMTP spam. **CFMail** eliminates SMTP server exposure entirely by ingesting mail over **Cloudflare Email Routing + Email Workers** straight to an authenticated **HTTPS webhook** on a lightweight VPS.

### Key Capabilities

| Category | Capability |
| :--- | :--- |
| **Zero Port-25 Ingress** | Receives emails over Cloudflare Email Routing → HMAC-signed Cloudflare Email Worker (`worker/cfmail-ingest.js`) → HTTPS `POST /api/ingest`. |
| **Strict Mode SMTP Reject** | Only active addresses in `Addresses.app` are accepted. Deleted or expired addresses return `404` and are bounced by Cloudflare at the SMTP edge (`550 5.1.1`). |
| **Encryption at Rest** | Message bodies (`text_body`, `html_body`) and extracted OTP codes are encrypted with **AES-256-GCM** before writing to SQLite WAL. |
| **HTML & Image Guard** | Server-side HTML sanitization via Rust-backed `nh3`, permanent 1×1 tracking-pixel destruction, safe inline `cid:` images, and 1-click external image toggle inside `<iframe sandbox>`. |
| **Real-Time Delivery** | Instant browser push via **Server-Sent Events** (`GET /api/events`) and zero-latency script automation via `asyncio.Event` long-polling (`GET /api/otp?wait=30`). |
| **OTP & Magic Link AI** | Automatically extracts 4–8 digit verification codes and high-confidence **Magic Login / Verify Links** into top spotlight action cards (`Copy OTP` / `Open Link`), with clickable plain-text links. |
| **Per-Address Retention** | Dynamic retention presets (`1 Day`, `1 Week`, `1 Month`) stored in SQLite; each address maintains its own independent expiry while **Pinned (`★`)** addresses stay permanent. |
| **OLED Cyber Cobalt UI** | High-contrast pitch-black **OLED Cyber Cobalt** dark mode paired with pure-white **Daylight Cobalt** light mode, crisp hairline borders, and instant theme toggle. |
| **Dynamic Domain Manager** | Add or remove domains live from `DomainManager.app` with 1-click Cloudflare Email Routing, MX/SPF DNS, and Catch-All Worker auto-provisioning. |

---

## Architecture

```mermaid
flowchart LR
    Sender["OTP Sender / SMTP"] -->|"SMTP"| CF["Cloudflare Email Routing"]
    CF -->|"Catch-All Rule"| Worker["Cloudflare Email Worker (cfmail-ingest)"]
    Worker -->|"HTTPS POST + HMAC-SHA256 + Timestamp"| Nginx["Nginx Reverse Proxy (TLS)"]
    Nginx -->|"127.0.0.1:8095"| API["CFMail FastAPI Backend"]
    API -->|"AES-256-GCM"| DB[("SQLite WAL")]
    API -->|"SSE /api/events"| UI["Web UI (Desktop & Mobile)"]
    API -->|"Long-Poll /api/otp"| Bot["Automation / Scripts"]
```

---

## Security Architecture

- **Webhook Integrity & Replay Protection**: Every ingest request is signed with `HMAC-SHA256(secret, "<timestamp>." + raw_body)` and rejected if older than ±300 seconds.
- **Constant-Time Auth & Brute-Force Guard**: API tokens and webhook secrets are verified using `hmac.compare_digest`, with per-IP login rate limiting (10 attempts / 5 min) and `HttpOnly; Secure; SameSite=Lax` cookies.
- **Deduplication & Flood Guard**: `Message-ID` SHA-256 deduplication prevents duplicate inserts on retries; payload size capped at `10 MB`, MIME depth capped at `50` parts, and per-recipient rate limiting (`30 req/min`).
- **Hardened HTTP Headers**: Strict `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Permissions-Policy`.

---

## Quick Start

### 1. Clone & Configure

```bash
git clone https://github.com/whxxyu/cfmail.git
cd cfmail

python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

cp .env.example .env
chmod 600 .env
```

Generate cryptographically strong secrets and update `.env`:

```bash
python3 -c 'import secrets; print("CFMAIL_API_TOKEN=" + secrets.token_urlsafe(32))'
python3 -c 'import secrets; print("CFMAIL_WEBHOOK_SECRET=" + secrets.token_urlsafe(32))'
python3 -c 'import base64, os; print("CFMAIL_ENCRYPTION_KEY=" + base64.urlsafe_b64encode(os.urandom(32)).decode())'
```

### 2. Run Locally

```bash
.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8095
```

### 3. Deploy Cloudflare Email Worker

Deploy `worker/cfmail-ingest.js` as a Cloudflare Email Worker named `cfmail-ingest` with:
- Plain text binding: `WEBHOOK_URL=https://cfmail.yourdomain.com/api/ingest`
- Secret binding: `WEBHOOK_SECRET=<CFMAIL_WEBHOOK_SECRET>`

Then enable **Cloudflare Email Routing** on your domain(s) and set the **Catch-All** rule to forward to `cfmail-ingest` (or configure `CF_API_TOKEN` in `.env` and add domains with 1 click inside **Domains → DomainManager.app**).

### 4. Production Deployment (Systemd + Nginx + Daily Hot Backup)

Production templates are provided in [`deploy/`](deploy/):
- [`deploy/cfmail.service.example`](deploy/cfmail.service.example) — `systemd` service with `Restart=always` and `TimeoutStopSec=5`
- [`deploy/cfmail-backup.service.example`](deploy/cfmail-backup.service.example) & [`deploy/cfmail-backup.timer.example`](deploy/cfmail-backup.timer.example) — daily `sqlite3 .backup` with 7-day retention
- [`deploy/nginx-cfmail.conf.example`](deploy/nginx-cfmail.conf.example) — TLS reverse proxy with `proxy_buffering off` on `/api/events` for instant SSE streaming

---

## REST API Reference

All `/api/*` endpoints (except `/api/ingest`, `/api/auth/login`, `/api/auth/logout`) require `Authorization: Bearer <CFMAIL_API_TOKEN>`, `X-API-Key: <CFMAIL_API_TOKEN>`, or a valid session cookie.

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/health` | Deep health check (SQLite read + available disk space) |
| `POST` | `/api/ingest` | HMAC-SHA256 webhook receiver called by Cloudflare Email Worker |
| `GET` | `/api/events` | Real-time Server-Sent Events stream for new messages |
| `GET` | `/api/domains` | List active domains |
| `POST` | `/api/domains` | Add domain (optional Cloudflare Email Routing auto-provisioning) |
| `DELETE` | `/api/domains/{domain}` | Remove domain |
| `GET` | `/api/inboxes` | List saved addresses with message/unread counts and expiry |
| `POST` | `/api/inboxes` | Generate a random or custom-prefix address |
| `PATCH` | `/api/inboxes/{email}` | Pin/unpin address (`{"pinned": true}`) |
| `DELETE` | `/api/inboxes/{email}` | Permanently delete address and its messages (triggers SMTP 404 reject) |
| `GET` | `/api/messages` | List messages (supports `?to=`, `?domain=`, `?q=`, `?limit=`) |
| `GET` | `/api/messages/{id}` | Get full decrypted message detail (`text_body`, sanitized `html_body`, `otp_code`, `links`) |
| `DELETE` | `/api/messages/{id}` | Delete single message |
| `GET` | `/api/otp?to=<email>&wait=30` | Long-poll up to 60s for the latest extracted OTP code |
| `GET` | `/api/settings` / `PATCH` | Read or update default address retention (`24`, `168`, `720` hours) |
| `GET` | `/api/stats` | System metrics (active messages, OTPs detected, DB size, uptime, SSE clients) |

### Automation Example (cURL)

```bash
# 1. Generate a fresh address
curl -s -X POST "https://cfmail.example.com/api/inboxes" \
  -H "Authorization: Bearer $CFMAIL_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"domain":"mail.example.com","prefix":"signup"}'

# 2. Wait up to 30 seconds for the OTP code to arrive
curl -s "https://cfmail.example.com/api/otp?to=signup@mail.example.com&wait=30" \
  -H "Authorization: Bearer $CFMAIL_API_TOKEN"
```

---

## Project Structure

```text
cfmail/
├── app/
│   ├── main.py           # FastAPI routes, HMAC verification, SSE, rate limiting
│   ├── config.py         # Environment configuration loader
│   ├── crypto.py         # AES-256-GCM encryption at rest
│   ├── db.py             # SQLite WAL persistence, strict expiry, domains, inboxes
│   ├── parser.py         # RFC822 MIME parser, nh3 HTML sanitizer, OTP & link extractor
│   └── cloudflare.py     # Cloudflare Email Routing API automation
├── static/
│   ├── index.html        # Semantic OS-window Web UI shell
│   ├── app.css           # Responsive OLED Cyber Cobalt (Dark) & Daylight Cobalt (Light) theme
│   └── app.js            # Real-time SSE client, OTP/Magic Link viewer, Addresses/Domains/Retention/API modals
├── worker/
│   └── cfmail-ingest.js  # Cloudflare Email Worker with HMAC-SHA256 & retry backoff
├── deploy/               # Production Nginx & systemd unit templates
├── docs/                 # Desktop & Mobile UI screenshots
├── tests/
│   └── test_cfmail.py    # Unit test suite
├── .github/workflows/
│   └── ci.yml            # GitHub Actions CI (Python unit tests + JS syntax check)
├── AGENTS.md             # AI agent operating runbook, API workflows, and engineering invariants
├── .env.example
├── requirements.txt
└── LICENSE
```

---

## Testing

```bash
.venv/bin/python -m unittest discover -s tests -v
node --check static/app.js
node --check worker/cfmail-ingest.js
```

## License

Released under the [MIT License](LICENSE).
