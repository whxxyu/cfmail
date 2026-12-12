"""CFMail FastAPI application: private receive-only OTP mail service."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import re
import secrets
import shutil
import string
import time
import uuid
from collections import defaultdict
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from app.cloudflare import list_active_cloudflare_zones, provision_domain_email_routing
from app.config import BASE_DIR, get_settings
from app.db import (
    add_domain,
    check_db_health,
    cleanup_expired,
    delete_domain,
    delete_inbox,
    delete_message,
    get_inbox_message_expiry,
    get_latest_otp,
    get_message,
    get_retention_hours,
    get_stats,
    init_db,
    insert_message,
    is_inbox_active,
    list_domains,
    list_inboxes,
    list_messages,
    mark_messages_read,
    set_inbox_pinned,
    set_retention_hours,
    upsert_inbox,
)
from app.parser import parse_raw_email

settings = get_settings()
_STATIC_DIR = BASE_DIR / "static"
_WAITERS: dict[str, list[asyncio.Event]] = {}
_SSE_SUBSCRIBERS: set[asyncio.Queue[dict[str, Any]]] = set()
_LOGIN_FAILURES: dict[str, list[float]] = defaultdict(list)
_RECIPIENT_HITS: dict[str, list[float]] = defaultdict(list)
_START_TIME = time.time()
_DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_ALLOWED_RETENTION_HOURS = {24, 168, 720}


class _JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": int(time.time()),
            "level": record.levelname,
            "msg": record.getMessage(),
        }
        extra = getattr(record, "extra", None)
        if isinstance(extra, dict):
            payload.update(extra)
        return json.dumps(payload)


_handler = logging.StreamHandler()
_handler.setFormatter(_JsonFormatter())
logger = logging.getLogger("cfmail")
logger.setLevel(logging.INFO)
logger.handlers = [_handler]
logger.propagate = False


def _log(level: int, msg: str, **fields: Any) -> None:
    logger.log(level, msg, extra={"extra": fields})


def _notify_new_message(saved: dict[str, Any]) -> None:
    recipient = saved["recipient"].lower()
    for evt in _WAITERS.get(recipient, []):
        evt.set()
    payload = {
        "id": saved["id"],
        "recipient": recipient,
        "domain": saved["domain"],
        "sender": saved["sender"],
        "subject": saved["subject"],
        "otp_code": saved["otp_code"],
        "magic_link": saved.get("magic_link"),
        "received_at": saved["received_at"],
    }
    for queue in list(_SSE_SUBSCRIBERS):
        try:
            queue.put_nowait(payload)
        except asyncio.QueueFull:
            pass


async def _cleanup_loop() -> None:
    while True:
        try:
            removed = cleanup_expired(settings.db_path)
            if removed:
                _log(logging.INFO, "cleanup_expired", removed=removed)
            now = time.time()
            for ip in list(_LOGIN_FAILURES):
                recent = [t for t in _LOGIN_FAILURES[ip] if now - t < 300]
                if recent:
                    _LOGIN_FAILURES[ip] = recent
                else:
                    _LOGIN_FAILURES.pop(ip, None)
            for recip in list(_RECIPIENT_HITS):
                hits = [t for t in _RECIPIENT_HITS[recip] if now - t < 60]
                if hits:
                    _RECIPIENT_HITS[recip] = hits
                else:
                    _RECIPIENT_HITS.pop(recip, None)
        except Exception as exc:
            _log(logging.ERROR, "cleanup_error", error=str(exc))
        await asyncio.sleep(600)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db(settings.db_path, settings.domains, settings.retention_hours)
    cleanup_expired(settings.db_path)
    task = asyncio.create_task(_cleanup_loop())
    _log(logging.INFO, "cfmail_started", port=settings.port)
    try:
        yield
    finally:
        task.cancel()
        _log(logging.INFO, "cfmail_stopped")


app = FastAPI(title="CFMail", version="2.0.0", lifespan=lifespan, docs_url=None, redoc_url=None)
app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")


def _client_ip(request: Request) -> str:
    return (
        request.headers.get("cf-connecting-ip")
        or request.headers.get("x-real-ip")
        or (request.client.host if request.client else "unknown")
    )


@app.middleware("http")
async def security_and_logging(request: Request, call_next):
    req_id = uuid.uuid4().hex[:12]
    start = time.perf_counter()
    response = await call_next(request)
    elapsed_ms = round((time.perf_counter() - start) * 1000, 2)

    response.headers["X-Request-ID"] = req_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: https:; "
        "frame-src 'self' about:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'"
    )

    if request.url.path != "/api/events":
        _log(
            logging.INFO,
            "http_request",
            req_id=req_id,
            method=request.method,
            path=request.url.path,
            status=response.status_code,
            ms=elapsed_ms,
            ip=_client_ip(request),
        )
    return response


def _constant_time_eq(a: str, b: str) -> bool:
    return bool(a and b) and hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def _verify_webhook_hmac(
    raw_body: bytes,
    timestamp_hdr: str | None,
    signature_hdr: str | None,
) -> None:
    if not timestamp_hdr or not signature_hdr:
        raise HTTPException(status_code=401, detail="Missing webhook signature headers")
    try:
        ts = int(timestamp_hdr.strip())
    except ValueError as exc:
        raise HTTPException(status_code=401, detail="Invalid webhook timestamp") from exc

    if abs(int(time.time()) - ts) > 300:
        raise HTTPException(status_code=401, detail="Webhook timestamp expired")

    sig = signature_hdr.strip()
    if sig.startswith("sha256="):
        sig = sig[7:]

    signed_payload = f"{ts}.".encode("utf-8") + raw_body
    expected = hmac.new(
        settings.webhook_secret.encode("utf-8"),
        signed_payload,
        hashlib.sha256,
    ).hexdigest()

    if not _constant_time_eq(sig.lower(), expected.lower()):
        raise HTTPException(status_code=401, detail="Invalid webhook signature")


def _check_recipient_rate_limit(recipient: str) -> None:
    now = time.time()
    hits = [t for t in _RECIPIENT_HITS[recipient] if now - t < 60]
    if len(hits) >= settings.recipient_rpm:
        _RECIPIENT_HITS[recipient] = hits
        raise HTTPException(status_code=429, detail="Recipient rate limit exceeded")
    hits.append(now)
    _RECIPIENT_HITS[recipient] = hits


def require_api_auth(
    request: Request,
    authorization: str | None = Header(default=None),
    x_api_key: str | None = Header(default=None),
) -> None:
    token = ""
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
    elif x_api_key:
        token = x_api_key.strip()
    elif "cfmail_token" in request.cookies:
        token = request.cookies.get("cfmail_token", "").strip()
    elif "txmail_token" in request.cookies:
        token = request.cookies.get("txmail_token", "").strip()

    if not _constant_time_eq(token, settings.api_token):
        raise HTTPException(status_code=401, detail="Unauthorized")


class LoginRequest(BaseModel):
    token: str


class CreateInboxRequest(BaseModel):
    domain: str | None = None
    prefix: str | None = None


class AddDomainRequest(BaseModel):
    domain: str
    auto_cloudflare: bool = True


class PinInboxRequest(BaseModel):
    pinned: bool


class UpdateSettingsRequest(BaseModel):
    retention_hours: int
    apply_existing: bool = False


class MarkReadRequest(BaseModel):
    to: str | None = None
    domain: str | None = None


@app.get("/health")
def health() -> JSONResponse:
    db_ok = False
    try:
        db_ok = check_db_health(settings.db_path)
    except Exception:
        db_ok = False
    disk = shutil.disk_usage(Path(settings.db_path).parent)
    free_mb = round(disk.free / (1024 * 1024), 1)
    ok = db_ok and free_mb > 50
    return JSONResponse(
        status_code=200 if ok else 503,
        content={"status": "ok" if ok else "degraded", "db": db_ok, "free_mb": free_mb},
    )


@app.get("/api/stats", dependencies=[Depends(require_api_auth)])
def stats() -> dict[str, Any]:
    data = get_stats(settings.db_path)
    data["uptime_seconds"] = int(time.time() - _START_TIME)
    data["sse_clients"] = len(_SSE_SUBSCRIBERS)
    data["domains"] = [d["domain"] for d in list_domains(settings.db_path)]
    data["retention_hours"] = get_retention_hours(settings.db_path, settings.retention_hours)
    return data


@app.get("/api/settings", dependencies=[Depends(require_api_auth)])
def read_settings() -> dict[str, Any]:
    return {
        "retention_hours": get_retention_hours(settings.db_path, settings.retention_hours),
        "allowed_retention_hours": sorted(_ALLOWED_RETENTION_HOURS),
    }


@app.patch("/api/settings", dependencies=[Depends(require_api_auth)])
def patch_settings(payload: UpdateSettingsRequest) -> dict[str, Any]:
    if payload.retention_hours not in _ALLOWED_RETENTION_HOURS:
        raise HTTPException(
            status_code=400,
            detail="Pilihan retensi harus 24 (1 hari), 168 (1 minggu), atau 720 (1 bulan)",
        )
    res = set_retention_hours(
        settings.db_path, payload.retention_hours, apply_existing=payload.apply_existing
    )
    _log(
        logging.INFO,
        "retention_updated",
        retention_hours=payload.retention_hours,
        updated_inboxes=res["updated_inboxes"],
        updated_messages=res["updated_messages"],
    )
    return res


@app.post("/api/auth/login")
def login(payload: LoginRequest, request: Request, response: Response) -> dict[str, bool]:
    ip = _client_ip(request)
    now = time.time()
    recent = [t for t in _LOGIN_FAILURES[ip] if now - t < 300]
    _LOGIN_FAILURES[ip] = recent
    if len(recent) >= 10:
        raise HTTPException(status_code=429, detail="Terlalu banyak percobaan. Coba lagi 5 menit.")

    if not _constant_time_eq(payload.token.strip(), settings.api_token):
        _LOGIN_FAILURES[ip].append(now)
        raise HTTPException(status_code=401, detail="Token tidak valid")

    _LOGIN_FAILURES.pop(ip, None)
    response.set_cookie(
        key="cfmail_token",
        value=settings.api_token,
        httponly=True,
        secure=True,
        samesite="lax",
        max_age=30 * 24 * 3600,
    )
    return {"authenticated": True}


@app.post("/api/auth/logout")
def logout(response: Response) -> dict[str, bool]:
    response.delete_cookie("cfmail_token")
    response.delete_cookie("txmail_token")
    return {"authenticated": False}


@app.get("/api/auth/check", dependencies=[Depends(require_api_auth)])
def auth_check() -> dict[str, bool]:
    return {"authenticated": True}


@app.post("/api/ingest")
async def ingest_email(
    request: Request,
    x_webhook_timestamp: str | None = Header(default=None),
    x_webhook_signature: str | None = Header(default=None),
    x_envelope_to: str | None = Header(default=None),
    x_envelope_from: str | None = Header(default=None),
) -> JSONResponse:
    raw_http_body = await request.body()
    if len(raw_http_body) > settings.max_payload_bytes:
        raise HTTPException(status_code=413, detail="Payload too large")

    _verify_webhook_hmac(raw_http_body, x_webhook_timestamp, x_webhook_signature)

    content_type = (request.headers.get("content-type") or "").lower()
    raw_bytes = b""
    env_to = x_envelope_to
    env_from = x_envelope_from

    if "application/json" in content_type:
        try:
            body: dict[str, Any] = json.loads(raw_http_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=400, detail="Invalid JSON payload") from exc
        env_to = body.get("to") or env_to
        env_from = body.get("from") or env_from
        if body.get("raw_base64"):
            raw_bytes = base64.b64decode(body["raw_base64"])
        elif body.get("raw"):
            raw_bytes = str(body["raw"]).encode("utf-8", errors="replace")
    else:
        raw_bytes = raw_http_body

    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Empty email payload")

    parsed = parse_raw_email(raw_bytes, envelope_to=env_to, envelope_from=env_from)
    if not is_inbox_active(settings.db_path, parsed.recipient):
        _log(logging.INFO, "email_rejected_inactive", recipient=parsed.recipient)
        raise HTTPException(status_code=404, detail="Address not registered or expired")

    _check_recipient_rate_limit(parsed.recipient)

    retention_hours = get_retention_hours(settings.db_path, settings.retention_hours)
    msg_expires_at = get_inbox_message_expiry(settings.db_path, parsed.recipient, retention_hours)
    saved, deduplicated = insert_message(
        settings.db_path,
        parsed,
        retention_hours,
        settings.encryption_key,
        expires_at_override=msg_expires_at,
    )
    if not deduplicated:
        _notify_new_message(saved)

    _log(
        logging.INFO,
        "email_ingested",
        msg_id=saved["id"],
        recipient=saved["recipient"],
        has_otp=bool(saved["otp_code"]),
        deduplicated=deduplicated,
    )

    return JSONResponse(
        status_code=200 if deduplicated else 201,
        content={
            "id": saved["id"],
            "recipient": saved["recipient"],
            "otp_code": saved["otp_code"],
            "deduplicated": deduplicated,
        },
    )


@app.get("/api/events", dependencies=[Depends(require_api_auth)])
async def sse_events(request: Request) -> StreamingResponse:
    queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=64)
    _SSE_SUBSCRIBERS.add(queue)

    async def event_stream():
        try:
            yield "event: ready\ndata: {}\n\n"
            while True:
                if await request.is_disconnected():
                    break
                try:
                    item = await asyncio.wait_for(queue.get(), timeout=20.0)
                    yield f"event: message\ndata: {json.dumps(item)}\n\n"
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            _SSE_SUBSCRIBERS.discard(queue)

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.get("/api/domains", dependencies=[Depends(require_api_auth)])
def get_domains() -> dict[str, Any]:
    rows = list_domains(settings.db_path)
    return {"domains": [r["domain"] for r in rows], "items": rows}


@app.get("/api/domains/scan", dependencies=[Depends(require_api_auth)])
async def scan_cloudflare_domains() -> dict[str, Any]:
    try:
        zones = await asyncio.to_thread(list_active_cloudflare_zones)
    except RuntimeError as exc:
        msg = str(exc)
        status = 400 if "token tidak ditemukan" in msg.lower() else 502
        raise HTTPException(status_code=status, detail=msg) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    existing = {r["domain"].strip().lower() for r in list_domains(settings.db_path)}
    enriched = [
        {
            "domain": z["domain"],
            "zone_id": z["zone_id"],
            "status": z["status"],
            "registered": z["domain"] in existing,
        }
        for z in zones
    ]
    enriched.sort(key=lambda item: (item["registered"], item["domain"]))
    available = sum(1 for item in enriched if not item["registered"])
    return {"zones": enriched, "total": len(enriched), "available": available}


@app.post("/api/domains", dependencies=[Depends(require_api_auth)])
async def create_domain(payload: AddDomainRequest) -> JSONResponse:
    domain = payload.domain.strip().lower().rstrip(".")
    if not _DOMAIN_RE.match(domain):
        raise HTTPException(status_code=400, detail="Format domain tidak valid")

    zone_id: str | None = None
    if payload.auto_cloudflare:
        try:
            zone_id = await asyncio.to_thread(provision_domain_email_routing, domain)
        except Exception as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

    saved = add_domain(settings.db_path, domain, zone_id=zone_id)
    _log(logging.INFO, "domain_added", domain=domain, auto_cloudflare=payload.auto_cloudflare)
    return JSONResponse(status_code=201, content=saved)


@app.delete("/api/domains/{domain}", dependencies=[Depends(require_api_auth)])
def remove_domain(domain: str) -> dict[str, bool]:
    current = list_domains(settings.db_path)
    if len(current) <= 1:
        raise HTTPException(status_code=400, detail="Minimal harus ada 1 domain aktif")
    deleted = delete_domain(settings.db_path, domain)
    if not deleted:
        raise HTTPException(status_code=404, detail="Domain tidak ditemukan")
    _log(logging.INFO, "domain_removed", domain=domain.strip().lower())
    return {"deleted": True}


@app.get("/api/inboxes", dependencies=[Depends(require_api_auth)])
def get_inboxes(
    q: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=200),
) -> dict[str, Any]:
    items = list_inboxes(settings.db_path, query=q, limit=limit)
    return {"inboxes": items, "count": len(items)}


@app.post("/api/inboxes", dependencies=[Depends(require_api_auth)])
def create_inbox(payload: CreateInboxRequest | None = None) -> dict[str, Any]:
    active_domains = [r["domain"] for r in list_domains(settings.db_path)]
    if not active_domains:
        raise HTTPException(status_code=400, detail="Belum ada domain aktif")
    domain = (payload.domain.strip().lower() if payload and payload.domain else "") or active_domains[0]
    if domain not in active_domains:
        raise HTTPException(status_code=400, detail="Domain belum terdaftar")

    if payload and payload.prefix:
        clean = "".join(c for c in payload.prefix.strip().lower() if c.isalnum() or c in "._-")
        if not clean:
            raise HTTPException(status_code=400, detail="Invalid prefix")
        local_part = clean[:48]
    else:
        alphabet = string.ascii_lowercase + string.digits
        local_part = "".join(secrets.choice(alphabet) for _ in range(10))

    email_addr = f"{local_part}@{domain}"
    retention_hours = get_retention_hours(settings.db_path, settings.retention_hours)
    saved = upsert_inbox(settings.db_path, email_addr, retention_hours=retention_hours)
    return {
        "email": saved["email"],
        "domain": saved["domain"],
        "pinned": saved["pinned"],
        "expires_at": saved["expires_at"],
    }


@app.patch("/api/inboxes/{email_addr:path}", dependencies=[Depends(require_api_auth)])
def update_inbox_pin(email_addr: str, payload: PinInboxRequest) -> dict[str, Any]:
    retention_hours = get_retention_hours(settings.db_path, settings.retention_hours)
    updated = set_inbox_pinned(
        settings.db_path, email_addr, payload.pinned, retention_hours=retention_hours
    )
    if not updated:
        raise HTTPException(status_code=404, detail="Alamat tidak ditemukan")
    return updated


@app.delete("/api/inboxes/{email_addr:path}", dependencies=[Depends(require_api_auth)])
def remove_inbox(email_addr: str) -> dict[str, bool]:
    deleted = delete_inbox(settings.db_path, email_addr)
    if not deleted:
        raise HTTPException(status_code=404, detail="Alamat tidak ditemukan")
    return {"deleted": True}


@app.get("/api/messages", dependencies=[Depends(require_api_auth)])
def get_messages(
    to: str | None = Query(default=None),
    domain: str | None = Query(default=None),
    q: str | None = Query(default=None),
    unread: bool = Query(default=False),
    limit: int = Query(default=50, ge=1, le=200),
) -> dict[str, Any]:
    items = list_messages(
        settings.db_path,
        settings.encryption_key,
        recipient=to,
        domain=domain,
        query=q,
        unread_only=unread,
        limit=limit,
    )
    return {"messages": items, "count": len(items)}


@app.post("/api/messages/read-all", dependencies=[Depends(require_api_auth)])
def mark_all_messages_read(payload: MarkReadRequest | None = None) -> dict[str, int]:
    to = payload.to.strip().lower() if payload and payload.to else None
    domain = payload.domain.strip().lower() if payload and payload.domain else None
    updated = mark_messages_read(settings.db_path, recipient=to, domain=domain)
    _log(logging.INFO, "messages_marked_read", updated=updated, recipient=to, domain=domain)
    return {"updated": updated}


@app.get("/api/messages/{msg_id}", dependencies=[Depends(require_api_auth)])
def get_message_detail(msg_id: int) -> dict[str, Any]:
    item = get_message(settings.db_path, msg_id, settings.encryption_key, mark_read=True)
    if not item:
        raise HTTPException(status_code=404, detail="Message not found or expired")
    return item


@app.delete("/api/messages/{msg_id}", dependencies=[Depends(require_api_auth)])
def remove_message(msg_id: int) -> dict[str, bool]:
    deleted = delete_message(settings.db_path, msg_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Message not found")
    return {"deleted": True}


@app.get("/api/otp", dependencies=[Depends(require_api_auth)])
async def wait_for_otp(
    to: str = Query(..., min_length=3),
    wait: int = Query(default=0, ge=0, le=60),
    since_id: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    recipient = to.strip().lower()
    found = get_latest_otp(settings.db_path, recipient, settings.encryption_key, since_id=since_id)
    if found or wait == 0:
        if not found:
            raise HTTPException(status_code=404, detail="No OTP found")
        return found

    evt = asyncio.Event()
    waiters = _WAITERS.setdefault(recipient, [])
    waiters.append(evt)
    deadline = asyncio.get_running_loop().time() + wait
    try:
        while True:
            remaining = deadline - asyncio.get_running_loop().time()
            if remaining <= 0:
                raise HTTPException(status_code=404, detail="OTP timeout")
            evt.clear()
            try:
                await asyncio.wait_for(evt.wait(), timeout=min(remaining, 5.0))
            except asyncio.TimeoutError:
                pass
            found = get_latest_otp(settings.db_path, recipient, settings.encryption_key, since_id=since_id)
            if found:
                return found
    finally:
        if evt in waiters:
            waiters.remove(evt)
        if not waiters:
            _WAITERS.pop(recipient, None)


@app.get("/")
def serve_ui() -> FileResponse:
    return FileResponse(_STATIC_DIR / "index.html")
