"""Cloudflare Email Routing automation helper for dynamic CFMail domains."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

WORKER_NAME = os.getenv("CFMAIL_WORKER_NAME", "cfmail-ingest")


def _load_cf_token() -> str:
    env_tok = os.getenv("CF_API_TOKEN", "").strip()
    if env_tok:
        return env_tok
    token_file = os.getenv("CF_API_TOKEN_FILE", "").strip()
    if token_file and Path(token_file).exists():
        return Path(token_file).read_text(encoding="utf-8").strip()
    return ""


def _cf_request(token: str, method: str, path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        f"https://api.cloudflare.com/client/v4{path}",
        data=data,
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "User-Agent": "cfmail-cf-client/2.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            err_json = json.loads(raw)
            msg = err_json.get("errors") or raw
        except Exception:
            msg = raw
        raise RuntimeError(f"Cloudflare API {exc.code}: {msg}") from exc


def list_active_cloudflare_zones(max_pages: int = 10) -> list[dict[str, str]]:
    """Return active, unpaused zones visible to the configured Cloudflare API token."""
    token = _load_cf_token()
    if not token:
        raise RuntimeError("Cloudflare API token tidak ditemukan (set CF_API_TOKEN atau CF_API_TOKEN_FILE)")

    discovered: dict[str, dict[str, str]] = {}
    for page in range(1, max_pages + 1):
        q = urllib.parse.urlencode({"status": "active", "per_page": 50, "page": page})
        res = _cf_request(token, "GET", f"/zones?{q}")
        zones = res.get("result") or []
        for z in zones:
            name = str(z.get("name") or "").strip().lower().rstrip(".")
            zone_id = str(z.get("id") or "").strip()
            status = str(z.get("status") or "").strip().lower()
            if not name or not zone_id or status != "active" or z.get("paused"):
                continue
            discovered[name] = {
                "domain": name,
                "zone_id": zone_id,
                "status": status,
            }
        info = res.get("result_info") or {}
        total_pages = int(info.get("total_pages") or 1)
        if page >= total_pages or not zones:
            break

    return [discovered[k] for k in sorted(discovered)]


def provision_domain_email_routing(domain: str, zone_id: str | None = None) -> str:
    """Enable Email Routing, MX/SPF DNS, and catch-all -> cfmail-ingest Worker on Cloudflare."""
    token = _load_cf_token()
    if not token:
        raise RuntimeError("Cloudflare API token tidak ditemukan (set CF_API_TOKEN atau CF_API_TOKEN_FILE)")

    resolved_zone_id = (zone_id or "").strip()
    if not resolved_zone_id:
        q = urllib.parse.urlencode({"name": domain})
        zones_res = _cf_request(token, "GET", f"/zones?{q}")
        zones = zones_res.get("result") or []
        if not zones:
            raise RuntimeError(f"Domain '{domain}' tidak ditemukan di akun Cloudflare")
        resolved_zone_id = str(zones[0]["id"])

    _cf_request(token, "POST", f"/zones/{resolved_zone_id}/email/routing/dns", {})
    _cf_request(token, "POST", f"/zones/{resolved_zone_id}/email/routing/enable", {})
    _cf_request(
        token,
        "PUT",
        f"/zones/{resolved_zone_id}/email/routing/rules/catch_all",
        {
            "name": "cfmail catch-all to worker",
            "enabled": True,
            "matchers": [{"type": "all"}],
            "actions": [{"type": "worker", "value": [WORKER_NAME]}],
        },
    )
    return resolved_zone_id
