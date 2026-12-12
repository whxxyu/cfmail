"""SQLite WAL storage layer for CFMail with AES-256-GCM encryption and strict expiry."""

from __future__ import annotations

import json
import os
import sqlite3
import time
from contextlib import contextmanager
from typing import Any, Iterator

from app.crypto import decrypt_value, encrypt_value
from app.parser import ParsedEmail, clean_link_list, pick_magic_link


def _connect(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    return conn


@contextmanager
def get_conn(db_path: str) -> Iterator[sqlite3.Connection]:
    conn = _connect(db_path)
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db(
    db_path: str,
    initial_domains: tuple[str, ...] = (),
    default_retention_hours: int = 24,
) -> None:
    now = int(time.time())
    with get_conn(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
            """
        )
        conn.execute(
            "INSERT OR IGNORE INTO settings (key, value) VALUES ('retention_hours', ?)",
            (str(default_retention_hours),),
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS domains (
                domain TEXT PRIMARY KEY,
                zone_id TEXT,
                created_at INTEGER NOT NULL
            )
            """
        )
        for dom in initial_domains:
            clean = dom.strip().lower()
            if clean:
                conn.execute(
                    "INSERT OR IGNORE INTO domains (domain, zone_id, created_at) VALUES (?, NULL, ?)",
                    (clean, now),
                )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS inboxes (
                email TEXT PRIMARY KEY,
                domain TEXT NOT NULL,
                pinned INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        inbox_cols = {row["name"] for row in conn.execute("PRAGMA table_info(inboxes)").fetchall()}
        if "expires_at" not in inbox_cols:
            conn.execute("ALTER TABLE inboxes ADD COLUMN expires_at INTEGER NOT NULL DEFAULT 0")
        conn.execute(
            "UPDATE inboxes SET expires_at = created_at + ? WHERE expires_at = 0",
            (default_retention_hours * 3600,),
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_inboxes_expires ON inboxes (expires_at)")

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                message_id_hash TEXT,
                recipient TEXT NOT NULL,
                domain TEXT NOT NULL,
                sender TEXT NOT NULL,
                subject TEXT NOT NULL,
                text_body TEXT NOT NULL,
                html_body TEXT NOT NULL,
                otp_code TEXT,
                links_json TEXT NOT NULL,
                is_read INTEGER NOT NULL DEFAULT 0,
                received_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
            )
            """
        )
        cols = {row["name"] for row in conn.execute("PRAGMA table_info(messages)").fetchall()}
        if "is_read" not in cols:
            conn.execute("ALTER TABLE messages ADD COLUMN is_read INTEGER NOT NULL DEFAULT 0")
        if "message_id_hash" not in cols:
            conn.execute("ALTER TABLE messages ADD COLUMN message_id_hash TEXT")

        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_messages_dedup "
            "ON messages (message_id_hash) WHERE message_id_hash IS NOT NULL"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_messages_recipient_time "
            "ON messages (recipient, received_at DESC)"
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_messages_expires ON messages (expires_at)")
        conn.execute(
            """
            INSERT OR IGNORE INTO inboxes (email, domain, pinned, created_at, expires_at)
            SELECT DISTINCT recipient, domain, 0, MIN(received_at), MAX(expires_at)
            FROM messages
            WHERE recipient LIKE '%@%' AND expires_at > ?
            GROUP BY recipient
            """,
            (now,),
        )


def _row_to_summary(row: sqlite3.Row, enc_key: bytes) -> dict[str, Any]:
    text_body = decrypt_value(enc_key, row["text_body"]) or ""
    links = clean_link_list(json.loads(row["links_json"] or "[]"))
    magic_link = pick_magic_link(links, subject=row["subject"] or "", text_body=text_body)
    return {
        "id": row["id"],
        "recipient": row["recipient"],
        "domain": row["domain"],
        "sender": row["sender"],
        "subject": row["subject"],
        "otp_code": decrypt_value(enc_key, row["otp_code"]),
        "magic_link": magic_link,
        "is_read": bool(row["is_read"]),
        "preview": text_body[:160],
        "received_at": row["received_at"],
        "expires_at": row["expires_at"],
    }


def _row_to_detail(row: sqlite3.Row, enc_key: bytes) -> dict[str, Any]:
    text_body = decrypt_value(enc_key, row["text_body"]) or ""
    html_body = decrypt_value(enc_key, row["html_body"]) or ""
    links = clean_link_list(json.loads(row["links_json"] or "[]"))
    magic_link = pick_magic_link(links, subject=row["subject"] or "", text_body=text_body)
    if magic_link and magic_link in links:
        links.remove(magic_link)
        links.insert(0, magic_link)
    blocked_images = html_body.count("data-cfmail-src=")
    return {
        "id": row["id"],
        "recipient": row["recipient"],
        "domain": row["domain"],
        "sender": row["sender"],
        "subject": row["subject"],
        "text_body": text_body,
        "html_body": html_body,
        "otp_code": decrypt_value(enc_key, row["otp_code"]),
        "magic_link": magic_link,
        "blocked_images": blocked_images,
        "links": links,
        "is_read": bool(row["is_read"]),
        "received_at": row["received_at"],
        "expires_at": row["expires_at"],
    }


def insert_message(
    db_path: str,
    parsed: ParsedEmail,
    retention_hours: int,
    enc_key: bytes,
    expires_at_override: int | None = None,
) -> tuple[dict[str, Any], bool]:
    """Insert message or return existing record if message_id_hash already exists."""
    now = int(time.time())
    expires_at = (
        expires_at_override
        if expires_at_override and expires_at_override > now
        else now + retention_hours * 3600
    )
    enc_text = encrypt_value(enc_key, parsed.text_body) or ""
    enc_html = encrypt_value(enc_key, parsed.html_body) or ""
    enc_otp = encrypt_value(enc_key, parsed.otp_code)

    with get_conn(db_path) as conn:
        existing = conn.execute(
            "SELECT * FROM messages WHERE message_id_hash = ? AND expires_at > ?",
            (parsed.message_id_hash, now),
        ).fetchone()
        if existing:
            return _row_to_detail(existing, enc_key), True

        conn.execute(
            "DELETE FROM messages WHERE message_id_hash = ? AND expires_at <= ?",
            (parsed.message_id_hash, now),
        )
        cur = conn.execute(
            """
            INSERT INTO messages (
                message_id_hash, recipient, domain, sender, subject, text_body, html_body,
                otp_code, links_json, is_read, received_at, expires_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
            """,
            (
                parsed.message_id_hash,
                parsed.recipient,
                parsed.domain,
                parsed.sender,
                parsed.subject,
                enc_text,
                enc_html,
                enc_otp,
                json.dumps(parsed.links),
                now,
                expires_at,
            ),
        )
        row = conn.execute("SELECT * FROM messages WHERE id = ?", (cur.lastrowid,)).fetchone()
        return _row_to_detail(row, enc_key), False


def list_messages(
    db_path: str,
    enc_key: bytes,
    recipient: str | None = None,
    domain: str | None = None,
    query: str | None = None,
    unread_only: bool = False,
    limit: int = 50,
) -> list[dict[str, Any]]:
    now = int(time.time())
    clauses = ["expires_at > ?"]
    params: list[Any] = [now]

    if recipient:
        clauses.append("recipient = ?")
        params.append(recipient.strip().lower())
    if domain:
        clauses.append("domain = ?")
        params.append(domain.strip().lower())
    if unread_only:
        clauses.append("is_read = 0")

    where_sql = " AND ".join(clauses)
    fetch_limit = 200 if query else max(1, min(limit, 200))

    with get_conn(db_path) as conn:
        rows = conn.execute(
            f"SELECT * FROM messages WHERE {where_sql} ORDER BY id DESC LIMIT ?",
            [*params, fetch_limit],
        ).fetchall()

    items = [_row_to_summary(r, enc_key) for r in rows]
    if query:
        q_low = query.strip().lower()
        items = [
            m for m in items
            if q_low in m["sender"].lower()
            or q_low in m["subject"].lower()
            or q_low in m["recipient"].lower()
            or (m["otp_code"] and q_low in m["otp_code"].lower())
        ]
    return items[:max(1, min(limit, 200))]


def get_message(
    db_path: str,
    msg_id: int,
    enc_key: bytes,
    mark_read: bool = True,
) -> dict[str, Any] | None:
    now = int(time.time())
    with get_conn(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM messages WHERE id = ? AND expires_at > ?",
            (msg_id, now),
        ).fetchone()
        if not row:
            return None
        if mark_read and not row["is_read"]:
            conn.execute("UPDATE messages SET is_read = 1 WHERE id = ?", (msg_id,))
            row = conn.execute("SELECT * FROM messages WHERE id = ?", (msg_id,)).fetchone()
        return _row_to_detail(row, enc_key)


def get_latest_otp(
    db_path: str,
    recipient: str,
    enc_key: bytes,
    since_id: int = 0,
) -> dict[str, Any] | None:
    now = int(time.time())
    with get_conn(db_path) as conn:
        row = conn.execute(
            """
            SELECT * FROM messages
            WHERE recipient = ? AND expires_at > ? AND id > ? AND otp_code IS NOT NULL
            ORDER BY id DESC LIMIT 1
            """,
            (recipient.strip().lower(), now, since_id),
        ).fetchone()
        if not row:
            return None
        return {
            "id": row["id"],
            "recipient": row["recipient"],
            "sender": row["sender"],
            "subject": row["subject"],
            "otp_code": decrypt_value(enc_key, row["otp_code"]),
            "links": json.loads(row["links_json"] or "[]"),
            "received_at": row["received_at"],
        }


def mark_messages_read(
    db_path: str,
    recipient: str | None = None,
    domain: str | None = None,
) -> int:
    """Mark active unread messages as read (all, or filtered by recipient/domain)."""
    now = int(time.time())
    clauses = ["is_read = 0", "expires_at > ?"]
    params: list[Any] = [now]
    if recipient:
        clauses.append("recipient = ?")
        params.append(recipient.strip().lower())
    if domain:
        clauses.append("domain = ?")
        params.append(domain.strip().lower())
    where_sql = " AND ".join(clauses)
    with get_conn(db_path) as conn:
        cur = conn.execute(f"UPDATE messages SET is_read = 1 WHERE {where_sql}", params)
        return cur.rowcount


def delete_message(db_path: str, msg_id: int) -> bool:
    with get_conn(db_path) as conn:
        cur = conn.execute("DELETE FROM messages WHERE id = ?", (msg_id,))
        return cur.rowcount > 0


def cleanup_expired(db_path: str) -> int:
    now = int(time.time())
    with get_conn(db_path) as conn:
        conn.execute(
            """
            DELETE FROM messages
            WHERE recipient IN (
                SELECT email FROM inboxes WHERE pinned = 0 AND expires_at <= ?
            )
            """,
            (now,),
        )
        cur_inboxes = conn.execute("DELETE FROM inboxes WHERE pinned = 0 AND expires_at <= ?", (now,))
        cur_msgs = conn.execute("DELETE FROM messages WHERE expires_at <= ?", (now,))
        return cur_inboxes.rowcount + cur_msgs.rowcount


def list_domains(db_path: str) -> list[dict[str, Any]]:
    with get_conn(db_path) as conn:
        rows = conn.execute(
            "SELECT domain, zone_id, created_at FROM domains ORDER BY created_at ASC, domain ASC"
        ).fetchall()
        return [{"domain": r["domain"], "zone_id": r["zone_id"], "created_at": r["created_at"]} for r in rows]


def add_domain(db_path: str, domain: str, zone_id: str | None = None) -> dict[str, Any]:
    clean = domain.strip().lower()
    now = int(time.time())
    with get_conn(db_path) as conn:
        conn.execute(
            """
            INSERT INTO domains (domain, zone_id, created_at) VALUES (?, ?, ?)
            ON CONFLICT(domain) DO UPDATE SET zone_id = COALESCE(excluded.zone_id, domains.zone_id)
            """,
            (clean, zone_id, now),
        )
        row = conn.execute(
            "SELECT domain, zone_id, created_at FROM domains WHERE domain = ?", (clean,)
        ).fetchone()
        return {"domain": row["domain"], "zone_id": row["zone_id"], "created_at": row["created_at"]}


def delete_domain(db_path: str, domain: str) -> bool:
    clean = domain.strip().lower()
    with get_conn(db_path) as conn:
        cur = conn.execute("DELETE FROM domains WHERE domain = ?", (clean,))
        return cur.rowcount > 0


def is_inbox_active(db_path: str, email_addr: str) -> bool:
    clean = email_addr.strip().lower()
    now = int(time.time())
    with get_conn(db_path) as conn:
        row = conn.execute(
            "SELECT 1 FROM inboxes WHERE email = ? AND (pinned = 1 OR expires_at > ?)",
            (clean, now),
        ).fetchone()
        return row is not None


def get_inbox_message_expiry(db_path: str, email_addr: str, fallback_hours: int) -> int:
    clean = email_addr.strip().lower()
    now = int(time.time())
    with get_conn(db_path) as conn:
        row = conn.execute("SELECT pinned, expires_at FROM inboxes WHERE email = ?", (clean,)).fetchone()
        if row and not row["pinned"] and row["expires_at"] > now:
            return int(row["expires_at"])
    return now + fallback_hours * 3600


def upsert_inbox(db_path: str, email_addr: str, retention_hours: int = 24) -> dict[str, Any]:
    clean = email_addr.strip().lower()
    domain = clean.split("@", 1)[1] if "@" in clean else ""
    now = int(time.time())
    expires_at = now + retention_hours * 3600
    with get_conn(db_path) as conn:
        conn.execute(
            """
            INSERT INTO inboxes (email, domain, pinned, created_at, expires_at)
            VALUES (?, ?, 0, ?, ?)
            ON CONFLICT(email) DO UPDATE SET expires_at = MAX(inboxes.expires_at, excluded.expires_at)
            """,
            (clean, domain, now, expires_at),
        )
        row = conn.execute(
            "SELECT email, domain, pinned, created_at, expires_at FROM inboxes WHERE email = ?", (clean,)
        ).fetchone()
        return {
            "email": row["email"],
            "domain": row["domain"],
            "pinned": bool(row["pinned"]),
            "created_at": row["created_at"],
            "expires_at": row["expires_at"],
        }


def list_inboxes(db_path: str, query: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
    now = int(time.time())
    clauses = ["(i.pinned = 1 OR i.expires_at > ?)"]
    params: list[Any] = [now, now]
    if query:
        clauses.append("(i.email LIKE ? OR i.domain LIKE ?)")
        like = f"%{query.strip().lower()}%"
        params.extend([like, like])
    where = "WHERE " + " AND ".join(clauses)
    params.append(max(1, min(limit, 200)))

    with get_conn(db_path) as conn:
        rows = conn.execute(
            f"""
            SELECT
                i.email, i.domain, i.pinned, i.created_at, i.expires_at,
                COUNT(m.id) AS msg_count,
                COALESCE(SUM(CASE WHEN m.is_read = 0 THEN 1 ELSE 0 END), 0) AS unread_count
            FROM inboxes i
            LEFT JOIN messages m ON m.recipient = i.email AND m.expires_at > ?
            {where}
            GROUP BY i.email
            ORDER BY i.pinned DESC, i.created_at DESC
            LIMIT ?
            """,
            params,
        ).fetchall()
        return [
            {
                "email": r["email"],
                "domain": r["domain"],
                "pinned": bool(r["pinned"]),
                "created_at": r["created_at"],
                "expires_at": r["expires_at"],
                "msg_count": r["msg_count"],
                "unread_count": r["unread_count"],
            }
            for r in rows
        ]


def set_inbox_pinned(
    db_path: str,
    email_addr: str,
    pinned: bool,
    retention_hours: int = 24,
) -> dict[str, Any] | None:
    clean = email_addr.strip().lower()
    now = int(time.time())
    with get_conn(db_path) as conn:
        if pinned:
            cur = conn.execute("UPDATE inboxes SET pinned = 1 WHERE email = ?", (clean,))
        else:
            cur = conn.execute(
                "UPDATE inboxes SET pinned = 0, expires_at = MAX(expires_at, ?) WHERE email = ?",
                (now + retention_hours * 3600, clean),
            )
        if cur.rowcount == 0:
            return None
        row = conn.execute(
            "SELECT email, domain, pinned, created_at, expires_at FROM inboxes WHERE email = ?", (clean,)
        ).fetchone()
        return {
            "email": row["email"],
            "domain": row["domain"],
            "pinned": bool(row["pinned"]),
            "created_at": row["created_at"],
            "expires_at": row["expires_at"],
        }


def delete_inbox(db_path: str, email_addr: str) -> bool:
    clean = email_addr.strip().lower()
    with get_conn(db_path) as conn:
        conn.execute("DELETE FROM messages WHERE recipient = ?", (clean,))
        cur = conn.execute("DELETE FROM inboxes WHERE email = ?", (clean,))
        return cur.rowcount > 0


def get_retention_hours(db_path: str, default_hours: int = 24) -> int:
    with get_conn(db_path) as conn:
        row = conn.execute("SELECT value FROM settings WHERE key = 'retention_hours'").fetchone()
        if not row:
            return default_hours
        try:
            return int(row["value"])
        except ValueError:
            return default_hours


def set_retention_hours(db_path: str, hours: int, apply_existing: bool = False) -> dict[str, int]:
    now = int(time.time())
    new_exp = now + hours * 3600
    updated_inboxes = 0
    updated_messages = 0
    with get_conn(db_path) as conn:
        conn.execute(
            """
            INSERT INTO settings (key, value) VALUES ('retention_hours', ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value
            """,
            (str(hours),),
        )
        if apply_existing:
            cur_i = conn.execute(
                "UPDATE inboxes SET expires_at = ? WHERE pinned = 0 AND expires_at > ?",
                (new_exp, now),
            )
            updated_inboxes = cur_i.rowcount
            cur_m = conn.execute(
                "UPDATE messages SET expires_at = ? WHERE expires_at > ?",
                (new_exp, now),
            )
            updated_messages = cur_m.rowcount
    return {
        "retention_hours": hours,
        "updated_inboxes": updated_inboxes,
        "updated_messages": updated_messages,
    }


def check_db_health(db_path: str) -> bool:
    with get_conn(db_path) as conn:
        conn.execute("SELECT 1").fetchone()
    return True


def get_stats(db_path: str) -> dict[str, Any]:
    now = int(time.time())
    with get_conn(db_path) as conn:
        total = conn.execute("SELECT COUNT(*) AS c FROM messages WHERE expires_at > ?", (now,)).fetchone()["c"]
        with_otp = conn.execute(
            "SELECT COUNT(*) AS c FROM messages WHERE expires_at > ? AND otp_code IS NOT NULL", (now,)
        ).fetchone()["c"]
    db_size = os.path.getsize(db_path) if os.path.exists(db_path) else 0
    return {"active_messages": total, "messages_with_otp": with_otp, "db_size_bytes": db_size}
