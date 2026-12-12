"""Unit tests for CFMail parser, sanitizer, AES-256-GCM crypto, domains, and strict expiry."""

import os
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from app import cloudflare as cf_mod
from app.crypto import decrypt_value, encrypt_value
from app.db import (
    add_domain,
    cleanup_expired,
    delete_domain,
    delete_inbox,
    get_inbox_message_expiry,
    get_message,
    get_retention_hours,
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
from app.parser import parse_raw_email, pick_magic_link


class TestCFMail(unittest.TestCase):
    def test_keyword_otp_plain(self):
        raw = (
            b"From: noreply@example.com\r\n"
            b"To: test123@mail.example.com\r\n"
            b"Subject: Your Verification Code\r\n"
            b"Message-ID: <msg-1@example.com>\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
            b"Hello, your verification code is 492817. It expires in 10 minutes.\r\n"
        )
        parsed = parse_raw_email(raw)
        self.assertEqual(parsed.recipient, "test123@mail.example.com")
        self.assertEqual(parsed.domain, "mail.example.com")
        self.assertEqual(parsed.otp_code, "492817")
        self.assertEqual(len(parsed.message_id_hash), 64)

    def test_html_sanitizer_blocks_script_and_tracking_pixel(self):
        raw = (
            b"From: security@service.example\r\n"
            b"To: alice@otp.example.org\r\n"
            b"Subject: Login OTP\r\n"
            b"Content-Type: text/html; charset=utf-8\r\n\r\n"
            b"<html><body><script>alert(1)</script>"
            b"<img src='https://evil.tracker.example/open.gif' width='1' height='1'>"
            b"<p>Kode konfirmasi Anda: <strong>839201</strong></p>"
            b"<a href='https://service.example/verify?t=abc'>Verify</a></body></html>\r\n"
        )
        parsed = parse_raw_email(raw)
        self.assertEqual(parsed.otp_code, "839201")
        self.assertNotIn("<script>", parsed.html_body)
        self.assertNotIn("https://evil.tracker.example/open.gif", parsed.html_body)
        self.assertIn("data:image/gif;base64,", parsed.html_body)
        self.assertIn("https://service.example/verify?t=abc", parsed.links)

    def test_envelope_overrides_header_to(self):
        raw = (
            b"From: Service <sender@example.com>\r\n"
            b"To: undisclosed-recipients:;\r\n"
            b"Subject: OTP 551029\r\n\r\n"
            b"Use 551029 to sign in.\r\n"
        )
        parsed = parse_raw_email(
            raw,
            envelope_to="catch@auth.example.net",
            envelope_from="bounce+12345@mg.example.com",
        )
        self.assertEqual(parsed.recipient, "catch@auth.example.net")
        self.assertEqual(parsed.domain, "auth.example.net")
        # Human-readable From header is preferred over VERP bounce envelope_from
        self.assertEqual(parsed.sender, "sender@example.com")
        self.assertEqual(parsed.otp_code, "551029")

    def test_magic_link_detection_and_html_unescape(self):
        raw = (
            b"From: App Team <no-reply@service.example>\r\n"
            b"To: alex@mail.example.com\r\n"
            b"Subject: Your login link\r\n"
            b"Content-Type: multipart/alternative; boundary=\"b1\"\r\n\r\n"
            b"--b1\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
            b"Service: https://service.example\r\n"
            b"Visit https://service.example/auth/session/alex@mail.example.com?expires=1796993521&signature=07c0487b9e2581843049c7784027\r\n"
            b"Unsubscribe: https://service.example/unsubscribe?id=1\r\n"
            b"--b1\r\nContent-Type: text/html; charset=utf-8\r\n\r\n"
            b"<html><body>"
            b"<a href=\"https://service.example\">Home</a>"
            b"<a href=\"https://service.example/auth/session/alex@mail.example.com?expires=1796993521&amp;signature=07c0487b9e2581843049c7784027\">Log in</a>"
            b"</body></html>\r\n--b1--\r\n"
        )
        parsed = parse_raw_email(raw, envelope_from="bounce+834ce3@mg.service.example")
        expected = "https://service.example/auth/session/alex@mail.example.com?expires=1796993521&signature=07c0487b9e2581843049c7784027"
        self.assertEqual(parsed.sender, "no-reply@service.example")
        self.assertEqual(parsed.links[0], expected)
        self.assertEqual(pick_magic_link(parsed.links, parsed.subject, parsed.text_body), expected)
        self.assertEqual(len([u for u in parsed.links if "auth/session" in u]), 1)

    def test_pixel_guard_and_inline_cid_images(self):
        tiny_png_b64 = b"iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
        raw = (
            b"From: news@service.example\r\n"
            b"To: alex@mail.example.com\r\n"
            b"Subject: Welcome\r\n"
            b"Content-Type: multipart/related; boundary=\"rel1\"\r\n\r\n"
            b"--rel1\r\nContent-Type: text/html; charset=utf-8\r\n\r\n"
            b"<html><body>"
            b"<img src=\"cid:logo123\" alt=\"Logo\">"
            b"<img src=\"https://cdn.service.example/banner.png\" width=\"600\" height=\"200\" alt=\"Banner\">"
            b"<img src=\"https://tracker.service.example/open.gif\" width=\"1\" height=\"1\">"
            b"</body></html>\r\n"
            b"--rel1\r\nContent-Type: image/png\r\nContent-Transfer-Encoding: base64\r\nContent-ID: <logo123>\r\n\r\n"
            + tiny_png_b64 +
            b"\r\n--rel1--\r\n"
        )
        parsed = parse_raw_email(raw)
        # Inline CID resolved to safe data URI immediately
        self.assertIn("data:image/png;base64,", parsed.html_body)
        # Tracking pixel permanently destroyed (not even in data-cfmail-src)
        self.assertNotIn("tracker.service.example/open.gif", parsed.html_body)
        # Real content image blocked by default but preserved in data-cfmail-src for 1-tap toggle
        self.assertIn('data-cfmail-src="https://cdn.service.example/banner.png"', parsed.html_body)

    def test_html_css_preserved_safely_and_boilerplate_links_filtered(self):
        raw = (
            b"From: App <app@service.example>\r\n"
            b"To: alex@mail.example.com\r\n"
            b"Subject: Your login link\r\n"
            b"Content-Type: text/html; charset=utf-8\r\n\r\n"
            b'<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" '
            b'"http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">\r\n'
            b'<html xmlns="http://www.w3.org/1999/xhtml"><head><style>'
            b".logo { width: 64px; height: 64px; background-image: url(https://evil.tracker/css.gif); }"
            b"@import url('https://evil.tracker/a.css');"
            b"</style></head><body>"
            b'<img class="logo" style="width: 64px; background: url(https://evil.tracker/inline.gif)" '
            b'src="https://service.example/assets/favicon.png">'
            b'<a href="https://service.example/auth/session/alex?signature=abc12345">Log in</a>'
            b"</body></html>\r\n"
        )
        parsed = parse_raw_email(raw)
        # Safe CSS sizing preserved, malicious CSS url()/@import stripped
        self.assertIn(".logo", parsed.html_body)
        self.assertIn("width: 64px", parsed.html_body)
        self.assertNotIn("evil.tracker", parsed.html_body)
        self.assertNotIn("@import", parsed.html_body)
        # DOCTYPE w3.org & favicon.png excluded from clickable links
        self.assertEqual(
            parsed.links,
            ["https://service.example/auth/session/alex?signature=abc12345"],
        )

    def test_indonesian_connector_otp_with_year(self):
        raw = (
            b"From: no-reply@app.example\r\n"
            b"To: user@mail.example.com\r\n"
            b"Subject: Info Keamanan 2026\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
            b"Kode OTP kamu untuk login adalah 774411. Berlaku 5 menit.\r\n"
        )
        parsed = parse_raw_email(raw)
        self.assertEqual(parsed.otp_code, "774411")

    def test_aes_gcm_roundtrip(self):
        key = os.urandom(32)
        enc = encrypt_value(key, "secret-otp-998877")
        self.assertTrue(enc.startswith("enc:v1:"))
        self.assertEqual(decrypt_value(key, enc), "secret-otp-998877")
        self.assertEqual(decrypt_value(key, "legacy-plain"), "legacy-plain")

    def test_dynamic_domains_crud(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "test.db")
            init_db(db_path, ("mail.example.com", "otp.example.org"))
            self.assertEqual(
                [d["domain"] for d in list_domains(db_path)],
                ["mail.example.com", "otp.example.org"],
            )
            add_domain(db_path, "auth.example.net", zone_id="zone123")
            self.assertIn("auth.example.net", [d["domain"] for d in list_domains(db_path)])
            self.assertTrue(delete_domain(db_path, "auth.example.net"))
            self.assertNotIn("auth.example.net", [d["domain"] for d in list_domains(db_path)])

    def test_inboxes_sync_pin_delete(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "test.db")
            init_db(db_path, ("mail.example.com",))
            upsert_inbox(db_path, "a@mail.example.com")
            upsert_inbox(db_path, "b@mail.example.com")
            set_inbox_pinned(db_path, "a@mail.example.com", True)
            items = list_inboxes(db_path)
            self.assertEqual(items[0]["email"], "a@mail.example.com")
            self.assertTrue(items[0]["pinned"])
            self.assertTrue(delete_inbox(db_path, "b@mail.example.com"))
            self.assertEqual(len(list_inboxes(db_path)), 1)

    def test_retention_setting_and_apply_existing(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "test.db")
            init_db(db_path, ("mail.example.com",), default_retention_hours=24)
            self.assertEqual(get_retention_hours(db_path), 24)
            parsed = parse_raw_email(
                b"From: a@example.com\r\nTo: x@mail.example.com\r\nSubject: Hi\r\n\r\nCode 123456"
            )
            insert_message(db_path, parsed, 24, b"")
            res = set_retention_hours(db_path, 720, apply_existing=True)
            self.assertEqual(res["retention_hours"], 720)
            self.assertEqual(res["updated_messages"], 1)
            self.assertEqual(get_retention_hours(db_path), 720)

    def test_strict_active_and_pinned_survives_expiry(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "test.db")
            init_db(db_path, ("mail.example.com",), default_retention_hours=24)
            self.assertFalse(is_inbox_active(db_path, "unknown@mail.example.com"))
            upsert_inbox(db_path, "temp@mail.example.com", retention_hours=24)
            upsert_inbox(db_path, "vip@mail.example.com", retention_hours=24)
            set_inbox_pinned(db_path, "vip@mail.example.com", True)
            conn = sqlite3.connect(db_path)
            conn.execute("UPDATE inboxes SET expires_at = 1")
            conn.commit()
            conn.close()
            cleanup_expired(db_path)
            self.assertFalse(is_inbox_active(db_path, "temp@mail.example.com"))
            self.assertTrue(is_inbox_active(db_path, "vip@mail.example.com"))

    def test_per_address_independent_expiry(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "test.db")
            init_db(db_path, ("mail.example.com",), default_retention_hours=720)
            month_addr = upsert_inbox(db_path, "long@mail.example.com", retention_hours=720)
            set_retention_hours(db_path, 24, apply_existing=False)
            day_addr = upsert_inbox(db_path, "short@mail.example.com", retention_hours=24)
            msg_exp = get_inbox_message_expiry(db_path, "long@mail.example.com", fallback_hours=24)
            self.assertEqual(msg_exp, month_addr["expires_at"])
            self.assertGreater(month_addr["expires_at"] - day_addr["expires_at"], 25 * 86400)

    def test_unread_messages_filter(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "test.db")
            init_db(db_path, ("mail.example.com",), default_retention_hours=24)
            p1 = parse_raw_email(
                b"From: a@example.com\r\nTo: one@mail.example.com\r\nSubject: First\r\nMessage-ID: <u1@ex>\r\n\r\nCode 111222"
            )
            p2 = parse_raw_email(
                b"From: b@example.com\r\nTo: two@mail.example.com\r\nSubject: Second\r\nMessage-ID: <u2@ex>\r\n\r\nCode 333444"
            )
            m1, _ = insert_message(db_path, p1, 24, b"")
            insert_message(db_path, p2, 24, b"")
            self.assertEqual(len(list_messages(db_path, b"", unread_only=True)), 2)
            get_message(db_path, m1["id"], b"", mark_read=True)
            unread = list_messages(db_path, b"", unread_only=True)
            self.assertEqual(len(unread), 1)
            self.assertEqual(unread[0]["recipient"], "two@mail.example.com")

    def test_mark_messages_read_scoped_and_all(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "test.db")
            init_db(db_path, ("mail.example.com", "otp.example.org"), default_retention_hours=24)
            for idx, rcpt in enumerate(
                ("one@mail.example.com", "one@mail.example.com", "two@otp.example.org"),
                start=1,
            ):
                p = parse_raw_email(
                    f"From: s@example.com\r\nTo: {rcpt}\r\nSubject: Msg {idx}\r\nMessage-ID: <mr-{idx}@ex>\r\n\r\nCode 10000{idx}".encode()
                )
                insert_message(db_path, p, 24, b"")

            self.assertEqual(len(list_messages(db_path, b"", unread_only=True)), 3)
            self.assertEqual(mark_messages_read(db_path, recipient="one@mail.example.com"), 2)
            self.assertEqual(len(list_messages(db_path, b"", unread_only=True)), 1)
            self.assertEqual(mark_messages_read(db_path), 1)
            self.assertEqual(len(list_messages(db_path, b"", unread_only=True)), 0)
            self.assertEqual(mark_messages_read(db_path), 0)

    def test_cloudflare_auto_scan_active_zones(self):
        pages = [
            {
                "success": True,
                "result": [
                    {"id": "z2", "name": "otp.example.org", "status": "active", "paused": False},
                    {"id": "z_pend", "name": "pending.example.com", "status": "pending", "paused": False},
                    {"id": "z_pause", "name": "paused.example.com", "status": "active", "paused": True},
                ],
                "result_info": {"page": 1, "total_pages": 2},
            },
            {
                "success": True,
                "result": [
                    {"id": "z1", "name": "auth.example.net", "status": "active", "paused": False},
                ],
                "result_info": {"page": 2, "total_pages": 2},
            },
        ]
        with patch.object(cf_mod, "_load_cf_token", return_value="dummy-token"), patch.object(
            cf_mod, "_cf_request", side_effect=pages
        ):
            zones = cf_mod.list_active_cloudflare_zones()

        self.assertEqual(
            zones,
            [
                {"domain": "auth.example.net", "zone_id": "z1", "status": "active"},
                {"domain": "otp.example.org", "zone_id": "z2", "status": "active"},
            ],
        )


if __name__ == "__main__":
    unittest.main()
