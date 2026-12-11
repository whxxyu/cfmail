"""Unit tests for CFMail parser, sanitizer, AES-256-GCM crypto, domains, and strict expiry."""

import os
import sqlite3
import tempfile
import unittest

from app.crypto import decrypt_value, encrypt_value
from app.db import (
    add_domain,
    cleanup_expired,
    delete_domain,
    delete_inbox,
    get_inbox_message_expiry,
    get_retention_hours,
    init_db,
    insert_message,
    is_inbox_active,
    list_domains,
    list_inboxes,
    set_inbox_pinned,
    set_retention_hours,
    upsert_inbox,
)
from app.parser import parse_raw_email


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
            b"From: sender@example.com\r\n"
            b"To: undisclosed-recipients:;\r\n"
            b"Subject: OTP 551029\r\n\r\n"
            b"Use 551029 to sign in.\r\n"
        )
        parsed = parse_raw_email(
            raw, envelope_to="catch@auth.example.net", envelope_from="bounce@example.com"
        )
        self.assertEqual(parsed.recipient, "catch@auth.example.net")
        self.assertEqual(parsed.domain, "auth.example.net")
        self.assertEqual(parsed.sender, "bounce@example.com")
        self.assertEqual(parsed.otp_code, "551029")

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


if __name__ == "__main__":
    unittest.main()
