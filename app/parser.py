"""MIME email parser, HTML sanitizer, and OTP/link extractor for CFMail."""

from __future__ import annotations

import email
import hashlib
import html
import re
from dataclasses import dataclass
from email import policy
from email.message import EmailMessage
from email.utils import parseaddr

import nh3

_TAG_RE = re.compile(r"<[^>]+>")
_STYLE_SCRIPT_RE = re.compile(r"<(script|style)\b[^>]*>.*?</\1>", re.IGNORECASE | re.DOTALL)
_WHITESPACE_RE = re.compile(r"[ \t]+")

_KEYWORD_OTP_RE = re.compile(
    r"(?:otp|kode|code|pin|passcode|verif(?:ication|ikasi)|token|security\s+code|konfirmasi)"
    r"(?:\s+(?:is|adalah|anda|kamu|your|untuk|for|login))*"
    r"[^\dA-Za-z\n]{0,20}(?:is|adalah|:)?[^\dA-Za-z\n]{0,10}"
    r"\b([0-9]{4,8}|[A-Z0-9]{6,8})\b",
    re.IGNORECASE,
)
_STANDALONE_DIGIT_OTP_RE = re.compile(r"(?<![#\d./-])\b(\d{4,8})\b(?![\d./-])")
_URL_RE = re.compile(r"https?://[^\s<>\"'\)\]]+", re.IGNORECASE)

_MAX_MIME_PARTS = 50
_TRANSPARENT_GIF = "data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7"
_ALLOWED_TAGS = {
    "a", "abbr", "b", "blockquote", "br", "code", "div", "em", "h1", "h2", "h3",
    "h4", "hr", "i", "img", "li", "ol", "p", "pre", "span", "strong", "table",
    "tbody", "td", "th", "thead", "tr", "u", "ul",
}
_ALLOWED_ATTRS = {
    "a": {"href", "title"},
    "img": {"alt", "src", "width", "height"},
    "td": {"colspan", "rowspan"},
    "th": {"colspan", "rowspan"},
}


@dataclass
class ParsedEmail:
    message_id_hash: str
    sender: str
    recipient: str
    domain: str
    subject: str
    text_body: str
    html_body: str
    otp_code: str | None
    links: list[str]


def _sanitize_html(raw_html: str) -> str:
    """Sanitize HTML and block external tracking pixels in <img> tags."""
    def _filter_attr(tag: str, attr: str, value: str) -> str | None:
        if tag == "img" and attr == "src":
            if value.strip().lower().startswith(("http://", "https://", "//")):
                return _TRANSPARENT_GIF
        return value

    return nh3.clean(
        raw_html,
        tags=_ALLOWED_TAGS,
        attributes=_ALLOWED_ATTRS,
        attribute_filter=_filter_attr,
        url_schemes={"http", "https", "mailto", "data"},
        link_rel="noopener noreferrer nofollow",
    )


def _html_to_text(raw_html: str) -> str:
    cleaned = _STYLE_SCRIPT_RE.sub(" ", raw_html)
    cleaned = re.sub(r"<(br|p|div|li|tr|h[1-6])\b[^>]*>", "\n", cleaned, flags=re.IGNORECASE)
    cleaned = _TAG_RE.sub(" ", cleaned)
    cleaned = html.unescape(cleaned)
    lines = [_WHITESPACE_RE.sub(" ", line).strip() for line in cleaned.splitlines()]
    return "\n".join(line for line in lines if line)


def _is_plausible_otp(candidate: str) -> bool:
    if candidate.isdigit():
        if len(candidate) == 4 and 1990 <= int(candidate) <= 2035:
            return False
        return True
    return any(ch.isdigit() for ch in candidate)


def extract_otp(subject: str, text_body: str, html_body: str) -> str | None:
    """Extract the most likely OTP / verification code from subject and body."""
    plain = text_body or (_html_to_text(html_body) if html_body else "")
    combined = f"{subject}\n{plain}"

    for match in _KEYWORD_OTP_RE.finditer(combined):
        code = match.group(1).strip()
        if _is_plausible_otp(code):
            return code

    candidates = [m.group(1) for m in _STANDALONE_DIGIT_OTP_RE.finditer(combined)]
    for length in (6, 5, 4, 7, 8):
        for code in candidates:
            if len(code) == length and _is_plausible_otp(code):
                return code
    return None


def extract_links(text_body: str, html_body: str) -> list[str]:
    """Extract unique HTTP/HTTPS URLs from email body."""
    seen: set[str] = set()
    links: list[str] = []
    for source in (text_body, html_body):
        if not source:
            continue
        for url in _URL_RE.findall(source):
            cleaned = url.rstrip(".,;:!?")
            if cleaned not in seen:
                seen.add(cleaned)
                links.append(cleaned)
                if len(links) >= 20:
                    return links
    return links


def parse_raw_email(
    raw_bytes: bytes,
    envelope_to: str | None = None,
    envelope_from: str | None = None,
) -> ParsedEmail:
    """Parse raw RFC822 email bytes into structured fields, sanitize HTML, and extract OTP."""
    msg: EmailMessage = email.message_from_bytes(raw_bytes, policy=policy.default)

    _, header_from = parseaddr(str(msg.get("From", "")))
    sender = (envelope_from or header_from or "unknown").strip().lower()

    _, header_to = parseaddr(str(msg.get("To", "")))
    recipient = (envelope_to or header_to or "unknown").strip().lower()
    domain = recipient.split("@", 1)[1] if "@" in recipient else ""

    subject = str(msg.get("Subject", "")).strip()
    raw_msg_id = str(msg.get("Message-ID", "")).strip()
    dedup_seed = f"{recipient}|{raw_msg_id}".encode("utf-8") if raw_msg_id else (
        recipient.encode("utf-8") + b"|" + raw_bytes
    )
    message_id_hash = hashlib.sha256(dedup_seed).hexdigest()

    text_parts: list[str] = []
    html_parts: list[str] = []

    if msg.is_multipart():
        part_count = 0
        for part in msg.walk():
            part_count += 1
            if part_count > _MAX_MIME_PARTS:
                break
            if part.get_content_maintype() == "multipart":
                continue
            disp = str(part.get("Content-Disposition", "")).lower()
            if "attachment" in disp:
                continue
            ctype = part.get_content_type()
            try:
                content = part.get_content()
            except Exception:
                payload = part.get_payload(decode=True) or b""
                charset = part.get_content_charset() or "utf-8"
                content = payload.decode(charset, errors="replace")
            if not isinstance(content, str):
                continue
            if ctype == "text/plain":
                text_parts.append(content)
            elif ctype == "text/html":
                html_parts.append(content)
    else:
        ctype = msg.get_content_type()
        try:
            content = msg.get_content()
        except Exception:
            payload = msg.get_payload(decode=True) or b""
            charset = msg.get_content_charset() or "utf-8"
            content = payload.decode(charset, errors="replace")
        if isinstance(content, str):
            if ctype == "text/html":
                html_parts.append(content)
            else:
                text_parts.append(content)

    raw_html = "\n".join(html_parts).strip()
    text_body = "\n".join(text_parts).strip()
    if not text_body and raw_html:
        text_body = _html_to_text(raw_html)

    otp_code = extract_otp(subject, text_body, raw_html)
    links = extract_links(text_body, raw_html)
    safe_html = _sanitize_html(raw_html) if raw_html else ""

    return ParsedEmail(
        message_id_hash=message_id_hash,
        sender=sender,
        recipient=recipient,
        domain=domain,
        subject=subject,
        text_body=text_body,
        html_body=safe_html,
        otp_code=otp_code,
        links=links,
    )
