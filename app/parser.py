"""MIME email parser, HTML/CSS sanitizer, OTP/magic-link extractor, and Pixel Guard for CFMail."""

from __future__ import annotations

import base64
import email
import hashlib
import html
import re
from dataclasses import dataclass
from email import policy
from email.message import EmailMessage
from email.utils import parseaddr
from urllib.parse import urlparse

import nh3

_TAG_RE = re.compile(r"<[^>]+>")
_STYLE_SCRIPT_RE = re.compile(r"<(script|style)\b[^>]*>.*?</\1>", re.IGNORECASE | re.DOTALL)
_STYLE_BLOCK_RE = re.compile(r"<style\b[^>]*>(.*?)</style>", re.IGNORECASE | re.DOTALL)
_WHITESPACE_RE = re.compile(r"[ \t]+")
_IMG_TAG_RE = re.compile(r"<img\b[^>]*>", re.IGNORECASE)
_ATTR_RE = re.compile(r"""([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))""")

_CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_CSS_DANGEROUS_AT_RE = re.compile(r"@(?:import|charset|namespace)\b[^;]*;?", re.IGNORECASE)
_CSS_DANGEROUS_VAL_RE = re.compile(
    r"(?:url\s*\(|expression\s*\(|javascript:|vbscript:|behavior\s*:|-moz-binding|@import)",
    re.IGNORECASE,
)
_CSS_FIXED_POS_RE = re.compile(r"position\s*:\s*fixed\b", re.IGNORECASE)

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
_MAX_INLINE_IMAGE_BYTES = 2 * 1024 * 1024  # 2 MB total inline/attached images per email
_MAX_STYLE_BYTES = 32 * 1024
_ALLOWED_INLINE_IMG_TYPES = {"image/png", "image/jpeg", "image/gif", "image/webp"}
_TRANSPARENT_GIF = "data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7"

_COMMON_ATTRS = {"class", "style", "align", "valign", "bgcolor", "width", "height", "dir"}
_ALLOWED_TAGS = {
    "a", "abbr", "article", "b", "blockquote", "br", "center", "code", "div", "em",
    "footer", "h1", "h2", "h3", "h4", "h5", "h6", "header", "hr", "i", "img", "li",
    "main", "ol", "p", "pre", "section", "small", "span", "strong", "sub", "sup",
    "table", "tbody", "td", "tfoot", "th", "thead", "tr", "u", "ul",
}
_ALLOWED_ATTRS = {
    "a": _COMMON_ATTRS | {"href", "title"},
    "img": _COMMON_ATTRS | {"alt", "src", "data-cfmail-src", "border"},
    "table": _COMMON_ATTRS | {"cellpadding", "cellspacing", "border", "role"},
    "tr": _COMMON_ATTRS,
    "td": _COMMON_ATTRS | {"colspan", "rowspan"},
    "th": _COMMON_ATTRS | {"colspan", "rowspan"},
    "div": _COMMON_ATTRS,
    "p": _COMMON_ATTRS,
    "span": _COMMON_ATTRS,
    "h1": _COMMON_ATTRS,
    "h2": _COMMON_ATTRS,
    "h3": _COMMON_ATTRS,
    "h4": _COMMON_ATTRS,
    "h5": _COMMON_ATTRS,
    "h6": _COMMON_ATTRS,
    "ul": _COMMON_ATTRS,
    "ol": _COMMON_ATTRS,
    "li": _COMMON_ATTRS,
    "blockquote": _COMMON_ATTRS,
    "pre": _COMMON_ATTRS,
    "code": _COMMON_ATTRS,
    "hr": _COMMON_ATTRS,
    "center": _COMMON_ATTRS,
    "header": _COMMON_ATTRS,
    "footer": _COMMON_ATTRS,
    "section": _COMMON_ATTRS,
    "article": _COMMON_ATTRS,
    "main": _COMMON_ATTRS,
    "strong": _COMMON_ATTRS,
    "b": _COMMON_ATTRS,
    "em": _COMMON_ATTRS,
    "i": _COMMON_ATTRS,
    "small": _COMMON_ATTRS,
}

_ASSET_EXT_RE = re.compile(
    r"\.(?:png|jpe?g|gif|svg|webp|ico|bmp|css|js|mjs|woff2?|ttf|eot|pdf|zip|mp4|mp3|dtd|xsd|xml)(?:$|\?)",
    re.IGNORECASE,
)
_BOILERPLATE_HOSTS = {
    "w3.org", "www.w3.org",
    "schemas.microsoft.com", "schemas.openxmlformats.org", "purl.org",
    "ns.adobe.com",
}
_TRACKER_URL_RE = re.compile(
    r"(?:/open(?:\.gif|\.png|\.php)?|/pixel|/beacon|/wf/open|/track/open|/o\.gif|/1x1\b|mailtrack)",
    re.IGNORECASE,
)
_IGNORED_PATH_RE = re.compile(
    r"(?:unsubscribe|opt[-_]?out|preferences|privacy|terms|tos\b|policy|legal|"
    r"cookies|help|support|contact|about|blog|pricing|status|careers|feedback|faq)",
    re.IGNORECASE,
)
_SOCIAL_HOSTS = {
    "twitter.com", "x.com", "facebook.com", "fb.com", "instagram.com",
    "linkedin.com", "youtube.com", "youtu.be", "tiktok.com", "discord.gg",
    "t.me", "whatsapp.com", "threads.net",
}
_MAGIC_PATH_RE = re.compile(
    r"(?:auth|login|log-in|signin|sign-in|session|magic|verif(?:y|ication)|"
    r"confirm(?:ation)?|activat(?:e|ion)|validate|callback|sso|oauth|"
    r"reset|recover(?:y)?|password|invit(?:e|ation)|accept|approve|authoriz(?:e|ation)|"
    r"redeem|claim|onboard|token|otp|2fa|mfa|check-in)",
    re.IGNORECASE,
)
_MAGIC_QUERY_RE = re.compile(
    r"(?:^|&)(?:token|signature|sig|code|key|secret|hash|nonce|ticket|session|"
    r"auth|magic|verify|oobcode|access_token|id_token|action_token|expires|t)=",
    re.IGNORECASE,
)
_LONG_TOKEN_SEG_RE = re.compile(r"/(?=[A-Za-z0-9._~-]{20,})(?=.*[A-Za-z])(?=.*\d)[A-Za-z0-9._~-]+")
_MAGIC_CONTEXT_RE = re.compile(
    r"(?:magic\s*link|login\s*link|sign[\s-]*in|log[\s-]*in|verify|verifikasi|"
    r"confirm|konfirmasi|activate|aktivasi|reset\s*password|click\s*(?:here|the\s*button|below)|klik\s*tautan)",
    re.IGNORECASE,
)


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


def _sanitize_inline_style(style_val: str) -> str | None:
    """Keep safe inline CSS declarations while stripping url(), expression(), and fixed overlays."""
    cleaned = _CSS_COMMENT_RE.sub("", style_val or "").strip()
    if not cleaned:
        return None
    safe_decls: list[str] = []
    for decl in cleaned.split(";"):
        part = decl.strip()
        if not part or ":" not in part:
            continue
        if _CSS_DANGEROUS_VAL_RE.search(part) or _CSS_FIXED_POS_RE.search(part):
            continue
        safe_decls.append(part)
    return "; ".join(safe_decls) if safe_decls else None


def _sanitize_css_block(css_text: str) -> str:
    """Strip external url() fetches, @import, script tricks, and fixed overlays from <style> blocks."""
    cleaned = _CSS_COMMENT_RE.sub("", css_text or "")
    cleaned = cleaned.replace("<", "").replace(">", "")
    cleaned = _CSS_DANGEROUS_AT_RE.sub("", cleaned)
    # Remove any single declaration containing url(...), expression(...), etc.
    cleaned = re.sub(
        r"[a-zA-Z-]+\s*:\s*[^;{}]*(?:url\s*\(|expression\s*\(|javascript:|vbscript:|behavior|-moz-binding)[^;{}]*;?",
        "",
        cleaned,
        flags=re.IGNORECASE,
    )
    cleaned = _CSS_FIXED_POS_RE.sub("position: relative", cleaned)
    return cleaned.strip()[:_MAX_STYLE_BYTES]


def _is_tracking_pixel(src: str, width: str | None, height: str | None) -> bool:
    """Detect 1x1 or explicit open-tracking pixel images that must stay permanently blocked."""
    for dim in (width, height):
        if dim is not None:
            digits = re.sub(r"[^0-9]", "", dim.strip())
            if digits.isdigit() and int(digits) <= 2:
                return True
    if _TRACKER_URL_RE.search(src):
        return True
    return False


def _rewrite_img_tags(sanitized_html: str) -> str:
    """Block external <img> loads by default (Pixel Guard); keep non-pixel URLs in data-cfmail-src."""
    def _replace(match: re.Match[str]) -> str:
        tag = match.group(0)
        attrs: dict[str, str] = {}
        for am in _ATTR_RE.finditer(tag):
            key = am.group(1).lower()
            val = html.unescape(
                am.group(2)
                if am.group(2) is not None
                else (am.group(3) if am.group(3) is not None else (am.group(4) or ""))
            )
            attrs[key] = val

        src = attrs.get("src", "").strip()
        if not src:
            return tag

        low = src.lower()
        if low.startswith(("http://", "https://", "//")):
            full_url = f"https:{src}" if low.startswith("//") else src
            is_pixel = _is_tracking_pixel(full_url, attrs.get("width"), attrs.get("height"))
            attrs["src"] = _TRANSPARENT_GIF
            attrs.pop("data-cfmail-src", None)
            if not is_pixel and full_url.lower().startswith(("http://", "https://")):
                attrs["data-cfmail-src"] = full_url
        elif not low.startswith("data:image/"):
            attrs["src"] = _TRANSPARENT_GIF
            attrs.pop("data-cfmail-src", None)

        rendered = " ".join(f'{k}="{html.escape(v, quote=True)}"' for k, v in attrs.items())
        return f"<img {rendered}>"

    return _IMG_TAG_RE.sub(_replace, sanitized_html)


def _sanitize_html(raw_html: str) -> str:
    """Sanitize HTML with nh3, preserve safe email CSS, and enforce Pixel Guard on external images."""
    style_blocks: list[str] = []
    for sm in _STYLE_BLOCK_RE.finditer(raw_html):
        safe_css = _sanitize_css_block(sm.group(1))
        if safe_css:
            style_blocks.append(safe_css)

    def _filter_attr(tag: str, attr: str, value: str) -> str | None:
        if attr == "style":
            return _sanitize_inline_style(value)
        return value

    cleaned = nh3.clean(
        raw_html,
        tags=_ALLOWED_TAGS,
        attributes=_ALLOWED_ATTRS,
        attribute_filter=_filter_attr,
        url_schemes={"http", "https", "mailto", "data"},
        link_rel="noopener noreferrer nofollow",
    )
    cleaned = _rewrite_img_tags(cleaned)
    if style_blocks:
        merged_css = "\n".join(style_blocks)[:_MAX_STYLE_BYTES]
        cleaned = f"<style>{merged_css}</style>\n{cleaned}"
    return cleaned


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


def _is_non_clickable_link(url: str) -> bool:
    """Filter out XML/XHTML DOCTYPE namespaces and image/static asset URLs from clickable link lists."""
    try:
        parsed = urlparse(url)
    except Exception:
        return True
    host = parsed.netloc.lower().split(":")[0]
    if not host or host in _BOILERPLATE_HOSTS or any(host.endswith(f".{h}") for h in _BOILERPLATE_HOSTS):
        return True
    if _ASSET_EXT_RE.search(parsed.path or ""):
        return True
    return False


def clean_link_list(links: list[str]) -> list[str]:
    """Unescape HTML entities, strip boilerplate/asset URLs, and deduplicate links."""
    seen: set[str] = set()
    cleaned_list: list[str] = []
    for raw in links:
        if not isinstance(raw, str):
            continue
        url = html.unescape(raw).strip().rstrip(".,;:!?")
        if not url.lower().startswith(("http://", "https://")):
            continue
        if _is_non_clickable_link(url):
            continue
        if url not in seen:
            seen.add(url)
            cleaned_list.append(url)
    return cleaned_list


def _score_magic_link(url: str, has_magic_context: bool) -> int:
    try:
        parsed = urlparse(url)
    except Exception:
        return -100

    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        return -100

    host = parsed.netloc.lower().split(":")[0]
    if host in _SOCIAL_HOSTS or any(host.endswith(f".{s}") for s in _SOCIAL_HOSTS):
        return -100

    path = parsed.path or ""
    query = parsed.query or ""
    path_and_query = f"{path}?{query}" if query else path

    # Bare homepage (e.g. https://ola.cv or https://example.com/) is never a magic link
    if path in ("", "/") and not query:
        return -100

    if _ASSET_EXT_RE.search(path) or _TRACKER_URL_RE.search(path_and_query):
        return -100
    if _IGNORED_PATH_RE.search(path_and_query):
        return -100

    score = 0
    path_hits = _MAGIC_PATH_RE.findall(path)
    if path_hits:
        score += min(12, 5 * len(set(h.lower() for h in path_hits)))

    query_hits = _MAGIC_QUERY_RE.findall(query)
    if query_hits:
        score += min(12, 5 * len(set(h.lower() for h in query_hits)))

    if _LONG_TOKEN_SEG_RE.search(path):
        score += 4

    # Signed click-tracking / wrapped links in login/verify emails (e.g. Mailgun/SendGrid)
    if score == 0 and has_magic_context and len(path_and_query) >= 36:
        score += 5

    return score


def pick_magic_link(
    links: list[str],
    subject: str = "",
    text_body: str = "",
) -> str | None:
    """Return the highest-confidence magic/login/verification link, or None."""
    cleaned = clean_link_list(links)
    if not cleaned:
        return None
    has_ctx = bool(_MAGIC_CONTEXT_RE.search(f"{subject}\n{text_body[:1500]}"))
    best_url: str | None = None
    best_score = 4  # Require score >= 5
    for url in cleaned:
        score = _score_magic_link(url, has_ctx)
        if score > best_score:
            best_score = score
            best_url = url
    return best_url


def extract_links(
    text_body: str,
    html_body: str,
    subject: str = "",
) -> list[str]:
    """Extract unique, HTML-unescaped HTTP/HTTPS URLs with the primary magic link first."""
    raw_urls: list[str] = []
    for source in (text_body, html_body):
        if not source:
            continue
        raw_urls.extend(_URL_RE.findall(source))

    cleaned = clean_link_list(raw_urls)[:20]
    magic = pick_magic_link(cleaned, subject=subject, text_body=text_body)
    if magic and magic in cleaned:
        cleaned.remove(magic)
        cleaned.insert(0, magic)
    return cleaned


def _resolve_inline_images(raw_html: str, cid_map: dict[str, str], extra_imgs: list[tuple[str, str]]) -> str:
    """Replace cid:... references with safe inline data URIs and append standalone image attachments."""
    result = raw_html
    used_cids: set[str] = set()
    for cid, data_uri in cid_map.items():
        pattern = re.compile(rf"cid:{re.escape(cid)}", re.IGNORECASE)
        if pattern.search(result):
            result = pattern.sub(lambda _m, u=data_uri: u, result)
            used_cids.add(cid)

    unreferenced: list[tuple[str, str]] = [
        (cid, uri) for cid, uri in cid_map.items() if cid not in used_cids
    ] + extra_imgs
    if unreferenced:
        img_tags = "".join(
            f'<div style="margin-top:12px"><img src="{uri}" alt="{html.escape(name, quote=True)}"></div>'
            for name, uri in unreferenced
        )
        result = f"{result}\n{img_tags}" if result else img_tags
    return result


def parse_raw_email(
    raw_bytes: bytes,
    envelope_to: str | None = None,
    envelope_from: str | None = None,
) -> ParsedEmail:
    """Parse raw RFC822 email bytes into structured fields, sanitize HTML, and extract OTP/links."""
    msg: EmailMessage = email.message_from_bytes(raw_bytes, policy=policy.default)

    # Prefer human-readable From header over VERP bounce envelope_from
    _, header_from = parseaddr(str(msg.get("From", "")))
    sender = (header_from or envelope_from or "unknown").strip().lower()

    # Prefer SMTP envelope_to over header To for accurate catch-all / BCC routing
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
    cid_map: dict[str, str] = {}
    extra_imgs: list[tuple[str, str]] = []
    inline_bytes = 0

    if msg.is_multipart():
        part_count = 0
        for part in msg.walk():
            part_count += 1
            if part_count > _MAX_MIME_PARTS:
                break
            if part.get_content_maintype() == "multipart":
                continue
            ctype = part.get_content_type().lower()
            disp = str(part.get("Content-Disposition", "")).lower()

            if ctype in _ALLOWED_INLINE_IMG_TYPES:
                raw_img = part.get_payload(decode=True) or b""
                if raw_img and inline_bytes + len(raw_img) <= _MAX_INLINE_IMAGE_BYTES:
                    inline_bytes += len(raw_img)
                    data_uri = f"data:{ctype};base64,{base64.b64encode(raw_img).decode('ascii')}"
                    cid = str(part.get("Content-ID", "")).strip().strip("<>")
                    if cid:
                        cid_map[cid] = data_uri
                    else:
                        fname = str(part.get_filename() or "image")
                        extra_imgs.append((fname, data_uri))
                continue

            if "attachment" in disp:
                continue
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
        ctype = msg.get_content_type().lower()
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
    links = extract_links(text_body, raw_html, subject=subject)
    resolved_html = _resolve_inline_images(raw_html, cid_map, extra_imgs) if (raw_html or cid_map or extra_imgs) else ""
    safe_html = _sanitize_html(resolved_html) if resolved_html else ""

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
