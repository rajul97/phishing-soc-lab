"""Turn a dataset record or a raw .eml file into one ParsedEmail. Nothing is opened, rendered or fetched."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser

URL_RE = re.compile(r"(?:https?|ftp)://[^\s<>\"'\]]+", re.I)
EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")


@dataclass
class ParsedEmail:
    raw_headers: str
    body: str = ""
    links: list[dict] = field(default_factory=list)        # {"href", "text", "redirect_chain"?}
    attachments: list[dict] = field(default_factory=list)  # {"filename", "mime_type", "size", "sha256", ...}


class _Links(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links, self.text, self._open, self._skip = [], [], None, 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._skip += 1
        if tag == "a":
            href = dict(attrs).get("href")
            if href:
                self._open = {"href": href.strip(), "text": ""}

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1
        if tag == "a" and self._open:
            self.links.append(self._open)
            self._open = None

    def handle_data(self, data):
        if self._skip:
            return
        self.text.append(data)
        if self._open:
            self._open["text"] += data


def links_from_text(text: str) -> list[dict]:
    return [{"href": u.rstrip(".,;:!?)"), "text": ""} for u in URL_RE.findall(text or "")]


def _merge(links: list[dict]) -> list[dict]:
    seen, out = set(), []
    for link in links:
        if link["href"] not in seen:
            seen.add(link["href"])
            out.append(link)
    return out


def from_record(rec: dict) -> ParsedEmail:
    """Build from a dataset row. Attachments in datasets are metadata only."""
    links = _merge(list(rec.get("links") or []) + links_from_text(rec.get("body", "")))
    return ParsedEmail(rec["raw_headers"], rec.get("body", ""), links, list(rec.get("attachments") or []))


def from_eml(raw: bytes) -> ParsedEmail:
    """Parse an .eml. Attachment bytes are hashed in memory and never written to disk or executed."""
    raw = raw.replace(b"\r\n", b"\n")
    head = raw.split(b"\n\n", 1)[0].decode("utf-8", "replace")
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    texts, links, attachments = [], [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        payload = part.get_payload(decode=True) or b""
        name = part.get_filename()
        if name or part.get_content_disposition() == "attachment":
            attachments.append({"filename": name or "unnamed", "mime_type": part.get_content_type(),
                                "size": len(payload), "sha256": hashlib.sha256(payload).hexdigest(),
                                "magic": payload[:8].hex(), "encrypted": payload[:2] == b"PK" and len(payload) > 6
                                and bool(payload[6] & 1)})
        elif part.get_content_maintype() == "text":
            try:
                text = payload.decode(part.get_content_charset() or "utf-8", "replace")
            except LookupError:
                text = payload.decode("utf-8", "replace")
            if part.get_content_subtype() == "html":
                p = _Links()
                p.feed(text)
                links += p.links
                text = " ".join(p.text)
            texts.append(text)
    body = "\n".join(t.strip() for t in texts if t.strip())
    return ParsedEmail(head, body, _merge(links + links_from_text(body)), attachments)
