"""Helpers that build synthetic RFC 5322 headers. Only reserved domains and documentation IP ranges are used."""
from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone
from email.header import Header
from email.utils import format_datetime

BASE = datetime(2026, 11, 2, 8, 0, tzinfo=timezone.utc)
GATEWAY = "mx.harbourline.example"
AUTH = {"p": "pass", "f": "fail", "s": "softfail", "n": "none", "u": "neutral", "e": "permerror", "t": "temperror"}


def fake_hash(seed: str) -> str:
    """SHA-256 of a harmless label. No matching file exists."""
    return hashlib.sha256(f"harmless-lab-sample:{seed}".encode()).hexdigest()


def _enc(value: str) -> str:
    return value if value.isascii() else Header(value, "utf-8", maxlinelen=998).encode()


def build_headers(sender: str, subject: str = "Hello", when: datetime = BASE, *, name: str = "", to: str = "j.mercer@harbourline.example",
                  auth: str | None = "ppp", ip: str | None = "198.51.100.20", helo: str | None = None, rt: str = "",
                  rp: str | None = None, mid: str | None = "auto", date_shift_h: float = 0, hop_shift_min: float | None = None,
                  received: bool = True, authserv: str = GATEWAY, extra_auth: str = "", dkim_d: str | None = None,
                  extra: dict | None = None, raw_from: str | None = None) -> str:
    dom = sender.split("@")[-1]
    rp = sender if rp is None else rp
    lines = [f"Return-Path: <{rp}>"] if rp else []
    if received:
        via = f"from {helo or 'mail.' + dom} ({helo or 'mail.' + dom} [{ip}])" if ip else f"from {helo or 'mail.' + dom}"
        lines.append(f"Received: {via} by {GATEWAY} with ESMTPS id lab{abs(hash_int(sender + subject)) % 10**8}; {format_datetime(when)}")
        if hop_shift_min is not None:
            older = when + timedelta(minutes=hop_shift_min)
            lines.append(f"Received: from client.internal by mail.{dom} with ESMTPSA; {format_datetime(older)}")
    if auth:
        s, k, m = (AUTH[c] for c in auth)
        d = f" header.d={dkim_d or dom}" if k in ("pass", "fail") else ""
        lines.append(f"Authentication-Results: {authserv}; spf={s} smtp.mailfrom={(rp or sender).split('@')[-1]}; "
                     f"dkim={k}{d}; dmarc={m} header.from={dom}")
    if extra_auth:
        lines.append(f"Authentication-Results: {extra_auth}")
    lines.append(raw_from if raw_from is not None else f'From: "{_enc(name)}" <{sender}>' if name and name.isascii()
                 else f"From: {_enc(name)} <{sender}>" if name else f"From: {sender}")
    lines += [f"To: {to}", f"Subject: {_enc(subject)}", f"Date: {format_datetime(when + timedelta(hours=date_shift_h))}"]
    if rt:
        lines.append(f"Reply-To: {rt}")
    if mid:
        lines.append(f"Message-ID: <{hash_int(sender + subject + str(when))}@{dom if mid == 'auto' else mid}>")
    lines += [f"{k}: {v}" for k, v in (extra or {}).items()] + ["MIME-Version: 1.0"]
    return "\n".join(lines)


def hash_int(text: str) -> int:
    return int(hashlib.sha256(text.encode()).hexdigest()[:12], 16)
