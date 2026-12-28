"""Module 4: attachment metadata analysis. Files are hashed as bytes and are never opened or executed."""
from __future__ import annotations

import hashlib
import re

from .common import ModuleResult

EXECUTABLE = {"exe", "scr", "com", "msi", "pif", "dll", "cpl", "jar"}
SCRIPT = {"js", "jse", "vbs", "vbe", "wsf", "hta", "bat", "cmd", "ps1", "lnk"}
MACRO = {"docm", "xlsm", "pptm", "xlsb", "dotm", "xlam"}
ARCHIVE = {"zip", "rar", "7z", "gz", "tar"}
DISK_IMAGE = {"iso", "img", "vhd", "vhdx"}
HTML = {"html", "htm", "shtml", "xhtml", "svg"}
DOCUMENT = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "csv", "rtf", "jpg", "jpeg", "png", "gif", "ics"}
RISKY = EXECUTABLE | SCRIPT | MACRO | DISK_IMAGE | HTML
MIME = {
    "pdf": {"application/pdf"}, "png": {"image/png"}, "jpg": {"image/jpeg"}, "jpeg": {"image/jpeg"},
    "gif": {"image/gif"}, "txt": {"text/plain"}, "csv": {"text/csv", "text/plain", "application/vnd.ms-excel"},
    "docx": {"application/vnd.openxmlformats-officedocument.wordprocessingml.document"},
    "xlsx": {"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"},
    "zip": {"application/zip", "application/x-zip-compressed"}, "ics": {"text/calendar"},
}
MAGIC = {"4d5a": "exe", "25504446": "pdf", "504b0304": "zip", "89504e47": "png", "ffd8ff": "jpg", "d0cf11e0": "ole"}
ZIP_BASED = ARCHIVE | MACRO | {"docx", "xlsx", "pptx", "jar"}
LURE = re.compile(r"(invoice|payment|remittance|payslip|salary|bonus|urgent|overdue|statement|voicemail|scan|password|verify)", re.I)
SHA256 = re.compile(r"^[0-9a-f]{64}$", re.I)


def hash_bytes(data: bytes) -> dict:
    return {"sha256": hashlib.sha256(data).hexdigest(), "sha1": hashlib.sha1(data).hexdigest(),
            "md5": hashlib.md5(data).hexdigest(), "size": len(data), "magic": data[:8].hex()}


def extensions(filename: str) -> list[str]:
    clean = re.sub(r"[\u202a-\u202e\u2066-\u2069]", "", filename or "").rstrip(". ").lower()
    return [p.strip() for p in clean.split(".")[1:]]


def analyse_attachment(meta: dict, hash_lookup=None) -> ModuleResult:
    name, mime = meta.get("filename") or "", (meta.get("mime_type") or "").lower()
    size, sha = meta.get("size"), (meta.get("sha256") or "").lower()
    exts = extensions(name)
    ext = exts[-1] if exts else ""
    r = ModuleResult("attachment", data={**meta, "extension": ext})

    if ext in EXECUTABLE:
        r.add("ATT_EXECUTABLE", "The file is a program and would run if opened", name)
    if ext in SCRIPT:
        r.add("ATT_SCRIPT", "The file is a script or shortcut that can run commands", name)
    if len(exts) >= 2 and exts[-2] in DOCUMENT and ext in RISKY | ARCHIVE:
        r.add("ATT_DOUBLE_EXTENSION", f"The name poses as .{exts[-2]} but the real type is .{ext}", name)
    if re.search(r"[\u202d\u202e]", name):
        r.add("ATT_RTLO", "A hidden right-to-left character reverses part of the file name", repr(name))
    if ext in MACRO:
        r.add("ATT_MACRO", "This Office format can carry macros", name)
    if ext in DISK_IMAGE:
        r.add("ATT_DISK_IMAGE", "Disk images can bypass download warnings", name)
    if ext in HTML:
        r.add("ATT_HTML", "HTML attachments can show a local sign-in page or build a file in the browser", name)
    if ext in ARCHIVE:
        r.add("ATT_ARCHIVE", "Archive contents are not visible to metadata checks", name)
    if meta.get("encrypted"):
        r.add("ATT_ENCRYPTED_ARCHIVE", "The archive is password-protected, so scanners cannot read it", name)

    magic = next((v for k, v in MAGIC.items() if (meta.get("magic") or "").lower().startswith(k)), "")
    wrong_mime = ext in MIME and mime and mime != "application/octet-stream" and mime not in MIME[ext]
    program_mime = mime in ("application/x-msdownload", "application/x-dosexec") and ext not in EXECUTABLE
    wrong_magic = magic and ext in DOCUMENT | ARCHIVE and not (
        magic == ext or magic == "jpg" and ext == "jpeg" or magic == "zip" and ext in ZIP_BASED
        or magic == "ole" and ext in ("doc", "xls", "ppt"))
    if wrong_mime or program_mime or wrong_magic:
        r.add("ATT_MIME_MISMATCH", "The declared type or file signature does not match the extension",
              f".{ext} vs {mime or 'no MIME'}{f' signature={magic}' if magic else ''}")
    if LURE.search(name) and ext in RISKY | ARCHIVE:
        r.add("ATT_SUSPICIOUS_NAME", "A business lure word is combined with a risky file type", name)
    if size is not None and (size == 0 or ext in EXECUTABLE and size < 1024):
        r.add("ATT_SIZE_ANOMALY", "The size is not plausible for this file type", f"{size} bytes")
    if sha and not SHA256.match(sha):
        r.add("INVALID_INPUT", "The recorded SHA-256 is not valid, so no hash lookup was done", sha)
    elif sha and hash_lookup:
        hit = hash_lookup(sha)
        if hit and hit["verdict"] == "malicious":
            r.add("ATT_KNOWN_BAD_HASH", f"The hash matches a known-bad record: {hit['threat_category']}",
                  f"{sha[:16]}... [{hit['verification']}: {hit['source']}]")
    return r
