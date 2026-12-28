import hashlib

import pytest

from app.modules.attachment_analysis import analyse_attachment, extensions, hash_bytes
from app.modules.data import expected, load
from app.modules.threat_intel import hash_lookup


@pytest.mark.parametrize("row", load("attachments"), ids=lambda r: r["record_id"])
def test_attachment_findings(row):
    meta = {**row, "size": int(row["size"]), "encrypted": row["encrypted"] == "1"}
    assert analyse_attachment(meta, hash_lookup).codes == expected(row), row["reasoning"]


def test_hashing_harmless_bytes():
    data = b"harmless lab text"
    h = hash_bytes(data)
    assert h["sha256"] == hashlib.sha256(data).hexdigest() and h["size"] == 17 and len(h["md5"]) == 32


def test_program_signature_inside_a_pdf_name():
    r = analyse_attachment({"filename": "a.pdf", "mime_type": "application/pdf", "size": 9, "magic": b"MZ\x90\x00".hex()})
    assert r.codes == {"ATT_MIME_MISMATCH"}


@pytest.mark.parametrize("name,want", [("a.pdf.exe", ["pdf", "exe"]), ("noext", []), ("x.EXE ", ["exe"]), ("a.exe.", ["exe"]), ("\u202egpj.exe", ["exe"]), ("", [])])
def test_extensions(name, want):
    assert extensions(name) == want


def test_missing_metadata_is_safe():
    assert analyse_attachment({}).codes == set()
