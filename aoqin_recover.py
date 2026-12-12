#!/usr/bin/env python3
"""AoQin Ransomware Recovery.

Rebuilds files encrypted by the AoQin ransomware (extension .AOQIN) and
salvages the data the ransomware left unencrypted. Uses only the Python 3
standard library. If the `cryptography` package is installed, it is used to
speed up the optional key-based modes.

Layout of an encrypted file
  97-byte header
      [0:8]   b"DGCRPT\x01\x00"
      [8]     encryption percentage, 1 to 100, 100 for fully encrypted types
      [9:17]  original size, u64 little-endian
      [17:49] per-file ephemeral X25519 public key
      [49:65] AES-CTR IV
      [65:97] HKDF salt input
  body = AES-256-CTR(first floor(size * percent / 100) bytes)
         + unencrypted remainder + 32-byte HMAC-SHA256 tag
  keys:
      shared = X25519(ephemeral private key, operator public key)
      mix    = HKDF(ikm=salt, salt="DataGuard-Salt-V4", info="DataGuard-SaltMix")
      aesKey = HKDF(ikm=shared, salt=mix, info="DataGuard-AES256Key-V4")
      macKey = HKDF(ikm=shared, salt=mix, info="DataGuard-HMACKey-V4")
      CTR counter = IV + offset // 16, 128-bit big-endian

Without the operator's X25519 private key the encrypted part cannot be
decrypted. The default mode therefore rebuilds each file at its original size
with the encrypted part zero-filled and the unencrypted remainder at its
original offset, and then salvages what it can from that image.

Input files are only ever opened read-only.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import io
import json
import os
import re
import struct
import sys
import time
import zipfile
import zlib
from pathlib import Path

VERSION = "1.0"
MAGIC = b"DGCRPT\x01\x00"
HDR_LEN = 97
TAG_LEN = 32
KNOWN_OPERATOR_PUB = bytes.fromhex(
    "ae33d57c1969307951119cba1efde03e68cfe689b433b044fc6a8ff900338d6f")
KNOWN_SUFFIXES = (".aoqin", ".protected")
CHUNK = 8 << 20
ZERO_CHUNK = bytes(CHUNK)

# Extension classes used by the ransomware
SKIP_EXT = {".lkd", ".exe", ".dll", ".so", ".dylib", ".iso", ".msi", ".cab", ".class",
            ".jar", ".war", ".ear", ".bin", ".dat", ".com", ".scr"}
FULL_EXT = {".txt", ".ps1", ".bat", ".cmd", ".sh", ".bash", ".zsh", ".fish", ".ksh", ".csh",
            ".py", ".pyc", ".pyw", ".rb", ".pl", ".php", ".js", ".mjs", ".cjs", ".ts", ".tsx",
            ".jsx", ".json", ".xml", ".html", ".htm", ".css", ".scss", ".less", ".yaml", ".yml",
            ".toml", ".ini", ".cfg", ".conf", ".env", ".md", ".csv", ".log", ".sql", ".go", ".rs",
            ".java", ".kt", ".c", ".cpp", ".h", ".hpp", ".cs", ".swift", ".dart", ".vue",
            ".svelte", ".lua", ".r", ".makefile", ".dockerfile", ".gitignore", ".editorconfig",
            ".tf", ".hcl", ".gradle"}

CLASS_BY_EXT = {}
for _c, _exts in {
    "ooxml": "docx docm dotx dotm xlsx xlsm xltx xltm pptx pptm potx ppsx vsdx",
    "odf": "odt ods odp odg",
    "zip": "zip apk epub xpi nupkg kmz",
    "pdf": "pdf",
    "jpeg": "jpg jpeg jpe jfif",
    "image": "png gif bmp tif tiff webp heic psd cr2 nef arw dng raf orf",
    "mp4": "mp4 m4v m4a mov 3gp 3g2",
    "media": "avi mkv webm wmv mp3 wav flac ogg aac wma",
    "sqlite": "sqlite sqlite3 db db3 sdb",
    "mssql": "mdf ndf ldf",
    "vhd": "vhd avhd",
    "vhdx": "vhdx avhdx",
    "vmdk": "vmdk",
    "ole": "doc xls ppt msg pub vsd",
    "pst": "pst ost",
    "access": "mdb accdb",
    "archive": "7z rar gz tgz bz2 xz tar zst",
    "backup": "bak bkf vbk vib tib",
}.items():
    for _e in _exts.split():
        CLASS_BY_EXT["." + _e] = _c


# ----------------------------------------------------------------------------- header
class HeaderError(Exception):
    pass


def parse_header(buf: bytes) -> dict:
    if len(buf) < HDR_LEN:
        raise HeaderError("file shorter than 97-byte DGCRPT header")
    if buf[:8] != MAGIC:
        raise HeaderError("magic mismatch (not DGCRPT\\x01\\x00)")
    pct = buf[8]
    orig = struct.unpack_from("<Q", buf, 9)[0]
    return {
        "magic": "DGCRPT v1.0",
        "percent": pct,
        "orig_size": orig,
        "eph_pub": buf[17:49].hex(),
        "iv": buf[49:65].hex(),
        "salt": buf[65:97].hex(),
    }


def enc_len(orig: int, pct: int) -> int:
    return (orig * pct) // 100           # floor; operands are non-negative


def original_name(p: Path) -> str:
    n = p.name
    for s in KNOWN_SUFFIXES:
        if n.lower().endswith(s):
            return n[: -len(s)]
    if n.lower().endswith(".lkd"):
        return n + ".recovered"           # temp file: original name is not stored
    return n + ".recovered"


def classify(name: str) -> tuple[str, str]:
    ext = os.path.splitext(name)[1].lower()
    if ext in FULL_EXT:
        return ext, "full_list"
    if ext in SKIP_EXT:
        return ext, "skip_list"
    return ext, CLASS_BY_EXT.get(ext, "generic")


def inspect_file(path: Path) -> dict:
    """Parse + validate structure. Read-only."""
    st = path.stat()
    r = {"path": str(path), "size": st.st_size}
    with open(path, "rb") as f:
        head = f.read(HDR_LEN)
    try:
        h = parse_header(head)
    except HeaderError as e:
        r["status"] = "not_dgcrpt"
        r["error"] = str(e)
        return r
    r.update(h)
    pct, orig = h["percent"], h["orig_size"]
    el = enc_len(orig, pct)
    r["enc_len"] = el
    expect = HDR_LEN + orig + TAG_LEN
    r["expected_size"] = expect
    problems = []
    if not 1 <= pct <= 100:
        problems.append(f"percent {pct} outside 1..100 (the ransomware clamps it to 1..100)")
    if st.st_size == expect:
        r["structure"] = "ok"
    elif st.st_size < expect:
        r["structure"] = "truncated"
        problems.append(f"file is {expect - st.st_size} bytes shorter than header implies "
                        "(interrupted .lkd temp or partial copy)")
    else:
        r["structure"] = "oversized"
        problems.append(f"file is {st.st_size - expect} bytes longer than header implies")
    avail_plain = max(0, min(orig, st.st_size - HDR_LEN) - el)
    r["plain_bytes"] = avail_plain
    r["recovered_pct"] = round(100.0 * avail_plain / orig, 4) if orig else 100.0
    r["problems"] = problems
    on = original_name(path)
    r["original_name"] = on
    ext, cls = classify(on)
    r["ext"], r["class"] = ext, cls
    if cls == "full_list" and pct != 100:
        problems.append("extension is on the 100% list but header percent != 100 "
                        "(renamed file or different build)")
    if cls == "skip_list":
        problems.append("extension is on the ransomware's skip list; a different build/flags "
                        "may have produced this file")
    r["status"] = "ok" if r["structure"] == "ok" and not problems else "warn"
    return r


# ----------------------------------------------------------------------------- rebuild
def rebuild(src: Path, dst: Path, info: dict, fill: str = "zero") -> None:
    """Write original-length image: [0,encLen) filled, [encLen,orig) = plaintext remainder.
    Zero chunks are written sparse (seek)."""
    orig, el = info["orig_size"], info["enc_len"]
    dst.parent.mkdir(parents=True, exist_ok=True)
    marker = (b"<<AOQIN-ENCRYPTED-REGION-LOST>>\n" * 4096)
    with open(src, "rb") as fi, open(dst, "wb") as fo:
        if fill == "marker" and el:
            left = el
            while left:
                n = min(left, len(marker))
                fo.write(marker[:n])
                left -= n
        else:
            fo.seek(el)
        fi.seek(HDR_LEN + el)
        left = info["plain_bytes"]
        pos = el
        while left > 0:
            b = fi.read(min(CHUNK, left))
            if not b:
                break
            if b == ZERO_CHUNK[: len(b)]:
                fo.seek(pos + len(b))
            else:
                fo.seek(pos)
                fo.write(b)
            pos += len(b)
            left -= len(b)
        fo.truncate(orig)


class Image:
    """Random-access view of the *virtual* rebuilt file without materialising it."""

    def __init__(self, src: Path, info: dict):
        self.src, self.info = src, info
        self.size = info["orig_size"]
        self.el = info["enc_len"]
        self.plain_end = self.el + info["plain_bytes"]
        self.f = open(src, "rb")

    def read(self, off: int, n: int) -> bytes:
        out = bytearray()
        end = min(off + n, self.size)
        if off >= end:
            return b""
        if off < self.el:
            k = min(end, self.el) - off
            out += bytes(k)
            off += k
        if off < end:
            a, b = off, min(end, self.plain_end)
            if b > a:
                self.f.seek(HDR_LEN + a)
                out += self.f.read(b - a)
                off = b
            if off < end:
                out += bytes(end - off)
        return bytes(out)

    def tail(self, n: int) -> tuple[int, bytes]:
        o = max(0, self.size - n)
        return o, self.read(o, self.size - o)

    def close(self):
        self.f.close()


# ----------------------------------------------------------------------------- ZIP / OOXML
def _zip_find_eocd(img: Image):
    base, t = img.tail(65536 + 22)
    i = t.rfind(b"PK\x05\x06")
    while i >= 0:
        if i + 22 <= len(t):
            (_, disk, cdisk, n_here, n_tot, cd_size, cd_off, clen) = struct.unpack_from(
                "<IHHHHIIH", t, i)
            if i + 22 + clen <= len(t) + 0:
                eocd = base + i
                z64 = None
                if cd_off == 0xFFFFFFFF or n_tot == 0xFFFF:
                    j = t.rfind(b"PK\x06\x07", 0, i)
                    if j >= 0:
                        z64off = struct.unpack_from("<Q", t, j + 8)[0]
                        z = img.read(z64off, 56)
                        if z[:4] == b"PK\x06\x06":
                            n_tot = struct.unpack_from("<Q", z, 32)[0]
                            cd_size = struct.unpack_from("<Q", z, 40)[0]
                            cd_off = struct.unpack_from("<Q", z, 48)[0]
                            z64 = z64off
                return {"eocd_off": eocd, "entries": n_tot, "cd_size": cd_size,
                        "cd_off": cd_off, "zip64_eocd": z64}
        i = t.rfind(b"PK\x05\x06", 0, i)
    return None


def _zip_parse_cd(blob: bytes):
    ents, p = [], 0
    while p + 46 <= len(blob) and blob[p:p + 4] == b"PK\x01\x02":
        (flag, method, crc, csize, usize, nlen, xlen, clen, lho) = (
            struct.unpack_from("<H", blob, p + 8)[0], struct.unpack_from("<H", blob, p + 10)[0],
            struct.unpack_from("<I", blob, p + 16)[0], struct.unpack_from("<I", blob, p + 20)[0],
            struct.unpack_from("<I", blob, p + 24)[0], struct.unpack_from("<H", blob, p + 28)[0],
            struct.unpack_from("<H", blob, p + 30)[0], struct.unpack_from("<H", blob, p + 32)[0],
            struct.unpack_from("<I", blob, p + 42)[0])
        name = blob[p + 46:p + 46 + nlen].decode("utf-8", "replace")
        extra = blob[p + 46 + nlen:p + 46 + nlen + xlen]
        if 0xFFFFFFFF in (csize, usize, lho):
            q = 0
            while q + 4 <= len(extra):
                hid, hl = struct.unpack_from("<HH", extra, q)
                if hid == 1:
                    vals, r = [], q + 4
                    for want in (usize, csize, lho):
                        if want == 0xFFFFFFFF:
                            vals.append(struct.unpack_from("<Q", extra, r)[0])
                            r += 8
                        else:
                            vals.append(want)
                    usize, csize, lho = vals
                q += 4 + hl
        ents.append({"name": name, "flag": flag, "method": method, "crc": crc,
                     "csize": csize, "usize": usize, "lho": lho})
        p += 46 + nlen + xlen + clen
    return ents


MAX_INFLATE = 2 << 30          # hard cap for any single decompressed member or stream
MAX_PDF_STREAM = 256 << 20


def _inflate_capped(data: bytes, wbits: int, cap: int) -> bytes:
    """Inflate at most `cap` bytes; raise zlib.error if the output would be larger."""
    d = zlib.decompressobj(wbits)
    out = d.decompress(data, cap + 1)
    if len(out) > cap or d.unconsumed_tail:
        raise zlib.error("decompressed size exceeds limit")
    return out


def _safe_member_path(base: Path, name: str):
    """Map an archive member name to a path under `base`, or None if it cannot stay there."""
    parts = [p for p in re.split(r"[\\/]+", name) if p not in ("", ".", "..")]
    if not parts or any(":" in p or "\0" in p for p in parts):
        return None
    tp = base.joinpath(*parts)
    root = base.resolve()
    try:
        tp.resolve().relative_to(root)
    except ValueError:
        return None
    return tp


def _zip_extract_entry(img: Image, e: dict):
    lh = img.read(e["lho"], 30)
    if lh[:4] != b"PK\x03\x04":
        return None, "local header missing"
    nlen, xlen = struct.unpack_from("<HH", lh, 26)
    doff = e["lho"] + 30 + nlen + xlen
    if e["lho"] < img.el or doff + e["csize"] > img.plain_end:
        return None, "inside encrypted prefix"
    data = img.read(doff, e["csize"])
    try:
        if e["method"] == 0:
            out = data
        elif e["method"] == 8:
            out = _inflate_capped(data, -15, min(e["usize"] or MAX_INFLATE, MAX_INFLATE))
        else:
            return None, f"unsupported method {e['method']}"
    except zlib.error as ex:
        return None, f"inflate error {ex}"
    if zlib.crc32(out) & 0xFFFFFFFF != e["crc"]:
        return None, "crc mismatch"
    return out, "ok"


def _zip_scan_local_headers(img: Image):
    """Fallback when the central directory is lost: walk local file headers."""
    ents = []
    pos = img.el
    step = 4 << 20
    while pos < img.plain_end:
        blk = img.read(pos, step + 64)
        i = blk.find(b"PK\x03\x04")
        while 0 <= i < step:
            off = pos + i
            lh = img.read(off, 30)
            flag, method = struct.unpack_from("<HH", lh, 6)
            crc, csize, usize, nlen, xlen = struct.unpack_from("<IIIHH", lh, 14)
            name = img.read(off + 30, nlen).decode("utf-8", "replace")
            if method in (0, 8) and nlen < 1024:
                ents.append({"name": name, "flag": flag, "method": method, "crc": crc,
                             "csize": csize, "usize": usize, "lho": off,
                             "needs_descriptor": bool(flag & 8)})
            i = blk.find(b"PK\x03\x04", i + 4)
        pos += step
    out = []
    for e in ents:
        if e["needs_descriptor"] or e["csize"] == 0 and e["usize"] != 0:
            # stream until deflate end, then read the data descriptor
            nlen, xlen = struct.unpack_from("<HH", img.read(e["lho"] + 26, 4))
            doff = e["lho"] + 30 + nlen + xlen
            d = zlib.decompressobj(-15)
            raw, p = bytearray(), doff
            try:
                while not d.eof and p < img.plain_end:
                    c = img.read(p, 1 << 20)
                    raw += d.decompress(c)
                    if len(raw) > MAX_INFLATE:
                        raise zlib.error("decompressed size exceeds limit")
                    p += len(c) - len(d.unused_data)
                    if d.eof:
                        break
            except zlib.error:
                continue
            dd = img.read(p, 16)
            crc = struct.unpack_from("<I", dd, 4 if dd[:4] == b"PK\x07\x08" else 0)[0]
            e["crc"], e["csize"] = crc, p - doff
        out.append(e)
    return out


OOXML_MAIN = {
    "word/document.xml": "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
    "xl/workbook.xml": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
    "ppt/presentation.xml": "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml",
}
OOXML_CT = [
    (r"^word/styles\.xml$", "application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"),
    (r"^word/settings\.xml$", "application/vnd.openxmlformats-officedocument.wordprocessingml.settings+xml"),
    (r"^word/fontTable\.xml$", "application/vnd.openxmlformats-officedocument.wordprocessingml.fontTable+xml"),
    (r"^word/webSettings\.xml$", "application/vnd.openxmlformats-officedocument.wordprocessingml.webSettings+xml"),
    (r"^xl/worksheets/sheet\d+\.xml$", "application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"),
    (r"^xl/sharedStrings\.xml$", "application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"),
    (r"^xl/styles\.xml$", "application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"),
    (r"^ppt/slides/slide\d+\.xml$", "application/vnd.openxmlformats-officedocument.presentationml.slide+xml"),
    (r"^(word|xl|ppt)/theme/theme\d+\.xml$", "application/vnd.openxmlformats-officedocument.theme+xml"),
    (r"^docProps/core\.xml$", "application/vnd.openxmlformats-package.core-properties+xml"),
    (r"^docProps/app\.xml$", "application/vnd.openxmlformats-officedocument.extended-properties+xml"),
]
RELNS = "http://schemas.openxmlformats.org/package/2006/relationships"
ODREL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"


def _ooxml_synthesize(members: dict) -> list[str]:
    """Add boilerplate parts that are typically stored first (and thus lost)."""
    made = []
    names = set(members)
    xlsx_sheets = sorted((n for n in names if re.match(r"^xl/worksheets/sheet\d+\.xml$", n)),
                         key=lambda s: int(re.findall(r"\d+", s)[-1]))
    if xlsx_sheets and "xl/workbook.xml" not in names:
        sh = "".join(f'<sheet name="Recovered{i+1}" sheetId="{i+1}" r:id="rIdS{i+1}"/>'
                     for i in range(len(xlsx_sheets)))
        members["xl/workbook.xml"] = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            f'xmlns:r="{ODREL}"><sheets>{sh}</sheets></workbook>').encode()
        made.append("xl/workbook.xml")
        names.add("xl/workbook.xml")
    if "xl/workbook.xml" in names and "xl/_rels/workbook.xml.rels" not in names:
        wb = members["xl/workbook.xml"].decode("utf-8", "replace")
        rids = re.findall(r'<sheet\b[^>]*?r:id="([^"]+)"', wb)
        rels = []
        for i, rid in enumerate(rids):
            tgt = f"worksheets/sheet{i+1}.xml"
            rels.append(f'<Relationship Id="{rid}" Type="{ODREL}/worksheet" Target="{tgt}"/>')
        if "xl/sharedStrings.xml" in names:
            rels.append(f'<Relationship Id="rIdSS" Type="{ODREL}/sharedStrings" Target="sharedStrings.xml"/>')
        if "xl/styles.xml" in names:
            rels.append(f'<Relationship Id="rIdST" Type="{ODREL}/styles" Target="styles.xml"/>')
        members["xl/_rels/workbook.xml.rels"] = (
            f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            f'<Relationships xmlns="{RELNS}">{"".join(rels)}</Relationships>').encode()
        made.append("xl/_rels/workbook.xml.rels")
    if "word/document.xml" in names and "word/_rels/document.xml.rels" not in names:
        rels = []
        for part, typ in (("styles.xml", "styles"), ("settings.xml", "settings"),
                          ("fontTable.xml", "fontTable")):
            if "word/" + part in names:
                rels.append(f'<Relationship Id="rIdR{typ}" Type="{ODREL}/{typ}" Target="{part}"/>')
        members["word/_rels/document.xml.rels"] = (
            f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            f'<Relationships xmlns="{RELNS}">{"".join(rels)}</Relationships>').encode()
        made.append("word/_rels/document.xml.rels (image/link targets not restorable)")
    main = next((m for m in OOXML_MAIN if m in names or m in members), None)
    if "_rels/.rels" not in names and main:
        members["_rels/.rels"] = (
            f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            f'<Relationships xmlns="{RELNS}"><Relationship Id="rId1" '
            f'Type="{ODREL}/officeDocument" Target="{main}"/></Relationships>').encode()
        made.append("_rels/.rels")
    if "[Content_Types].xml" not in names:
        over = []
        for n in sorted(members):
            ct = OOXML_MAIN.get(n)
            if not ct:
                for rx, c in OOXML_CT:
                    if re.match(rx, n):
                        ct = c
                        break
            if ct:
                over.append(f'<Override PartName="/{n}" ContentType="{ct}"/>')
        members["[Content_Types].xml"] = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Default Extension="png" ContentType="image/png"/>'
            '<Default Extension="jpeg" ContentType="image/jpeg"/>'
            '<Default Extension="jpg" ContentType="image/jpeg"/>'
            f'{"".join(over)}</Types>').encode()
        made.append("[Content_Types].xml")
    return made


def salvage_zip(img: Image, info: dict, outdir: Path | None, cls: str) -> dict:
    res = {"format": "zip/ooxml" if cls in ("ooxml", "odf") else "zip"}
    eocd = _zip_find_eocd(img) if img.plain_end > img.el else None
    ents, source = [], None
    if eocd and eocd["cd_off"] >= img.el and eocd["cd_off"] + eocd["cd_size"] <= img.plain_end:
        ents = _zip_parse_cd(img.read(eocd["cd_off"], eocd["cd_size"]))
        source = "central_directory"
    else:
        ents = _zip_scan_local_headers(img) if img.plain_end > img.el else []
        source = "local_header_scan"
    res["eocd_found"] = bool(eocd)
    res["member_source"] = source
    res["members_total"] = len(ents) if source == "central_directory" else None
    rec, lost = {}, []
    for e in ents:
        if e["name"].endswith("/"):
            continue
        data, why = _zip_extract_entry(img, e)
        if data is None:
            lost.append({"name": e["name"], "reason": why})
        else:
            rec[e["name"]] = data
    res["members_recovered"] = len(rec)
    res["members_lost"] = len(lost)
    res["recovered_names"] = sorted(rec)[:200]
    res["lost_names"] = [x["name"] for x in lost][:200]
    if source == "central_directory" and res["members_total"]:
        files_total = sum(1 for e in ents if not e["name"].endswith("/"))
        res["members_total"] = files_total
        res["member_recovery_pct"] = round(100.0 * len(rec) / files_total, 2) if files_total else 0.0
    if cls == "ooxml":
        main = [m for m in OOXML_MAIN if m in rec]
        res["ooxml_main_part_recovered"] = main
        sheets_all = [e["name"] for e in ents if re.match(r"^xl/worksheets/sheet\d+\.xml$", e["name"])]
        if sheets_all:
            res["xlsx_sheets_recovered"] = sum(1 for s in sheets_all if s in rec)
            res["xlsx_sheets_total"] = len(sheets_all)
    if outdir is not None and rec:
        sd = outdir.with_name(outdir.name + ".salvaged")
        for n, d in rec.items():
            tp = _safe_member_path(sd, n)
            if tp is None:
                res.setdefault("skipped_unsafe_names", []).append(n)
                continue
            tp.parent.mkdir(parents=True, exist_ok=True)
            tp.write_bytes(d)
        res["salvaged_dir"] = str(sd)
        if cls in ("ooxml",):
            members = dict(rec)
            made = _ooxml_synthesize(members)
            stem, ext = os.path.splitext(outdir.name)
            rp = outdir.with_name(f"{stem}.rebuilt{ext}")
            with zipfile.ZipFile(rp, "w", zipfile.ZIP_DEFLATED) as z:
                if "[Content_Types].xml" in members:
                    z.writestr("[Content_Types].xml", members.pop("[Content_Types].xml"))
                for n in sorted(members):
                    z.writestr(n, members[n])
            res["rebuilt_container"] = str(rp)
            res["synthesized_parts"] = made
        elif cls in ("zip", "odf"):
            stem, ext = os.path.splitext(outdir.name)
            rp = outdir.with_name(f"{stem}.rebuilt{ext}")
            with zipfile.ZipFile(rp, "w", zipfile.ZIP_DEFLATED) as z:
                if "mimetype" in rec:
                    z.writestr("mimetype", rec["mimetype"], compress_type=zipfile.ZIP_STORED)
                for n in sorted(rec):
                    if n != "mimetype":
                        z.writestr(n, rec[n])
            res["rebuilt_container"] = str(rp)
    if cls == "ooxml":
        res["usable"] = bool(res.get("ooxml_main_part_recovered")) or bool(res.get("xlsx_sheets_recovered"))
    else:
        res["usable"] = bool(rec)
    res["note"] = ("Members whose local header and data lie entirely after the encrypted prefix "
                   "are extracted and CRC-checked. A deflate stream cut by the prefix cannot be "
                   "resumed. OOXML boilerplate ([Content_Types].xml, _rels) is usually stored "
                   "first and is synthesized; images/hyperlinks referenced from lost .rels are not.")
    return res


# ----------------------------------------------------------------------------- PDF
_OBJ_RX = re.compile(rb"(?<![0-9])(\d{1,10})\s+(\d{1,5})\s+obj\b")


def _pdf_text_from_content(cs: bytes) -> str:
    out = []
    for m in re.finditer(rb"\((?:\\.|[^\\)])*\)\s*Tj|\[(?:[^\]])*\]\s*TJ", cs):
        for s in re.findall(rb"\(((?:\\.|[^\\)])*)\)", m.group(0)):
            s = re.sub(rb"\\([nrtbf()\\])", lambda x: {b"n": b"\n", b"r": b"\r", b"t": b"\t",
                       b"b": b"\b", b"f": b"\f"}.get(x.group(1), x.group(1)), s)
            out.append(s.decode("latin-1"))
        out.append("\n")
    return "".join(out)


def salvage_pdf(img: Image, info: dict, outdir: Path | None) -> dict:
    res = {"format": "pdf"}
    objs, pos = {}, img.el
    data = img.read(img.el, img.plain_end - img.el) if img.plain_end - img.el <= (512 << 20) else None
    if data is None:
        res["note"] = "plaintext region > 512 MiB; PDF object scan skipped"
        return res
    for m in _OBJ_RX.finditer(data):
        start = m.end()
        e = data.find(b"endobj", start)
        if e < 0:
            continue
        objs[int(m.group(1))] = data[start:e]
    pages, texts, images, streams_ok = 0, [], [], 0
    for num, body in sorted(objs.items()):
        if re.search(rb"/Type\s*/Page(?![s\w])", body):
            pages += 1
        si = body.find(b"stream")
        if si < 0:
            continue
        dic = body[:si]
        s0 = si + 6
        if body[s0:s0 + 2] == b"\r\n":
            s0 += 2
        elif body[s0:s0 + 1] in (b"\n", b"\r"):
            s0 += 1
        lm = re.search(rb"/Length\s+(\d+)(\s+\d+\s+R)?", dic)
        if lm and not lm.group(2):
            raw = body[s0:s0 + int(lm.group(1))]
        else:
            ee = body.rfind(b"endstream")
            raw = body[s0:ee].rstrip(b"\r\n")
        filt = re.findall(rb"/(FlateDecode|DCTDecode)", dic)
        try:
            if b"DCTDecode" in filt:
                images.append((num, raw))
                streams_ok += 1
                continue
            dec = _inflate_capped(raw, 15, MAX_PDF_STREAM) if b"FlateDecode" in filt else raw
            streams_ok += 1
        except zlib.error:
            continue
        if b"/Subtype" not in dic and (b"Tj" in dec or b"TJ" in dec):
            texts.append((num, _pdf_text_from_content(dec)))
    res["objects_in_plaintext"] = len(objs)
    res["max_object_number_seen"] = max(objs) if objs else 0
    res["page_objects_recovered"] = pages
    res["streams_decoded"] = streams_ok
    res["text_streams"] = len(texts)
    res["jpeg_images"] = len(images)
    tail = img.read(max(img.el, img.size - 4096), 4096)
    res["trailer_or_startxref_present"] = b"startxref" in tail
    if outdir is not None and (texts or images):
        sd = outdir.with_name(outdir.name + ".salvaged")
        sd.mkdir(parents=True, exist_ok=True)
        with open(sd / "recovered_text.txt", "w", encoding="utf-8") as f:
            for num, t in texts:
                f.write(f"===== object {num} =====\n{t}\n")
        for num, raw in images:
            (sd / f"image_obj{num}.jpg").write_bytes(raw)
        res["salvaged_dir"] = str(sd)
    res["usable"] = bool(texts or images)
    res["note"] = ("Header, catalog, page tree and fonts usually sit in the lost prefix; "
                   "objects after it are scanned directly: text is extracted from content "
                   "streams, embedded JPEGs (DCTDecode) are self-contained and saved as-is.")
    return res


# ----------------------------------------------------------------------------- SQLite
def _varint(b: bytes, p: int):
    v = 0
    for i in range(9):
        if p + i >= len(b):
            raise IndexError
        c = b[p + i]
        if i == 8:
            return (v << 8) | c, p + 9
        v = (v << 7) | (c & 0x7F)
        if c < 0x80:
            return v, p + i + 1
    return v, p + 9


def _sqlite_page_ok(pg: bytes, ps: int) -> bool:
    t = pg[0]
    if t not in (2, 5, 10, 13):
        return False
    fb, nc, cstart = struct.unpack_from(">HHH", pg, 1)
    cstart = cstart or 65536
    hdr = 12 if t in (2, 5) else 8
    if nc == 0 or nc > ps // 4 or fb >= ps or cstart > ps or cstart < hdr + 2 * nc:
        return False
    for i in range(min(nc, 4)):
        cp = struct.unpack_from(">H", pg, hdr + 2 * i)[0]
        if not cstart <= cp < ps:
            return False
    return True


def _sqlite_detect_pagesize(img: Image):
    best = None
    sample_end = min(img.plain_end, img.el + (64 << 20))
    blob = img.read(img.el, sample_end - img.el)
    scores = {}
    for ps in (512, 1024, 2048, 4096, 8192, 16384, 32768, 65536):
        first = -(-img.el // ps) * ps
        ok = tot = 0
        for off in range(first, sample_end - ps + 1, ps):
            pg = blob[off - img.el: off - img.el + ps]
            if pg.count(0) == ps:
                continue
            tot += 1
            ok += _sqlite_page_ok(pg, ps)
        if tot:
            scores[ps] = (ok / tot, ok)
    if not scores:
        return None, scores
    # every multiple of the true page size is also a true page start, so sub-multiples reach
    # the same number of valid pages; the true size is the LARGEST one that still does.
    maxok = max(s[1] for s in scores.values())
    for ps in sorted(scores, reverse=True):
        if scores[ps][1] >= 0.9 * maxok and scores[ps][1] >= 2:
            best = ps
            break
    return best, scores


def _sqlite_decode_record(payload: bytes):
    hl, p = _varint(payload, 0)
    types, q = [], p
    while q < hl:
        t, q = _varint(payload, q)
        types.append(t)
    vals, d = [], hl
    for t in types:
        if t == 0:
            vals.append(None)
        elif 1 <= t <= 6:
            n = {1: 1, 2: 2, 3: 3, 4: 4, 5: 6, 6: 8}[t]
            if d + n > len(payload):
                raise IndexError
            vals.append(int.from_bytes(payload[d:d + n], "big", signed=True))
            d += n
        elif t == 7:
            vals.append(struct.unpack(">d", payload[d:d + 8])[0])
            d += 8
        elif t in (8, 9):
            vals.append(t - 8)
        elif t >= 12:
            n = (t - 12) // 2
            raw = payload[d:d + n]
            if len(raw) != n:
                raise IndexError
            vals.append(raw.decode("utf-8", "replace") if t % 2 else {"blob_hex": raw.hex()})
            d += n
        else:
            raise ValueError("reserved serial type")
    return vals


def salvage_sqlite(img: Image, info: dict, outdir: Path | None) -> dict:
    res = {"format": "sqlite"}
    ps, scores = _sqlite_detect_pagesize(img)
    res["page_size_detected"] = ps
    res["page_size_scores"] = {k: round(v[0], 3) for k, v in scores.items()}
    res["header_and_schema_page1_lost"] = img.el > 0
    if not ps:
        res["usable"] = False
        res["note"] = "no SQLite b-tree pages recognised in the plaintext region"
        return res
    U = ps
    X = U - 35
    M = ((U - 12) * 32 // 255) - 23
    rows, leaf_pages, trunc = [], 0, 0
    first = -(-img.el // ps) * ps
    off = first
    while off + ps <= img.plain_end:
        pg = img.read(off, ps)
        off += ps
        if pg[0] != 13 or not _sqlite_page_ok(pg, ps):
            continue
        leaf_pages += 1
        pno = (off - ps) // ps + 1
        nc = struct.unpack_from(">H", pg, 3)[0]
        for i in range(nc):
            cp = struct.unpack_from(">H", pg, 8 + 2 * i)[0]
            try:
                P, q = _varint(pg, cp)
                rowid, q = _varint(pg, q)
                if P <= X:
                    payload = pg[q:q + P]
                    complete = True
                else:
                    K = M + ((P - M) % (U - 4))
                    local = K if K <= X else M
                    payload = bytearray(pg[q:q + local])
                    ovf = struct.unpack_from(">I", pg, q + local)[0]
                    seen = 0
                    while ovf and len(payload) < P and seen < 100000:
                        o2 = (ovf - 1) * ps
                        if o2 < img.el or o2 + ps > img.plain_end:
                            break
                        op = img.read(o2, ps)
                        ovf = struct.unpack_from(">I", op, 0)[0]
                        payload += op[4:4 + min(U - 4, P - len(payload))]
                        seen += 1
                    complete = len(payload) == P
                    payload = bytes(payload)
                if not complete:
                    trunc += 1
                    continue
                vals = _sqlite_decode_record(payload)
                rows.append({"page": pno, "rowid": rowid if rowid < (1 << 63) else rowid - (1 << 64),
                             "ncol": len(vals), "values": vals})
            except (IndexError, ValueError, struct.error):
                continue
    res["leaf_table_pages_parsed"] = leaf_pages
    res["rows_carved"] = len(rows)
    res["rows_skipped_overflow_lost"] = trunc
    if outdir is not None and rows:
        sd = outdir.with_name(outdir.name + ".salvaged")
        sd.mkdir(parents=True, exist_ok=True)
        with open(sd / "carved_rows.jsonl", "w", encoding="utf-8") as f:
            for r in rows:
                f.write(json.dumps(r, ensure_ascii=False, default=str) + "\n")
        res["salvaged_dir"] = str(sd)
    res["usable"] = bool(rows)
    res["note"] = ("Page 1 (file header + sqlite_master schema) is always in the prefix, so the "
                   "database will not open (integrity_check fails). Table-leaf pages after the "
                   "prefix are carved row by row; column names/table membership must be inferred.")
    return res


# ----------------------------------------------------------------------------- MP4 / MOV
_MP4_TOP = {b"ftyp", b"mdat", b"moov", b"free", b"skip", b"wide", b"uuid", b"pdin", b"meta",
            b"moof", b"mfra", b"styp", b"sidx"}


def _mp4_children(buf: bytes, start: int, end: int):
    p = start
    while p + 8 <= end:
        sz, typ = struct.unpack_from(">I4s", buf, p)
        hl = 8
        if sz == 1:
            sz = struct.unpack_from(">Q", buf, p + 8)[0]
            hl = 16
        if sz < hl or p + sz > end:
            return
        yield typ, p, hl, sz
        p += sz


def _mp4_samples(moov: bytes):
    """Return list of (offset,size) for all samples in all tracks."""
    out = []

    def walk(s, e, path):
        for typ, p, hl, sz in _mp4_children(moov, s, e):
            if typ in (b"trak", b"mdia", b"minf", b"stbl"):
                walk(p + hl, p + sz, path + [typ])
            elif typ == b"stbl":
                pass
        return

    for typ, p, hl, sz in _mp4_children(moov, 8, len(moov)):
        if typ != b"trak":
            continue
        tables = {}

        def find(s, e):
            for t2, p2, h2, s2 in _mp4_children(moov, s, e):
                if t2 in (b"mdia", b"minf", b"stbl"):
                    find(p2 + h2, p2 + s2)
                elif t2 in (b"stsz", b"stco", b"co64", b"stsc"):
                    tables[t2] = moov[p2 + h2:p2 + s2]
        find(p + hl, p + sz)
        if b"stsz" not in tables or (b"stco" not in tables and b"co64" not in tables):
            continue
        st = tables[b"stsz"]
        fixed, cnt = struct.unpack_from(">II", st, 4)
        sizes = [fixed] * cnt if fixed else list(struct.unpack_from(f">{cnt}I", st, 12))
        if b"co64" in tables:
            c = tables[b"co64"]
            n = struct.unpack_from(">I", c, 4)[0]
            chunks = list(struct.unpack_from(f">{n}Q", c, 8))
        else:
            c = tables[b"stco"]
            n = struct.unpack_from(">I", c, 4)[0]
            chunks = list(struct.unpack_from(f">{n}I", c, 8))
        sc = tables.get(b"stsc", b"")
        runs = []
        if sc:
            n = struct.unpack_from(">I", sc, 4)[0]
            runs = [struct.unpack_from(">III", sc, 8 + 12 * i) for i in range(n)]
        if not runs:
            runs = [(1, 1, 1)]
        si = 0
        for ci, coff in enumerate(chunks, 1):
            spc = 1
            for fc, s_per, _ in runs:
                if ci >= fc:
                    spc = s_per
            o = coff
            for _ in range(spc):
                if si >= len(sizes):
                    break
                out.append((o, sizes[si]))
                o += sizes[si]
                si += 1
    return out


def salvage_mp4(img: Image, info: dict, outdir: Path | None) -> dict:
    res = {"format": "mp4/mov"}
    moov_off = None
    pos = img.el
    step = 16 << 20
    while pos < img.plain_end and moov_off is None:
        blk = img.read(pos, step + 16)
        for m in re.finditer(b"moov", blk):
            o = pos + m.start() - 4
            if o < img.el:
                continue
            sz = struct.unpack(">I", img.read(o, 4))[0]
            if 8 < sz <= img.plain_end - o and img.read(o + 12, 4) in (b"mvhd", b"meta", b"udta", b"trak"):
                moov_off = o
                break
        pos += step
    if moov_off is None:
        res["moov_intact"] = False
        res["usable"] = False
        res["note"] = ("moov (sample index) not found after the prefix: file was probably "
                       "'faststart' (moov at front). Sample data in mdat survives but needs a "
                       "reference-file index rebuild (e.g. untrunc-style tools).")
        return res
    sz = struct.unpack(">I", img.read(moov_off, 4))[0]
    moov = img.read(moov_off, sz)
    samples = _mp4_samples(moov)
    intact = sum(1 for o, s in samples if o >= img.el and o + s <= img.plain_end)
    res.update({"moov_intact": True, "moov_offset": moov_off, "samples_total": len(samples),
                "samples_intact": intact,
                "sample_recovery_pct": round(100.0 * intact / len(samples), 2) if samples else 0.0})
    first_sample = min((o for o, s in samples), default=moov_off)
    ftyp = struct.pack(">I4s4sI4s4s", 24, b"ftyp", b"isom", 0x200, b"isom", b"mp41")
    msz = moov_off - 24
    hdr = (struct.pack(">I4s", msz, b"mdat") if msz < (1 << 32) else struct.pack(">I4sQ", 1, b"mdat", msz))
    patch = ftyp + hdr
    if moov_off < first_sample:
        res["repair"] = "not possible (moov precedes samples)"
    elif img.el < len(patch):
        res["repair"] = "not needed/possible (prefix shorter than synthetic header)"
    else:
        res["repair_patch"] = {"offset": 0, "hex": patch.hex(),
                               "what": "synthetic ftyp + mdat box spanning [24, moov) written into the lost prefix"}
    res["usable"] = intact > 0
    res["note"] = ("moov after mdat (camera/recorder layout) survives; a synthetic ftyp+mdat header "
                   "is patched into the (lost) prefix of the rebuilt file unless --no-repair. Samples "
                   "inside the prefix are zeros; decoders must resync at the first intact keyframe. "
                   "Playback not tested.")
    return res


# ----------------------------------------------------------------------------- VHD / VHDX / NTFS
def _ntfs_scan(img: Image, base: int = 0, limit: int | None = None):
    """Find NTFS boot sectors (primary or backup) at 512-aligned offsets in plaintext."""
    found = []
    pos = -(-img.el // 512) * 512
    end = img.plain_end if limit is None else min(limit, img.plain_end)
    step = 32 << 20
    while pos < end:
        blk = img.read(pos, min(step, end - pos))
        for m in re.finditer(rb"\xebR\x90NTFS    ", blk):
            if m.start() % 512:
                continue
            o = pos + m.start()
            bs = blk[m.start():m.start() + 512]
            if len(bs) < 512 or bs[510:512] != b"\x55\xaa":
                continue
            bps, spc = struct.unpack_from("<HB", bs, 11)
            tot, mft, mftm = struct.unpack_from("<QQQ", bs, 0x28)
            if bps not in (512, 1024, 2048, 4096) or spc == 0:
                continue
            cs = bps * (spc if spc < 128 else 1 << (256 - spc))
            cand_backup_start = o - tot * bps
            found.append({"offset": o, "bytes_per_sector": bps, "cluster_size": cs,
                          "total_sectors": tot, "mft_lcn": mft, "mftmirr_lcn": mftm,
                          "volume_start_if_backup": cand_backup_start if cand_backup_start >= 0 else None,
                          "raw": bs})
        pos += step
    return found


def salvage_disk(img: Image, info: dict, outdir: Path | None, cls: str) -> dict:
    res = {"format": cls}
    foot = img.read(img.size - 512, 512) if img.size >= 512 else b""
    if cls == "vhd":
        if foot[:8] == b"conectix":
            dtype = struct.unpack_from(">I", foot, 60)[0]
            cur = struct.unpack_from(">Q", foot, 48)[0]
            res["vhd_footer"] = {"disk_type": {2: "fixed", 3: "dynamic", 4: "differencing"}.get(dtype, dtype),
                                 "current_size": cur}
        else:
            res["vhd_footer"] = None
    if cls == "vhdx":
        res["vhdx_header_region_lost"] = img.el > 0
        res["note_vhdx"] = ("VHDX file-type identifier, headers (64K/128K), region tables (192K/256K), "
                            "and normally the BAT and metadata region lie within the first MiBs -> lost "
                            "whenever encLen exceeds them. Payload blocks after the prefix are guest "
                            "data but their virtual-offset mapping (BAT) is gone: use carving.")
    bss = _ntfs_scan(img)
    vols = []
    for b in bss:
        vs = b["volume_start_if_backup"]
        kind = "primary"
        if vs is not None and vs >= 0:
            # a backup boot sector sits at volume_start + total_sectors*bps
            if vs < img.el or img.read(vs, 512) == b["raw"]:
                kind = "backup"
        if kind == "primary":
            vs = b["offset"]
        if cls != "vhd":
            # VHDX/VMDK: file offsets are physical payload offsets; without the (lost) BAT the
            # guest/virtual position is unknown, so no volume/MFT arithmetic is meaningful
            vols.append({"boot_sector_at": b["offset"], "kind": "ntfs_boot_sector_in_payload",
                         "virtual_mapping": "unknown (BAT lost)", "cluster_size": b["cluster_size"],
                         "total_sectors": b["total_sectors"], "mft_lcn": b["mft_lcn"]})
            continue
        mft_off = vs + b["mft_lcn"] * b["cluster_size"]
        vols.append({"boot_sector_at": b["offset"], "kind": kind, "volume_start": vs,
                     "primary_boot_sector_lost": vs < img.el,
                     "mft_offset": mft_off, "mft_intact_start": mft_off >= img.el,
                     "cluster_size": b["cluster_size"], "total_sectors": b["total_sectors"]})
    res["ntfs_volumes"] = vols
    mft_rec = 0
    pos = -(-img.el // 1024) * 1024
    step = 32 << 20
    while pos < img.plain_end:
        blk = img.read(pos, min(step, img.plain_end - pos))
        mft_rec += sum(1 for m in re.finditer(b"FILE0", blk) if m.start() % 1024 == 0)
        pos += step
    res["mft_records_in_plaintext"] = mft_rec
    patches = []
    for v in vols:
        if v["kind"] == "backup" and v.get("primary_boot_sector_lost"):
            b0 = next(b for b in bss if b["offset"] == v["boot_sector_at"])
            patches.append({"offset": v["volume_start"], "hex": b0["raw"].hex(),
                            "what": "NTFS primary boot sector restored from backup boot sector"})
    if patches:
        res["repair_patches"] = patches
    res["usable"] = img.plain_end > img.el
    res["note"] = ("Raw guest data after the prefix is intact. The NTFS boot sector is restored from "
                   "its backup (patched into the lost prefix, unless --no-repair). If $MFT lies after "
                   "the prefix (mft_intact_start) NTFS tools may read the volume; otherwise carve "
                   "files (photorec/foremost) from the rebuilt image.")
    return res


def salvage_mssql(img: Image, info: dict, outdir: Path | None) -> dict:
    res = {"format": "mssql"}
    ps = 8192
    first = -(-img.el // ps) * ps
    ok = tot = 0
    first_ok = None
    off = first
    while off + ps <= img.plain_end:
        h = img.read(off, 96)
        if h.count(0) != len(h):
            tot += 1
            pid, fid = struct.unpack_from("<IH", h, 32)
            if h[0] == 1 and 1 <= h[1] <= 20 and pid == off // ps:
                ok += 1
                first_ok = first_ok if first_ok is not None else pid
        off += ps
    res.update({"pages_after_prefix": (img.plain_end - first) // ps if img.plain_end > first else 0,
                "nonzero_pages": tot, "pages_with_valid_header": ok, "first_valid_page_id": first_ok,
                "file_header_boot_gam_pages_lost": img.el > 0})
    res["usable"] = ok > 0
    res["note"] = ("Page 0 (file header), PFS/GAM/SGAM (1-3) and the boot page (9) are lost, so the "
                   "database cannot be attached. Pages after the prefix carry self-identifying "
                   "headers (m_pageId at +32 == offset/8192) and can be read by page-level tools.")
    return res


NOTES = {
    "jpeg": ("JPEG header (SOI, DQT, DHT, SOF) and the start of the entropy-coded scan are lost. "
             "Without restart markers the remaining scan cannot be resynchronised; expect the "
             "image to be unrecoverable unless it carries RST markers (header transplant from a "
             "same-camera JPEG can then work)."),
    "image": "Format header is lost; only formats with independent tiles/strips may be partially salvageable.",
    "media": "Container header lost; frame/packet-level carving of the remaining stream may recover media.",
    "ole": ("OLE/CFB header (sector size, FAT/DIFAT, directory start) is lost; streams after the prefix "
            "are present but unmapped. Use CFB carving tools."),
    "pst": ("PST/OST NDB header (root BBT/NBT pointers) at offset 0 is lost; blocks/pages after the "
            "prefix carry their own trailers and can be scanned by PST carving tools."),
    "access": "Jet/ACE header page lost; data pages after the prefix may be carved by page tools.",
    "archive": ("Most non-zip archives put their main header first (7z start header, RAR marker, gzip header): "
                "use format-specific repair (7z: end header is at the tail; tar: 512-byte headers carve well)."),
    "backup": "Backup container header lost; carve inner files from the rebuilt image.",
    "vmdk": "VMDK descriptor/grain directory near the start is lost; flat extents after the prefix are raw guest data.",
    "generic": "Leading encLen bytes lost; the remainder is byte-exact at original offsets.",
}


# ----------------------------------------------------------------------------- crypto (key modes)
_PURE = os.environ.get("AOQIN_PURE") == "1"


def _x25519(k: bytes, u: bytes) -> bytes:
    try:  # optional fast path
        if _PURE:
            raise ImportError
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
        return X25519PrivateKey.from_private_bytes(k).exchange(X25519PublicKey.from_public_bytes(u))
    except Exception:
        pass
    P = 2 ** 255 - 19
    A24 = 121665
    kk = bytearray(k)
    kk[0] &= 248
    kk[31] &= 127
    kk[31] |= 64
    s = int.from_bytes(kk, "little")
    x1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in reversed(range(255)):
        kt = (s >> t) & 1
        swap ^= kt
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        A, B = (x2 + z2) % P, (x2 - z2) % P
        AA, BB = A * A % P, B * B % P
        E = (AA - BB) % P
        C, D = (x3 + z3) % P, (x3 - z3) % P
        DA, CB = D * A % P, C * B % P
        x3 = (DA + CB) ** 2 % P
        z3 = x1 * (DA - CB) ** 2 % P
        x2 = AA * BB % P
        z2 = E * (AA + A24 * E) % P
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


def _hkdf32(ikm: bytes, salt: bytes, info: bytes) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()


def derive_keys(shared: bytes, salt: bytes):
    mix = _hkdf32(salt, b"DataGuard-Salt-V4", b"DataGuard-SaltMix")
    return (_hkdf32(shared, mix, b"DataGuard-AES256Key-V4"),
            _hkdf32(shared, mix, b"DataGuard-HMACKey-V4"))


# --- minimal pure-Python AES-256 (encrypt direction only, for CTR) ---
def _aes_tables():
    sbox = [0] * 256
    p = q = 1
    while True:
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        x = q ^ ((q << 1) | (q >> 7)) ^ ((q << 2) | (q >> 6)) ^ ((q << 3) | (q >> 5)) ^ ((q << 4) | (q >> 4))
        sbox[p] = (x ^ 0x63) & 0xFF
        if p == 1:
            break
    sbox[0] = 0x63

    def xt(a):
        return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1
    T = [[0] * 256 for _ in range(4)]
    for i in range(256):
        s = sbox[i]
        w = (xt(s) << 24) | (s << 16) | (s << 8) | (xt(s) ^ s)
        for r in range(4):
            T[r][i] = ((w >> (8 * r)) | (w << (32 - 8 * r))) & 0xFFFFFFFF
    return sbox, T


_SBOX, _T = None, None


def _aes256_expand(key: bytes):
    global _SBOX, _T
    if _SBOX is None:
        _SBOX, _T = _aes_tables()
    sb = _SBOX
    w = list(struct.unpack(">8I", key))
    rcon = 1
    for i in range(8, 60):
        t = w[i - 1]
        if i % 8 == 0:
            t = ((t << 8) | (t >> 24)) & 0xFFFFFFFF
            t = (sb[t >> 24] << 24) | (sb[(t >> 16) & 255] << 16) | (sb[(t >> 8) & 255] << 8) | sb[t & 255]
            t ^= rcon << 24
            rcon = ((rcon << 1) ^ 0x1B) & 0xFF if rcon & 0x80 else rcon << 1
        elif i % 8 == 4:
            t = (sb[t >> 24] << 24) | (sb[(t >> 16) & 255] << 16) | (sb[(t >> 8) & 255] << 8) | sb[t & 255]
        w.append(w[i - 8] ^ t)
    return w


def _aes256_block(w, blk: bytes) -> bytes:
    T0, T1, T2, T3 = _T[0], _T[1], _T[2], _T[3]
    sb = _SBOX
    s0, s1, s2, s3 = struct.unpack(">4I", blk)
    s0 ^= w[0]; s1 ^= w[1]; s2 ^= w[2]; s3 ^= w[3]
    k = 4
    for _ in range(13):
        t0 = T0[s0 >> 24] ^ T1[(s1 >> 16) & 255] ^ T2[(s2 >> 8) & 255] ^ T3[s3 & 255] ^ w[k]
        t1 = T0[s1 >> 24] ^ T1[(s2 >> 16) & 255] ^ T2[(s3 >> 8) & 255] ^ T3[s0 & 255] ^ w[k + 1]
        t2 = T0[s2 >> 24] ^ T1[(s3 >> 16) & 255] ^ T2[(s0 >> 8) & 255] ^ T3[s1 & 255] ^ w[k + 2]
        t3 = T0[s3 >> 24] ^ T1[(s0 >> 16) & 255] ^ T2[(s1 >> 8) & 255] ^ T3[s2 & 255] ^ w[k + 3]
        s0, s1, s2, s3 = t0, t1, t2, t3
        k += 4
    o = []
    for a, b, c, d, kk in ((s0, s1, s2, s3, w[56]), (s1, s2, s3, s0, w[57]),
                           (s2, s3, s0, s1, w[58]), (s3, s0, s1, s2, w[59])):
        o.append(((sb[a >> 24] << 24) | (sb[(b >> 16) & 255] << 16) | (sb[(c >> 8) & 255] << 8) | sb[d & 255]) ^ kk)
    return struct.pack(">4I", *o)


def aes256_ctr_xor(key: bytes, iv: bytes, data: bytes, offset: int = 0) -> bytes:
    """AES-256-CTR exactly as crypt.streamXORChunk: counter = IV + offset//16 (128-bit BE)."""
    try:
        if _PURE:
            raise ImportError
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        ctr = ((int.from_bytes(iv, "big") + offset // 16) % (1 << 128)).to_bytes(16, "big")
        dec = Cipher(algorithms.AES(key), modes.CTR(ctr)).encryptor()
        skip = offset % 16
        if skip:
            dec.update(bytes(skip))
        return dec.update(data) + dec.finalize()
    except ImportError:
        pass
    w = _aes256_expand(key)
    c = int.from_bytes(iv, "big") + offset // 16
    skip = offset % 16
    out = bytearray(len(data))
    i = 0
    ks = b""
    first = True
    while i < len(data):
        ks = _aes256_block(w, (c % (1 << 128)).to_bytes(16, "big"))
        c += 1
        if first and skip:
            ks = ks[skip:]
        first = False
        n = min(len(ks), len(data) - i)
        out[i:i + n] = bytes(a ^ b for a, b in zip(data[i:i + n], ks))
        i += n
    return bytes(out)


def decrypt_with_shared(src: Path, info: dict, shared: bytes, dst: Path | None) -> dict:
    salt, iv = bytes.fromhex(info["salt"]), bytes.fromhex(info["iv"])
    aes_key, mac_key = derive_keys(shared, salt)
    el = info["enc_len"]
    with open(src, "rb") as f:
        f.seek(HDR_LEN)
        mac = hmac.new(mac_key, digestmod=hashlib.sha256)
        left = el
        while left:
            b = f.read(min(CHUNK, left))
            if not b:
                break
            mac.update(b)
            left -= len(b)
        f.seek(HDR_LEN + info["orig_size"])
        tag = f.read(TAG_LEN)
    ok = hmac.compare_digest(mac.digest(), tag)
    r = {"hmac_ok": ok}
    if ok and dst is not None:
        dst.parent.mkdir(parents=True, exist_ok=True)
        with open(src, "rb") as fi, open(dst, "wb") as fo:
            fi.seek(HDR_LEN)
            pos = 0
            while pos < el:
                b = fi.read(min(CHUNK, el - pos))
                fo.write(aes256_ctr_xor(aes_key, iv, b, pos))
                pos += len(b)
            left = info["plain_bytes"]
            while left:
                b = fi.read(min(CHUNK, left))
                if not b:
                    break
                fo.write(b)
                left -= len(b)
            fo.truncate(info["orig_size"])
        r["decrypted_file"] = str(dst)
    return r


def keyscan(images: list[Path], targets: list[tuple[Path, dict]], step: int, max_prefix: int,
            log) -> dict:
    """Experimental: look for per-file X25519 shared secrets / ephemeral private keys left in
    raw memory images or pagefile.sys. Each candidate is verified by HMAC tag (shared secret)
    or by X25519 base-point multiplication == header ephemeral public key."""
    found = {}
    tlist = []
    for p, inf in targets:
        if inf["enc_len"] == 0 or inf["enc_len"] > max_prefix:
            continue
        with open(p, "rb") as f:
            f.seek(HDR_LEN)
            ct = f.read(inf["enc_len"])
            f.seek(HDR_LEN + inf["orig_size"])
            tag = f.read(TAG_LEN)
        mix = _hkdf32(bytes.fromhex(inf["salt"]), b"DataGuard-Salt-V4", b"DataGuard-SaltMix")
        tlist.append((p, inf, mix, ct, tag))
    pubs = {bytes.fromhex(inf["eph_pub"]): (p, inf) for p, inf in targets}
    have_fast = not _PURE
    try:
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        from cryptography.hazmat.primitives import serialization as _ser
        _RAW = (_ser.Encoding.Raw, _ser.PublicFormat.Raw)
    except ImportError:
        have_fast = False
    stats = {"candidates": 0, "targets_shared_check": len(tlist), "x25519_fast": have_fast,
             "note": "shared-secret check limited to files with enc_len <= max_prefix; "
                     "ephemeral-private check (all files) needs the 'cryptography' package"}
    for imgp in images:
        B = ((64 << 20) // step) * step
        with open(imgp, "rb") as f:
            off = 0
            while True:
                f.seek(off)
                blk = f.read(B + 31)
                if len(blk) < 32:
                    break
                for i in range(0, len(blk) - 31, step):
                    c = blk[i:i + 32]
                    if len(set(c)) < 20:
                        continue
                    stats["candidates"] += 1
                    for p, inf, mix, ct, tag in tlist:
                        if str(p) in found:
                            continue
                        prk = hmac.digest(mix, c, "sha256")
                        mk = hmac.digest(prk, b"DataGuard-HMACKey-V4\x01", "sha256")
                        if hmac.compare_digest(hmac.digest(mk, ct, "sha256"), tag):
                            found[str(p)] = {"kind": "shared_secret", "image": str(imgp),
                                             "offset": off + i, "secret": c}
                            log(f"[keyscan] shared secret for {p.name} at {imgp.name}+{off+i:#x}")
                    if have_fast and pubs:
                        pk = X25519PrivateKey.from_private_bytes(c).public_key().public_bytes(*_RAW)
                        if pk in pubs:
                            p, inf = pubs[pk]
                            found.setdefault(str(p), {"kind": "ephemeral_private", "image": str(imgp),
                                                      "offset": off + i, "secret": c})
                            log(f"[keyscan] ephemeral private key for {p.name} at {imgp.name}+{off+i:#x}")
                off += B
    stats["found"] = len(found)
    return {"stats": stats, "found": found}


# ----------------------------------------------------------------------------- driver
def iter_inputs(paths: list[str]):
    for p in paths:
        P = Path(p)
        if P.is_dir():
            for q in sorted(P.rglob("*")):
                if q.is_file() and not q.is_symlink():
                    yield P, q
        elif P.is_file():
            yield P.parent, P


def usable_verdict(info: dict, salv: dict | None) -> str:
    if info.get("status") == "not_dgcrpt":
        return "n/a"
    if info["orig_size"] == 0 or info["enc_len"] == 0:
        return "full"
    if info["plain_bytes"] == 0:
        return "none"
    if salv and salv.get("usable"):
        return "partial-structured"
    return "partial-raw"


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="AoQin/dataguard .AOQIN salvage tool (read-only on inputs). "
                    "Encrypted prefixes cannot be decrypted without the operator private key.")
    ap.add_argument("inputs", nargs="+", help=".AOQIN files or directories (scanned recursively for DGCRPT magic)")
    ap.add_argument("-o", "--out", help="output directory (required unless --dry-run)")
    ap.add_argument("--dry-run", action="store_true", help="parse/validate/statistics only; write nothing except --report")
    ap.add_argument("--report", help="JSON report path (default: <out>/aoqin_recovery_report.json; stdout in --dry-run)")
    ap.add_argument("--fill", choices=("zero", "marker"), default="zero", help="filler for the encrypted prefix")
    ap.add_argument("--no-salvage", action="store_true", help="only rebuild images, skip format-aware salvage")
    ap.add_argument("--no-repair", action="store_true",
                    help="do not patch format headers (MP4 ftyp/mdat, NTFS boot sector) into the lost prefix "
                         "of the rebuilt image; keep it purely zero/marker filled")
    ap.add_argument("--privkey", help="operator X25519 private key (hex or file); turns the tool into a real decryptor")
    ap.add_argument("--keyscan", nargs="+", metavar="IMAGE", help="EXPERIMENTAL: raw RAM image(s)/pagefile.sys to scan for per-file secrets")
    ap.add_argument("--keyscan-step", type=int, default=8)
    ap.add_argument("--operator-pub", default=KNOWN_OPERATOR_PUB.hex(),
                    help="operator X25519 public key of the build that encrypted the files "
                         "(default: the key embedded in the known AoQin build); used for ephemeral-key hits")
    ap.add_argument("--keyscan-max-prefix", type=int, default=64 << 10)
    ap.add_argument("-q", "--quiet", action="store_true")
    a = ap.parse_args(argv)
    if not a.dry_run and not a.out:
        ap.error("--out is required unless --dry-run")
    log = (lambda *x: None) if a.quiet else (lambda *x: print(*x, file=sys.stderr))
    out = Path(a.out).resolve() if a.out else None
    in_roots = [Path(p).resolve() for p in a.inputs]
    if out:
        for r in in_roots:
            if out == r or (r.is_dir() and r in out.parents):
                ap.error("output directory must not be inside an input directory")
        if not a.dry_run:
            out.mkdir(parents=True, exist_ok=True)
    priv = None
    if a.privkey:
        s = Path(a.privkey).read_text().strip() if Path(a.privkey).is_file() else a.privkey.strip()
        priv = bytes.fromhex(s)
        pub = _x25519(priv, (9).to_bytes(32, "little"))
        log(f"[privkey] derived public key {pub.hex()} "
            f"({'MATCHES' if pub == KNOWN_OPERATOR_PUB else 'does not match'} the known AoQin build key)")
    t0 = time.time()
    results, targets = [], []
    for root, p in iter_inputs(a.inputs):
        with open(p, "rb") as f:
            if f.read(8) != MAGIC:
                continue
        info = inspect_file(p)
        rel = p.relative_to(root) if root in p.parents else Path(p.name)
        info["relative"] = str(rel)
        dst = (out / rel.parent / info["original_name"]) if out else None
        salv = None
        if info.get("status") != "not_dgcrpt":
            targets.append((p, info))
            if not a.dry_run:
                rebuild(p, dst, info, a.fill)
                info["rebuilt_file"] = str(dst)
            if priv is not None:
                shared = _x25519(priv, bytes.fromhex(info["eph_pub"]))
                info["decrypt"] = decrypt_with_shared(
                    p, info, shared, None if a.dry_run else dst.with_name(info["original_name"] + ".decrypted"))
            if not a.no_salvage and 0 < info["enc_len"] < info["orig_size"] and info["plain_bytes"] > 0:
                img = Image(p, info)
                try:
                    cls = info["class"]
                    od = None if a.dry_run else dst
                    if cls in ("ooxml", "odf", "zip"):
                        salv = salvage_zip(img, info, od, cls)
                    elif cls == "pdf":
                        salv = salvage_pdf(img, info, od)
                    elif cls == "sqlite":
                        salv = salvage_sqlite(img, info, od)
                    elif cls == "mp4":
                        salv = salvage_mp4(img, info, od)
                    elif cls in ("vhd", "vhdx"):
                        salv = salvage_disk(img, info, od, cls)
                    elif cls == "mssql":
                        salv = salvage_mssql(img, info, od)
                    else:
                        salv = {"format": cls, "note": NOTES.get(cls, NOTES["generic"]), "usable": False}
                except Exception as ex:  # salvage must never abort the run
                    salv = {"format": info["class"], "error": f"{type(ex).__name__}: {ex}"}
                finally:
                    img.close()
                info["salvage"] = salv
                if salv and not a.dry_run and not a.no_repair:
                    pl = ([salv["repair_patch"]] if salv.get("repair_patch") else []) + salv.get("repair_patches", [])
                    applied = []
                    with open(dst, "r+b") as fo:
                        for pt in pl:
                            raw = bytes.fromhex(pt["hex"])
                            # only ever write inside the lost (encrypted) prefix
                            if pt["offset"] + len(raw) <= info["enc_len"]:
                                fo.seek(pt["offset"])
                                fo.write(raw)
                                applied.append({"offset": pt["offset"], "len": len(raw), "what": pt["what"]})
                    if applied:
                        salv["repairs_applied_in_place"] = applied
                    for pt in pl:
                        pt.pop("hex", None)
            elif info["class"] == "full_list":
                info["salvage"] = {"note": "extension on the 100% list: entire content encrypted; "
                                           "only key-based decryption or undelete of the original "
                                           "(tail beyond 100 KiB) can help"}
        info["usable"] = usable_verdict(info, salv)
        results.append(info)
        log(f"{info['usable']:>18}  {info.get('recovered_pct', 0):7.2f}%  {rel}")
    ks = None
    if a.keyscan:
        ks = keyscan([Path(x) for x in a.keyscan], targets, a.keyscan_step, a.keyscan_max_prefix, log)
        for p, inf in targets:
            hit = ks["found"].get(str(p))
            if not hit:
                continue
            if hit["kind"] == "shared_secret":
                shared = hit["secret"]
            else:
                shared = _x25519(hit["secret"], bytes.fromhex(a.operator_pub))
            dst = None if a.dry_run else (out / inf["relative"]).with_name(inf["original_name"] + ".decrypted")
            inf["keyscan_decrypt"] = decrypt_with_shared(p, inf, shared, dst)
            inf["keyscan_decrypt"]["source"] = {k: v for k, v in hit.items() if k != "secret"}
        for v in ks["found"].values():
            v.pop("secret", None)
    tot_orig = sum(r.get("orig_size", 0) for r in results)
    tot_plain = sum(r.get("plain_bytes", 0) for r in results)
    agg = {"files": len(results), "orig_bytes": tot_orig, "plain_bytes_recovered": tot_plain,
           "byte_recovery_pct": round(100.0 * tot_plain / tot_orig, 3) if tot_orig else 0.0,
           "by_usable": {}, "by_class": {}}
    for r in results:
        agg["by_usable"][r["usable"]] = agg["by_usable"].get(r["usable"], 0) + 1
        c = agg["by_class"].setdefault(r.get("class", "?"), {"files": 0, "orig": 0, "plain": 0, "structured": 0})
        c["files"] += 1
        c["orig"] += r.get("orig_size", 0)
        c["plain"] += r.get("plain_bytes", 0)
        c["structured"] += r["usable"] in ("full", "partial-structured")
    for c in agg["by_class"].values():
        c["byte_pct"] = round(100.0 * c["plain"] / c["orig"], 3) if c["orig"] else 0.0
    rep = {"tool": "aoqin_recover.py", "version": VERSION, "generated": time.strftime("%Y-%m-%dT%H:%M:%S"),
           "dry_run": a.dry_run, "elapsed_s": round(time.time() - t0, 2), "aggregate": agg,
           "keyscan": ks["stats"] if ks else None, "files": results,
           "limitations": "Encrypted prefixes are not decrypted without the operator private key "
                          "(X25519). Byte recovery % is not file usability."}
    js = json.dumps(rep, indent=1, default=str)
    if a.report:
        Path(a.report).write_text(js)
    elif a.dry_run:
        print(js)
    else:
        (out / "aoqin_recovery_report.json").write_text(js)
    log(f"files={agg['files']} byte_recovery={agg['byte_recovery_pct']}% usable={agg['by_usable']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
