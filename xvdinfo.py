#!/usr/bin/env python3
"""xvdinfo v0.1.0 - inspect XVD/MSIXVC prefix containers and verify local files.

Works on both container flavours:
  * Windows Xbox app:  <root>/.GAMES/<Game>/<GUID>            (plus  Content/  next to it)
  * Nexus Launcher:   <install>/.xodus-streaming.msixvc       (plus the files next to it)

The layout, region and segment-metadata parsing mirrors nexus-backend
crates/msixvc/src/{models/xvd/*.rs,xvd.rs,math.rs,layout.rs} at commit 9b55c2d.
Nothing here decrypts: ciphertext pages are checked against the container's
level-0 hash tree (truncated SHA-256), which needs no key and no network.

Stdlib only. Reads the container and the local files strictly read-only.
"""
import argparse
import hashlib
import json
import os
import struct
import sys
import uuid

PAGE = 4096
HASH_ENTRY = 24
ENTRIES_PER_PAGE = PAGE // HASH_ENTRY  # 170
KEEP_ENCRYPTED_ON_DISK = 1
VOLUME_FLAGS = [
    (1 << 0, "READ_ONLY"), (1 << 1, "ENCRYPTION_DISABLED"), (1 << 2, "DATA_INTEGRITY_DISABLED"),
    (1 << 3, "LEGACY_SECTOR_SIZE"), (1 << 4, "RESILIENCY_ENABLED"), (1 << 5, "SRA_READ_ONLY"),
    (1 << 6, "REGION_ID_IN_XTS"), (1 << 7, "ERA_SPECIFIC"),
]
REGION_FLAGS = [
    (1 << 0, "RESIDENT"), (1 << 1, "INITIAL_PLAY"), (1 << 2, "PREVIEW"),
    (1 << 3, "FILE_SYSTEM_METADATA"), (1 << 4, "PRESENT"), (1 << 5, "ON_DEMAND"),
    (1 << 6, "AVAILABLE"),
]
REGION_IDS = {
    0x40000001: "MetadataXvc", 0x40000002: "MetadataFilesystem", 0x40000003: "Unknown",
    0x40000004: "EmbeddedXvd", 0x40000005: "Header", 0x40000006: "MutableData",
}


def pages(nbytes):
    return (nbytes + PAGE - 1) // PAGE


def sha256_20(data):
    """The truncated SHA-256 a level-0 hash entry holds for one ciphertext page."""
    return hashlib.sha256(data).digest()[:20]


def guid_le(raw):
    return str(uuid.UUID(bytes_le=bytes(raw))).upper()


def bits(value, table):
    names = [name for bit, name in table if value & bit]
    unknown = value & ~sum(bit for bit, _ in table)
    if unknown:
        names.append(f"0x{unknown:x}")
    return "|".join(names) if names else "0"


def utf16(raw):
    return bytes(raw).decode("utf-16-le", errors="replace").split("\0", 1)[0]


class Reader:
    def __init__(self, path):
        self.path = path
        self.fd = os.open(path, os.O_RDONLY)
        self.size = os.fstat(self.fd).st_size

    def read(self, offset, length):
        chunks = []
        remaining = length
        while remaining > 0:
            chunk = os.pread(self.fd, remaining, offset)
            if not chunk:
                raise EOFError(f"{self.path}: read {length} bytes at 0x{offset:x} past end of file (size 0x{self.size:x})")
            chunks.append(chunk)
            offset += len(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def close(self):
        os.close(self.fd)


class Container:
    def __init__(self, path):
        self.r = Reader(path)
        self.path = path
        head = self.r.read(0, PAGE)
        if head[0x200:0x208] != b"msft-xvd":
            raise ValueError(f"{path}: no 'msft-xvd' magic at 0x200")
        # Field order mirrors XvdHeader::try_parse (models/xvd/structs.rs); the cursor must end at 4096.
        cur = [0x208]
        take = lambda n: (head[cur[0]:cur[0] + n], cur.__setitem__(0, cur[0] + n))[0]
        u32 = lambda: struct.unpack("<I", take(4))[0]
        u64 = lambda: struct.unpack("<Q", take(8))[0]
        u16 = lambda: struct.unpack("<H", take(2))[0]
        self.volume_flags = u32()
        self.format_version = u32()
        self.file_time_created = u64()
        self.drive_size = u64()
        self.vduid = guid_le(take(16))
        self.uduid = guid_le(take(16))
        self.top_hash_block_hash = take(32).hex()
        self.original_xvc_data_hash = take(32).hex()
        self.xvd_type = u32()
        self.content_type = u32()
        self.embedded_xvd_length = u32()
        self.user_data_length = u32()
        self.xvc_data_length = u32()
        self.dynamic_header_length = u32()
        self.block_size = u32()
        self.ext_entries = [struct.unpack("<IIQII", take(24)) for _ in range(4)]
        self.capabilities = [u16() for _ in range(8)]
        self.pe_catalog_hash = take(32).hex()
        self.embedded_xvd_pduid = guid_le(take(16))
        take(0x10)  # reserved13c
        self.key_material = take(32).hex()
        self.user_data_hash = take(32).hex()
        self.sandbox_id = take(16).hex()
        self.product_id = guid_le(take(16))
        self.package_version_id = guid_le(take(16))
        build, patch, minor, major = u16(), u16(), u16(), u16()
        self.package_version = f"{major}.{minor}.{patch}.{build}"
        self.pe_catalog_caps = [u16() for _ in range(0x10)]
        self.pe_catalogs = take(0x80).hex()
        self.writeable_expiration_date = u32()
        self.writeable_policy_flags = u32()
        self.persistent_local_storage_size = u32()
        self.mutable_page_count = take(1)[0]
        take(1 + 0x10 + 0xA)  # unknown271, unknown272, reserved282
        self.sequence_number = struct.unpack("<q", take(8))[0]
        take(8 + 4)  # required_system_version, odk_keyslot_id
        take(0xB54)  # reservedd2a0
        self.resilient_data_offset = u64()
        self.resilient_data_length = u32()
        if cur[0] != PAGE:
            raise ValueError(f"{path}: header cursor ended at 0x{cur[0]:x}, expected 0x1000")

        # XvdLayout: header(3 pages), embedded_xvd, mutable_data, hash_tree, user_data, xvc_info, dynamic_header, drive_data
        hashed = pages(self.user_data_length) + pages(self.xvc_data_length) + pages(self.dynamic_header_length) + pages(self.drive_size)
        stored = lambda n: 0 if n == 1 else n
        lvl = lambda n: (stored(n) + ENTRIES_PER_PAGE - 1) // ENTRIES_PER_PAGE
        self.l0, self.l1, self.l2, self.l3 = max(lvl(hashed), 1), 0, 0, 0
        self.l1 = lvl(self.l0)
        self.l2 = lvl(self.l1)
        self.l3 = lvl(self.l2)
        self.hashed_pages = hashed
        self.hash_tree_levels = 1 + (self.l1 > 0) + (self.l2 > 0) + (self.l3 > 0)
        cur = 3
        self.embedded_xvd_page, cur = cur, cur + pages(self.embedded_xvd_length)
        self.mutable_page, cur = cur, cur + self.mutable_page_count
        self.hash_tree_page, cur = cur, cur + self.l0 + self.l1 + self.l2 + self.l3
        self.user_data_page, cur = cur, cur + pages(self.user_data_length)
        self.xvc_info_page, cur = cur, cur + pages(self.xvc_data_length)
        self.dynamic_header_page, cur = cur, cur + pages(self.dynamic_header_length)
        self.drive_data_page = cur
        self.layout_end_page = cur + pages(self.drive_size)

        self.regions = []
        if self.xvc_data_length > 0:
            info = self.r.read(self.xvc_info_page * PAGE, 3496)
            self.xvc_content_id = guid_le(info[0:16])
            self.xvc_keys = [i for i in range(0xC0) if info[16 + 16 * i: 32 + 16 * i] != b"\0" * 16]
            self.xvc_version, self.region_count = struct.unpack_from("<II", info, 0xD10)
            self.xvc_flags = struct.unpack_from("<I", info, 0xD18)[0]
            pos = self.xvc_info_page * PAGE + 3496
            for _ in range(self.region_count):
                rh = self.r.read(pos, 128)
                pos += 128
                region_id, key_id, _pad, flags, first_segment = struct.unpack_from("<IHHII", rh, 0)
                offset, length, rhash = struct.unpack_from("<QQQ", rh, 0x50)
                self.regions.append({
                    "id": region_id, "id_name": REGION_IDS.get(region_id, f"Other(0x{region_id:08x})"),
                    "key_id": key_id, "encrypted": key_id < 0xC0, "flags": bits(flags, REGION_FLAGS),
                    "first_segment_index": first_segment, "description": utf16(rh[16:0x50]),
                    "offset": offset, "length": length, "hash": rhash,
                })
        self.encrypted_regions = [r for r in self.regions if r["encrypted"]]
        for r in self.encrypted_regions:
            if r["key_id"] != 0:
                raise ValueError(f"{path}: encrypted region {r['id_name']} uses KeyID {r['key_id']}, xodus only supports KeyID 0")

        self.package_files = {}
        self.segments = []
        self.files = {}
        self._parse_user_data()

    def _parse_user_data(self):
        base = self.user_data_page * PAGE
        if self.user_data_length == 0:
            return
        length, version, kind, _unknown = struct.unpack("<4I", self.r.read(base, 16))
        self.user_data = {"length": length, "version": version, "type": kind}
        if kind != 0:
            return
        header = self.r.read(base + length, 528)
        version, name, count = struct.unpack_from("<I520sI", header, 0)
        self.package_full_name = utf16(name)
        pos = base + length + 528
        for _ in range(count):
            entry = self.r.read(pos, 528)
            pos += 528
            path, size, offset = struct.unpack_from("<520sII", entry, 0)
            self.package_files[utf16(path)] = {"offset": base + 16 + offset, "length": size}
        meta = self.package_files.get("SegmentMetadata.bin")
        if meta is None:
            self.segment_metadata = None
            return
        raw = self.r.read(meta["offset"], meta["length"])
        if raw[:4] != b" PFX":
            raise ValueError(f"{self.path}: SegmentMetadata.bin has no ' PFX' magic")
        v0, v1, header_length, segment_count, paths_length = struct.unpack_from("<5I", raw, 4)
        self.segment_metadata = {"version": [v0, v1], "header_length": header_length, "segment_count": segment_count,
                                 "file_paths_length": paths_length, "pduid": guid_le(raw[24:40])}
        paths_offset = header_length + segment_count * 0x10
        segments = []
        pos = 100
        for _ in range(segment_count):
            flags, path_length, path_offset, filesize = struct.unpack_from("<HHIQ", raw, pos)
            pos += 16
            name = raw[paths_offset + path_offset: paths_offset + path_offset + path_length * 2].decode("utf-16-le", errors="replace")
            segments.append({"flags": flags, "path": name, "filesize": filesize})
        self.segments = segments
        for section in self.encrypted_regions:
            start_page = pages(section["offset"])
            end = section["offset"] + section["length"]
            page_offset = start_page
            for index in range(section["first_segment_index"], segment_count):
                segment = segments[index]
                page_length = 1 if segment["filesize"] == 0 else pages(segment["filesize"])
                if page_offset * PAGE >= end:
                    break
                self.files[segment["path"]] = {
                    "offset": page_offset * PAGE, "length": segment["filesize"],
                    "keep_encrypted": bool(segment["flags"] & KEEP_ENCRYPTED_ON_DISK),
                    "region_id": section["id"], "first_page": start_page,
                }
                page_offset += page_length

    def level0_entry(self, hashed_index):
        """(byte offset in container, (hash20, unit)) for a hashed page index, as xvd.rs `parse` resolves it."""
        exponent = ENTRIES_PER_PAGE ** 2
        block = hashed_index // ENTRIES_PER_PAGE
        remaining = self.hash_tree_levels - 1
        if remaining > 0:
            block += (self.hashed_pages + exponent - 1) // exponent
            remaining -= 1
        if remaining > 0:
            block += (self.hashed_pages + exponent * ENTRIES_PER_PAGE - 1) // (exponent * ENTRIES_PER_PAGE)
            remaining -= 1
        if remaining > 0:
            block += (self.hashed_pages + exponent * ENTRIES_PER_PAGE ** 2 - 1) // (exponent * ENTRIES_PER_PAGE ** 2)
        at = self.hash_tree_page * PAGE + block * PAGE + (hashed_index % ENTRIES_PER_PAGE) * HASH_ENTRY
        entry = self.r.read(at, HASH_ENTRY)
        return at, (entry[:20], struct.unpack_from("<I", entry, 20)[0])

    def verify_file(self, local_path, info):
        """Hash every full ciphertext page. Windows keeps the logical size, Nexus the page-padded
        one; an unpadded tail is reported as such instead of as a corruption."""
        size = os.path.getsize(local_path)
        need = pages(info["length"]) * PAGE if info["keep_encrypted"] else info["length"]
        result = {"local_size": size, "stored_length": need, "size_ok": size >= need, "pages": pages(info["length"]),
                  "pages_hashed": 0, "pages_ok": 0, "first_bad_page": None, "beyond_container": False, "first_unit": None,
                  "tail_bytes": 0, "zero_tail": False}
        start = info["offset"] // PAGE - self.user_data_page
        remainder = info["length"] % PAGE
        with open(local_path, "rb", buffering=0) as fh:
            for k in range(result["pages"]):
                if start + k >= self.hashed_pages:
                    result["beyond_container"] = True
                    break
                _at, (expected, unit) = self.level0_entry(start + k)
                if k == 0:
                    result["first_unit"] = unit
                page = fh.read(PAGE)
                if len(page) < PAGE:
                    result["tail_bytes"] = len(page)
                    break
                result["pages_hashed"] += 1
                if hashlib.sha256(page).digest()[:20] == expected:
                    result["pages_ok"] += 1
                elif k == result["pages"] - 1 and remainder and not any(page[remainder:]):
                    # The final data unit beyond the logical length is zero-filled (a padded copy).
                    result["zero_tail"] = True
                elif result["first_bad_page"] is None:
                    result["first_bad_page"] = k
        # Every page read matched: all of them, or all but a trailing partial page (Windows keeps the logical size).
        complete = not result["beyond_container"] and result["first_bad_page"] is None and (
            result["pages_hashed"] == result["pages"] or 0 < result["tail_bytes"] < PAGE)
        result["unpadded"] = bool(info["keep_encrypted"] and complete and 0 < result["tail_bytes"] < PAGE)
        result["ok"] = complete and result["size_ok"]
        return result

    def summary(self):
        return {
            "path": self.path, "size": self.r.size,
            "format_version": self.format_version, "xvd_type": self.xvd_type, "content_type": self.content_type,
            "volume_flags": bits(self.volume_flags, VOLUME_FLAGS),
            "vduid": self.vduid, "uduid": self.uduid, "product_id": self.product_id,
            "package_version": self.package_version, "package_version_id": self.package_version_id,
            "drive_size": self.drive_size,
            "layout_pages": {"header": 0, "embedded_xvd": self.embedded_xvd_page, "mutable": self.mutable_page,
                             "hash_tree": self.hash_tree_page, "user_data": self.user_data_page,
                             "xvc_info": self.xvc_info_page, "dynamic_header": self.dynamic_header_page,
                             "drive_data": self.drive_data_page, "end": self.layout_end_page},
            "hash_tree_pages": {"level0": self.l0, "level1": self.l1, "level2": self.l2, "level3": self.l3},
            "hash_tree_levels": self.hash_tree_levels,
            "hashed_pages": self.hashed_pages,
            "xvc": {"content_id": self.xvc_content_id, "version": self.xvc_version, "key_ids": self.xvc_keys} if self.regions else None,
            "user_data": getattr(self, "user_data", None),
            "package_full_name": getattr(self, "package_full_name", None),
            "package_files": {k: v["length"] for k, v in self.package_files.items()},
            "segment_metadata": getattr(self, "segment_metadata", None),
            "regions": self.regions,
        }

    def close(self):
        self.r.close()


def human(nbytes):
    value = float(nbytes)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024 or unit == "TiB":
            return f"{value:.2f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024
    return f"{nbytes} B"


def print_summary(c):
    s = c.summary()
    lp = s["layout_pages"]
    print(f"container      : {c.path}")
    print(f"  file size    : {c.r.size} ({human(c.r.size)})")
    print(f"  format/type  : v{s['format_version']} xvd_type={s['xvd_type']} content_type={s['content_type']} flags={s['volume_flags']}")
    print(f"  vduid        : {s['vduid']}   (uduid {s['uduid']})")
    print(f"  product      : {s['product_id']}   package {s['package_version_id']} v{s['package_version']}")
    if s.get("package_full_name"):
        print(f"  package name : {s['package_full_name']}")
    print(f"  drive size   : {c.drive_size} ({human(c.drive_size)})   hashed pages: {c.hashed_pages}")
    print("  layout (page / byte offset):")
    for name in ("header", "embedded_xvd", "mutable", "hash_tree", "user_data", "xvc_info", "dynamic_header", "drive_data", "end"):
        print(f"    {name:<15} page {lp[name]:>10}  byte 0x{lp[name] * PAGE:>12x}")
    print(f"  hash tree    : L0={c.l0} L1={c.l1} L2={c.l2} L3={c.l3} pages")
    for r in c.regions:
        print(f"  region 0x{r['id']:08x} {r['id_name']:<18} key={r['key_id']:<4} enc={str(r['encrypted']):<5} first_seg={r['first_segment_index']:<6} "
              f"off=0x{r['offset']:x} len=0x{r['length']:x} ({human(r['length'])}) flags={r['flags']} desc={r['description']!r}")
    meta = s.get("segment_metadata")
    if meta:
        print(f"  SegmentMetadata.bin: {meta['segment_count']} segments, versions {meta['version']}, pduid {meta['pduid']}")
    else:
        print("  SegmentMetadata.bin: ABSENT (classic NTFS-metadata layout)")


def verify(c, root, quiet=False):
    rows, bad = [], 0
    for name, info in sorted(c.files.items()):
        local = os.path.join(root, *name.replace("\\", "/").split("/"))
        row = {"file": name, "keep_encrypted": info["keep_encrypted"], "length": info["length"], "offset": info["offset"]}
        if not os.path.isfile(local):
            row.update(status="MISSING", local=local)
        elif not info["keep_encrypted"]:
            local_size = os.path.getsize(local)
            row.update(status="plain" if local_size >= info["length"] else "placeholder" if local_size == 0 else "SHORT",
                       local_size=local_size, size_ok=local_size >= info["length"])
        else:
            v = c.verify_file(local, info)
            status = "ok" if v["ok"] else "UNPADDED" if v["unpadded"] else "BAD"
            row.update(status=status, **v)
        if row["status"] not in ("ok", "plain", "UNPADDED", "placeholder"):
            bad += 1
        rows.append(row)
        if not quiet or row['keep_encrypted'] or row['status'] in ('MISSING', 'BAD'):
            mark = {"ok": "OK  ", "plain": "plain", "MISSING": "MISS", "BAD": "BAD ", "UNPADDED": "PAD?", "placeholder": "ZERO", "SHORT": "SHORT"}[row["status"]]
            if row["keep_encrypted"]:
                extra = (f"local={row['local_size']} stored={row['stored_length']} hash {row['pages_ok']}/{row['pages_hashed']} full pages of {row['pages']}"
                         + (f" +{row['tail_bytes']}B unpadded tail" if row.get("tail_bytes") else "")
                         + (" zero-filled tail" if row.get("zero_tail") else "")
                         + (f" FIRST_BAD_PAGE={row['first_bad_page']}" if row.get("first_bad_page") is not None and not row.get("zero_tail") else "")
                         + (" BEYOND_CONTAINER" if row.get("beyond_container") else ""))
            else:
                extra = f"local={row.get('local_size')}"
            print(f"    {mark} {'enc ' if row['keep_encrypted'] else 'plain'} {human(row['length']):>12}  @0x{row['offset']:<12x} {name}  [{extra}]")
    enc = sum(1 for r in rows if r["keep_encrypted"])
    count = lambda status: sum(1 for r in rows if r["status"] == status)
    print(f"  files: {len(rows)} total, {enc} encrypted, {count('plain')} plain, {count('MISSING')} missing, {count('BAD')} failing hash, "
          f"{count('UNPADDED')} need page padding, {count('placeholder')} not downloaded (0-byte placeholders), {count('SHORT')} short; problems={bad}")
    return rows, bad


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", action="version", version="xvdinfo 0.1.0")
    sub = ap.add_subparsers(dest="cmd", required=True)
    info = sub.add_parser("info", help="print the container layout")
    info.add_argument("container")
    check = sub.add_parser("verify", help="hash-check local files against the container")
    check.add_argument("container")
    check.add_argument("root", help="directory holding the package files (Windows Content/ or the Nexus install dir)")
    check.add_argument("--quiet", action="store_true")
    dump = sub.add_parser("json", help="machine-readable summary")
    dump.add_argument("container")
    args = ap.parse_args()
    try:
        c = Container(args.container)
    except (OSError, ValueError) as error:
        sys.exit(f"xvdinfo: {error}")
    try:
        if args.cmd in ("info", "verify"):
            print_summary(c)
        if args.cmd == "verify":
            print("  local files:")
            _rows, bad = verify(c, args.root, args.quiet)
            sys.exit(1 if bad else 0)
        if args.cmd == "json":
            json.dump(c.summary(), sys.stdout, indent=1)
            print()
    finally:
        c.close()


if __name__ == "__main__":
    main()
