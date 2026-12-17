#!/usr/bin/env python3
"""xodusimport - reuse a Windows Xbox app (.GAMES) install from Nexus Launcher / xodus-cli.

Windows keeps an Xbox / PC Game Pass title as
    <root>/.GAMES/<Game>/<GUID>        stripped XVD container (header + hash tree + user data + NTFS metadata)
    <root>/.GAMES/<Game>/Content/      package files; encrypted images stay XTS ciphertext at logical size
Nexus Launcher / `xodus-cli run` wants
    <install>/.xodus-streaming.msixvc  the same container (a Windows container is a byte-identical prefix)
    <install>/<package files>          encrypted images padded to whole 4 KiB XTS data units
and it refuses encrypted images whose canonical path leaves the install directory (run.rs
resolve_package_file). So an import is
  * container              -> symlink (always tracks the Windows install)
  * encrypted images       -> real zero-padded copies inside real directories
  * package manifests      -> small real copies
  * everything else        -> symlinks into the NTFS tree
Nothing is written to the NTFS volume and nothing large is copied. Sources are opened read-only.
"""
import argparse
import datetime
import fnmatch
import glob
import hashlib
import json
import os
import re
import shutil
import subprocess
import urllib.request
import sys
import xml.etree.ElementTree as ET

sys.dont_write_bytecode = True  # leave no __pycache__ behind, wherever the project folder lives
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import xvdinfo  # noqa: E402
from xvdinfo import PAGE, pages, sha256_20  # noqa: E402

VERSION = "0.2.4"
MARKER = ".xodus-import.json"
DLC_MARKER = ".nexus-content-complete.json"
DLC_META_PREFIX = ".xodus-import-"
DLC_BIND_MIN_BYTES = 16 << 20
FSTAB_DLC_MARK_PREFIX = "# xodus-windows-import-dlc: "
CONTAINER_NAME = ".xodus-streaming.msixvc"
LAUNCHER_LOCK = ".nexus-streaming.lock"
MANIFEST_FILES = {"appxmanifest.xml", "microsoftgame.config", "resources.pri", "package.manifest"}
MANIFEST_GLOBS = ("layout_*.xml",)
MAX_MANIFEST_BYTES = 8 << 20
GUID_RE = re.compile(r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$")
DEFAULT_GAMES = "/media/barnabe/DISK/.GAMES"
DEFAULT_ROOT = os.path.expanduser("~/Games/Xodus Nexus")
DEFAULT_PROFILE = os.path.expanduser("~/.config/xodus-nexus")


def human(nbytes):
    return xvdinfo.human(nbytes)


def now_iso():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def win_key(name):
    return name.replace("\\", "/").lower()


def is_manifest(rel_dir, name):
    return rel_dir == "" and (name.lower() in MANIFEST_FILES or any(fnmatch.fnmatchcase(name.lower(), g) for g in MANIFEST_GLOBS))


def is_container(path):
    try:
        with open(path, "rb") as fh:
            head = fh.read(0x208)
    except OSError:
        return False
    return len(head) == 0x208 and head[0x200:] == b"msft-xvd"


def resolve_on_disk(root, windows_rel):
    """Component-wise case-insensitive lookup like resolve_package_file; exact case wins, ambiguity loses."""
    current, parts = root, []
    for part in windows_rel.replace("\\", "/").split("/"):
        if part in ("", ".", ".."):
            return None
        try:
            entries = os.listdir(current)
        except OSError:
            return None
        if part in entries:
            match = part
        else:
            folded = [entry for entry in entries if entry.lower() == part.lower()]
            if len(folded) != 1:
                return None
            match = folded[0]
        current = os.path.join(current, match)
        parts.append(match)
    return "/".join(parts) if os.path.isfile(current) else None


def resolve_in_import(root, windows_rel):
    """The backend's resolve_package_file on the import directory, canonical-containment rule included."""
    base = os.path.realpath(root)
    current = base
    for part in windows_rel.replace("\\", "/").split("/"):
        if part in ("", ".", ".."):
            return None
        try:
            entries = os.listdir(current)
        except OSError:
            return None
        if part in entries:
            match = part
        else:
            folded = [entry for entry in entries if entry.lower() == part.lower()]
            if len(folded) != 1:
                return None
            match = folded[0]
        current = os.path.join(current, match)
        real = os.path.realpath(current)
        if os.path.commonpath([base, real]) != base:
            return "ESCAPES"
    return os.path.relpath(current, base) if os.path.isfile(current) else None


def read_manifest(directory):
    """(config_xml, appx_xml, config_bytes, appx_bytes) with the launcher's case-insensitive lookup."""
    try:
        entries = os.listdir(directory)
    except OSError:
        return None
    find = lambda name: next((e for e in entries if e.lower() == name), None)
    result = {}
    for key, name in (("config", "microsoftgame.config"), ("appx", "appxmanifest.xml")):
        entry = find(name)
        path = os.path.join(directory, entry) if entry else None
        try:
            raw = open(path, "rb").read() if path else b""
        except OSError:
            raw = b""
        parsed = None
        if raw:
            try:
                parsed = ET.fromstring(raw.decode("utf-8-sig"))
            except ET.ParseError:
                parsed = None
        result[key] = (parsed, path, len(raw))
    return result["config"], result["appx"]


def manifest_executable(config, appx):
    root = config[0] if config and config[0] is not None else None
    if root is not None:
        for node in root.iter("Executable"):
            dev_only = node.get("isDevOnly")
            name = node.get("Name")
            if name is not None and dev_only in (None, "false"):
                return name  # verbatim, exactly what the launcher passes as `--exe`
    if appx and appx[0] is not None:
        for node in appx[0].iter("Application"):
            if node.get("Executable"):
                return node.get("Executable")
    return None


def find_games(games_root):
    for entry in sorted(os.scandir(games_root), key=lambda e: e.name.lower()):
        if not entry.is_dir(follow_symlinks=False):
            continue
        try:
            containers = [f.path for f in os.scandir(entry.path) if GUID_RE.match(f.name) and f.is_file(follow_symlinks=False) and is_container(f.path)]
        except OSError:
            continue
        if containers and os.path.isdir(os.path.join(entry.path, "Content")):
            yield entry.name, entry.path, containers


def parse_source(game_dir, containers):
    if len(containers) != 1:
        raise SystemExit(f"xodusimport: {game_dir} holds {len(containers)} XVD containers; pass --container explicitly:\n  " + "\n  ".join(containers))
    container_path = containers[0]
    content = os.path.join(game_dir, "Content")
    container = xvdinfo.Container(container_path)
    config, appx = read_manifest(content)
    return container_path, content, container, config, appx


def plan_import(container, content, config, appx):
    """Classify package files. Returns (copies, placeholders, extra) or raises on anything that blocks an import."""
    copies, blockers, placeholders = {}, [], []
    for name, info in sorted(container.files.items()):
        if not info["keep_encrypted"]:
            continue
        rel = resolve_on_disk(content, name)
        if rel is None:
            blockers.append(f"encrypted image is missing on disk: {name}")
            continue
        check = container.verify_file(os.path.join(content, rel), info)
        if not (check["ok"] or check["unpadded"]):
            blockers.append(f"encrypted image does not match the container: {name} ({check['pages_ok']}/{check['pages_hashed']} pages"
                            + (f", first bad page {check['first_bad_page']}" if check["first_bad_page"] is not None else "") + ")")
            continue
        copies[rel] = {"kind": "encrypted", "length": info["length"], "stored_length": check["stored_length"], "padded_bytes": check["stored_length"] - check["local_size"]}
    exe = manifest_executable(config, appx)
    if exe and win_key(exe) not in {win_key(c) for c in copies}:
        rel = resolve_on_disk(content, exe)
        if rel is None:
            blockers.append(f"the manifest executable is missing on disk: {exe}")
        else:
            copies[rel] = {"kind": "executable", "length": os.path.getsize(os.path.join(content, rel)), "stored_length": None, "padded_bytes": 0}
    if config is None or (config[2] == 0 and appx[2] == 0):
        blockers.append("Content has neither MicrosoftGame.config nor appxmanifest.xml")
    container_lengths = {win_key(n): info["length"] for n, info in container.files.items()}
    for dirpath, _dirs, files in os.walk(content):
        rel_dir = os.path.relpath(dirpath, content)
        rel_dir = "" if rel_dir == "." else rel_dir
        for name in files:
            rel = f"{rel_dir}/{name}" if rel_dir else name
            if os.path.getsize(os.path.join(dirpath, name)) == 0 and container_lengths.get(win_key(rel), 0) > 0:
                placeholders.append(rel)
    placeholders.sort()
    if placeholders:
        # REDengine (e.g. Cyberpunk 2077) validates ArchiveLanguageMap.xml against XPackageEnumerateChunkAvailability;
        # when uninstalled voiceover stubs are omitted, copy and prune it alongside layout_*.xml.
        ph_names = {os.path.basename(p).lower() for p in placeholders}
        for rel in ("archive/pc/ArchiveLanguageMap.xml",):
            resolved = resolve_on_disk(content, rel.replace("/", "\\"))
            if resolved:
                raw = open(os.path.join(content, resolved), "rb").read()
                pruned, changed = prune_archive_language_map(raw, ph_names)
                if changed:
                    copies[resolved] = {"kind": "pruned_langmap", "length": len(pruned), "stored_length": None, "padded_bytes": 0}
    return copies, placeholders, blockers, exe


def _layout_fg_rel(fg):
    dest = (fg.get("DestinationPath") or "").replace("\\", "/").strip("/")
    inc = (fg.get("Include") or "").replace("\\", "/").lstrip("/")
    return f"{dest}/{inc}" if dest else inc


def prune_layout_xml(raw_bytes, placeholder_keys):
    """Drop uninstalled placeholder chunks/FileGroups from a copied layout_<GUID>.xml.

    Nexus's xgameruntime returns XPackageChunkAvailability::Unavailable (3) for any declared
    chunk whose files are absent on disk; games like Cyberpunk 2077 assert on Unavailable (3).
    """
    if not placeholder_keys:
        return raw_bytes, 0
    bom = b"\xef\xbb\xbf" if raw_bytes.startswith(b"\xef\xbb\xbf") else b""
    text = raw_bytes.decode("utf-8-sig")
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return raw_bytes, 0
    drop_chunks = set()
    drop_partial = {}
    for ch in root.findall("Chunk"):
        cid = ch.get("Id")
        if not cid or cid == "Registration":
            continue
        fgs = ch.findall("FileGroup")
        if not fgs:
            continue
        matched = [fg.get("Include") or "" for fg in fgs if _layout_fg_rel(fg).lower() in placeholder_keys]
        if matched and len(matched) == len(fgs):
            drop_chunks.add(cid)
        elif matched:
            drop_partial[cid] = {m.lower() for m in matched}
    if not drop_chunks and not drop_partial:
        return raw_bytes, 0
    pruned = text
    for cid in sorted(drop_chunks):
        pruned = re.sub(rf'\r?\n[ \t]*<Chunk\b[^>]*\bId="{re.escape(cid)}"[^>]*>.*?</Chunk>', "", pruned, flags=re.S)
    for cid, incs in drop_partial.items():
        def _strip_fgs(match):
            block = match.group(0)
            for inc in incs:
                block = re.sub(rf'\r?\n[ \t]*<FileGroup\b[^>]*\bInclude="{re.escape(inc)}"[^>]*/?>', "", block, flags=re.I)
            return block
        pruned = re.sub(rf'<Chunk\b[^>]*\bId="{re.escape(cid)}"[^>]*>.*?</Chunk>', _strip_fgs, pruned, flags=re.S)
    try:
        ET.fromstring(pruned)
    except ET.ParseError:
        return raw_bytes, 0
    return bom + pruned.encode("utf-8"), len(drop_chunks) + sum(len(v) for v in drop_partial.values())


def prune_archive_language_map(raw_bytes, placeholder_basenames):
    """Prune uninstalled voice archives from ArchiveLanguageMap.xml and repoint dangling default_vo."""
    if not placeholder_basenames:
        return raw_bytes, False
    bom = b"\xef\xbb\xbf" if raw_bytes.startswith(b"\xef\xbb\xbf") else b""
    text = raw_bytes.decode("utf-8-sig")
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return raw_bytes, False
    installed_vo = []
    removed_any = False
    for node in root.findall("archive"):
        fname = (node.text or "").strip().lower()
        if fname in placeholder_basenames:
            removed_any = True
        elif node.get("type") == "voice" and node.get("lang"):
            installed_vo.append(node.get("lang"))
    if not removed_any or not installed_vo:
        return raw_bytes, False
    fallback_vo = "en" if "en" in installed_vo else installed_vo[0]
    installed_set = set(installed_vo)
    out = []
    for line in text.splitlines(True):
        m_file = re.search(r"<archive\b[^>]*>([^<]+)</archive>", line)
        if m_file and m_file.group(1).strip().lower() in placeholder_basenames:
            continue
        m_vo = re.search(r'default_vo="([^"]+)"', line)
        if m_vo and m_vo.group(1) not in installed_set:
            line = line.replace(f'default_vo="{m_vo.group(1)}"', f'default_vo="{fallback_vo}"')
        out.append(line)
    pruned = "".join(out)
    try:
        ET.fromstring(pruned)
    except ET.ParseError:
        return raw_bytes, False
    return bom + pruned.encode("utf-8"), True


def copy_file(src, dst, stored_length=None):
    """Copy read-only; pad with zeros up to stored_length (a sparse tail on ext4)."""
    length = 0
    with open(src, "rb", buffering=0) as source, open(dst, "wb", buffering=0) as target:
        while True:
            chunk = source.read(8 << 20)
            if not chunk:
                break
            target.write(chunk)
            length += len(chunk)
    if stored_length is not None:
        if length > stored_length:
            raise SystemExit(f"xodusimport: {src} is larger than its metadata ({length} > {stored_length})")
        if length < stored_length:
            os.truncate(dst, stored_length)
    os.chmod(dst, 0o755)
    return length


def containers_for(game_dir, explicit=None):
    if explicit:
        return [explicit]
    target = os.path.abspath(game_dir)
    found = list(find_games(os.path.dirname(target)))
    name = os.path.basename(target)
    return next((c for n, _p, c in found if n == name), [])


def xml_tag(node):
    return node.tag.split("}")[-1]


def xml_first(root, tag):
    if root is None:
        return None
    for node in root.iter():
        if xml_tag(node) == tag:
            return node
    return None


def parse_container_xml(container, name):
    for key, info in container.package_files.items():
        if key.lower() == name.lower():
            raw = container.r.read(info["offset"], info["length"])
            try:
                return ET.fromstring(raw.decode("utf-8-sig")), raw, key
            except ET.ParseError:
                return None, raw, key
    return None, None, None


def read_dlc_metadata(content, container, config, appx):
    """Return DLC descriptor dict if this install is a MainPackageDependency add-on, else None."""
    config_xml = config[0] if config else None
    c_appx_xml, _, _ = parse_container_xml(container, "appxmanifest.xml")
    appx_xml = c_appx_xml if c_appx_xml is not None else (appx[0] if appx else None)
    if config_xml is None:
        return None
    has_exe = manifest_executable(config, appx) is not None
    dep_node = xml_first(config_xml, "MainPackageDependency")
    if dep_node is None:
        dep_node = xml_first(appx_xml, "MainPackageDependency")
    if dep_node is None or has_exe:
        return None
    dependency = dep_node.get("Name")
    identity = xml_first(config_xml, "Identity")
    store_node = xml_first(config_xml, "StoreId")
    visuals = xml_first(config_xml, "ShellVisuals")
    allowed = [n.text.strip() for n in config_xml.iter() if xml_tag(n) == "AllowedProduct" and n.text and n.text.strip()]
    layouts = []
    try:
        for entry in sorted(os.listdir(content)):
            if re.match(r"^layout_[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\.xml$", entry, re.I):
                layouts.append(entry)
    except OSError:
        pass
    store_id = store_node.text.strip() if store_node is not None and store_node.text else None
    content_id = (getattr(container, "xvc_content_id", None) or container.vduid or "").lower()
    return {
        "store_id": store_id,
        "content_id": content_id,
        "dependency": dependency,
        "allowed": allowed,
        "name": identity.get("Name") if identity is not None else None,
        "publisher": identity.get("Publisher") if identity is not None else None,
        "version": identity.get("Version") if identity is not None else container.package_version,
        "title": (visuals.get("DefaultDisplayName") if visuals is not None else None) or store_id,
        "layouts": layouts,
    }


def load_launcher_state(profile):
    state_file = os.path.join(profile, "launcher-state.json")
    try:
        with open(state_file, encoding="utf-8") as fh:
            return json.load(fh), state_file
    except (OSError, ValueError):
        return None, state_file


def nexus_data_root(state):
    runtime_root = (state or {}).get("settings", {}).get("runtimeRoot")
    if runtime_root:
        return os.path.dirname(os.path.abspath(runtime_root))
    return os.path.expanduser("~/.local/share/xodus-nexus")


def find_parent_game(dlc_meta, profile):
    state, _ = load_launcher_state(profile)
    if not state:
        return None, None
    dep = dlc_meta.get("dependency") or ""
    allowed = set(dlc_meta.get("allowed") or [])
    for entry in state.get("games", []):
        pkg_name = entry.get("packageName") or ""
        store_id = entry.get("storeId") or ""
        if pkg_name != dep and not pkg_name.startswith(dep + "_"):
            continue
        if allowed and store_id not in allowed:
            continue
        return entry, state
    return None, state


def dlc_dest_for(parent_game, state, store_id):
    canonical = os.path.realpath(parent_game["path"])
    key = hashlib.sha256(f"{parent_game['id']}\0{canonical}".encode()).hexdigest()[:32]
    data_root = nexus_data_root(state)
    return os.path.join(data_root, "content", key, store_id), data_root


def dlc_meta_path(dest):
    canon = os.path.abspath(dest.rstrip("/"))
    return os.path.join(os.path.dirname(canon), f"{DLC_META_PREFIX}{os.path.basename(canon)}.json")


def is_dlc_dir(dest):
    return os.path.isfile(os.path.join(dest, DLC_MARKER)) or os.path.isfile(dlc_meta_path(dest))


def dir_tree_bytes(path):
    total = 0
    for dirpath, _dirs, filenames in os.walk(path, followlinks=False):
        for name in filenames:
            total += os.path.getsize(os.path.join(dirpath, name))
    return total


def plan_dlc(container, content, dlc_meta, profile):
    blockers = []
    if any(info["keep_encrypted"] for info in container.files.values()):
        blockers.append("DLC has keep_encrypted images (unsupported for managed DLC import)")
    if not dlc_meta.get("store_id") or not re.match(r"^[A-Z0-9]{12}$", dlc_meta["store_id"]):
        blockers.append(f"invalid or missing StoreId ({dlc_meta.get('store_id')})")
    if not dlc_meta.get("dependency"):
        blockers.append("missing MainPackageDependency")
    if len(dlc_meta.get("layouts") or []) != 1:
        blockers.append(f"expected 1 layout_<GUID>.xml in Content, found {len(dlc_meta.get('layouts') or [])}")
    if not parse_container_xml(container, "appxmanifest.xml")[1]:
        blockers.append("container user data is missing appxmanifest.xml")
    parent, state = find_parent_game(dlc_meta, profile)
    if parent is None:
        blockers.append(f"parent game {dlc_meta.get('dependency')} is not registered in Nexus Launcher")
    elif not os.path.isdir(parent["path"]):
        blockers.append(f"parent game path is missing: {parent['path']}")
    root_special = {"appxmanifest.xml", "microsoftgame.config", "resources.pri"}
    root_special.update(name.lower() for name in (dlc_meta.get("layouts") or []))
    # Directory bind mounts cross st_dev, which Wine flags as <JUNCTION> (FILE_ATTRIBUTE_REPARSE_POINT)
    # and xgameruntime's content_directory() rejects. Regular-file bind mounts inside real ext4
    # directories avoid FILE_ATTRIBUTE_REPARSE_POINT while still passing O_NOFOLLOW / RESOLVE_NO_SYMLINKS.
    items = []
    for dirpath, dirnames, filenames in os.walk(content, followlinks=False):
        dirnames.sort(key=str.lower)
        rel_dir = os.path.relpath(dirpath, content)
        for name in sorted(filenames, key=str.lower):
            if rel_dir == "." and name.lower() in root_special:
                continue
            src = os.path.join(dirpath, name)
            rel = name if rel_dir == "." else os.path.join(rel_dir, name)
            size = os.path.getsize(src)
            items.append({
                "rel": rel,
                "src": src,
                "bytes": size,
                "mode": "bind" if size >= DLC_BIND_MIN_BYTES else "copy",
            })
    return parent, state, items, blockers


def copy_real_tree(src_root, dst_root):
    os.makedirs(dst_root, exist_ok=True)
    copied, total_bytes = 0, 0
    for dirpath, dirnames, filenames in os.walk(src_root, followlinks=False):
        rel = os.path.relpath(dirpath, src_root)
        target_dir = dst_root if rel == "." else os.path.join(dst_root, rel)
        os.makedirs(target_dir, mode=0o755, exist_ok=True)
        for name in sorted(filenames):
            src_f = os.path.join(dirpath, name)
            dst_f = os.path.join(target_dir, name)
            shutil.copy2(src_f, dst_f)
            os.chmod(dst_f, 0o644)
            copied += 1
            total_bytes += os.path.getsize(dst_f)
    return copied, total_bytes


def findmnt_info(target):
    res = subprocess.run(["findmnt", "-rn", "-o", "TARGET,SOURCE,FSTYPE,OPTIONS", "--mountpoint", target],
                         capture_output=True, text=True)
    if res.returncode != 0 or not res.stdout.strip():
        return None
    parts = res.stdout.strip().splitlines()[0].split(None, 3)
    return {"target": parts[0], "source": parts[1], "fstype": parts[2], "options": parts[3] if len(parts) > 3 else ""}


def build_dlc(game_dir, profile, explicit_container=None):
    container_path, content, container, config, appx = parse_source(game_dir, containers_for(game_dir, explicit_container))
    dlc_meta = read_dlc_metadata(content, container, config, appx)
    if dlc_meta is None:
        container.close()
        raise SystemExit(f"xodusimport: {game_dir} is not a DLC package")
    parent, state, items, blockers = plan_dlc(container, content, dlc_meta, profile)
    if blockers:
        container.close()
        raise SystemExit("xodusimport: cannot import DLC:\n  - " + "\n  - ".join(blockers))
    dest, data_root = dlc_dest_for(parent, state, dlc_meta["store_id"])
    content_parent = os.path.dirname(dest)
    os.makedirs(os.path.dirname(content_parent), mode=0o700, exist_ok=True)
    os.makedirs(content_parent, mode=0o700, exist_ok=True)
    if os.path.lexists(dest) and os.listdir(dest):
        container.close()
        raise SystemExit(f"xodusimport: {dest} already exists and is not empty (use `verify` or `remove` first)")
    created = not os.path.lexists(dest)
    if created:
        os.makedirs(dest, mode=0o700)
    try:
        package_root = package_table_root(container)
        disk_entries = {e.lower(): e for e in os.listdir(content) if os.path.isfile(os.path.join(content, e))}
        copied_files = []
        total_bytes = 0
        # Root manifests from container (appxmanifest.xml retains MainPackageDependency; preserve Content/ casing when present).
        for lower_name, (cname, cinfo) in sorted(package_root.items()):
            if lower_name not in ("appxmanifest.xml", "microsoftgame.config", "resources.pri"):
                continue
            target_name = disk_entries.get(lower_name, cname)
            data = container.r.read(cinfo["offset"], cinfo["length"])
            out_path = os.path.join(dest, target_name)
            with open(out_path, "wb") as out:
                out.write(data)
            os.chmod(out_path, 0o644)
            copied_files.append({"path": target_name, "kind": "package", "length": len(data), "container_entry": cname})
            total_bytes += len(data)
        for layout_name in dlc_meta["layouts"]:
            src_layout = os.path.join(content, layout_name)
            dst_layout = os.path.join(dest, layout_name)
            shutil.copy2(src_layout, dst_layout)
            os.chmod(dst_layout, 0o644)
            copied_files.append({"path": layout_name, "kind": "layout", "length": os.path.getsize(dst_layout)})
            total_bytes += os.path.getsize(dst_layout)
        bind_mounts = []
        for item in items:
            dst_f = os.path.join(dest, item["rel"])
            parent_dir = os.path.dirname(dst_f)
            os.makedirs(parent_dir, mode=0o755, exist_ok=True)
            cur = parent_dir
            while cur and cur != dest and cur.startswith(dest + os.sep):
                os.chmod(cur, 0o755)
                cur = os.path.dirname(cur)
            if item["mode"] == "copy":
                shutil.copy2(item["src"], dst_f)
                os.chmod(dst_f, 0o644)
                copied_files.append({"path": item["rel"], "kind": "payload_copy", "length": item["bytes"]})
                total_bytes += item["bytes"]
            else:
                # Regular-file mountpoint on ext4 so parent directories stay on ext4 (no Wine <JUNCTION>).
                with open(dst_f, "wb"):
                    pass
                os.chmod(dst_f, 0o644)
                bind_mounts.append({"name": item["rel"], "kind": "file", "src": item["src"], "dst": dst_f, "bytes": item["bytes"]})
        complete_marker = {
            "schema": 1,
            "productId": dlc_meta["store_id"],
            "contentId": dlc_meta["content_id"],
            "parent": parent["storeId"],
            "name": dlc_meta["name"],
            "version": dlc_meta["version"],
        }
        write_json_atomic(os.path.join(dest, DLC_MARKER), complete_marker)
        meta_record = {
            "tool": "xodusimport",
            "version": VERSION,
            "kind": "dlc",
            "created": now_iso(),
            "dest": dest,
            "profile": os.path.abspath(profile),
            "source": {
                "game_dir": os.path.abspath(game_dir),
                "content": os.path.abspath(content),
                "container": os.path.abspath(container_path),
                "vduid": container.vduid,
                "store_id": dlc_meta["store_id"],
                "content_id": dlc_meta["content_id"],
                "dependency": dlc_meta["dependency"],
                "title": dlc_meta["title"],
                "name": dlc_meta["name"],
                "version": dlc_meta["version"],
            },
            "parent": {"id": parent["id"], "title": parent["title"], "store_id": parent["storeId"], "path": parent["path"]},
            "copied": copied_files,
            "copied_bytes": total_bytes,
            "bind_mounts": bind_mounts,
        }
        write_json_atomic(dlc_meta_path(dest), meta_record)
        container.close()
        return meta_record
    except BaseException:
        container.close()
        if created:
            discard_partial(dest)
        raise


def load_dlc_meta(dest):
    path = dlc_meta_path(dest)
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        raise SystemExit(f"xodusimport: {dest} has no DLC metadata ({path})")


def _layout_pattern_re(pattern):
    parts = []
    for ch in pattern:
        if ch == "*":
            parts.append(".*")
        elif ch == "?":
            parts.append(".")
        else:
            parts.append(re.escape(ch))
    return re.compile("^" + "".join(parts) + "$", re.I)


def verify_dlc_layout_tree(dest, layout_path):
    """Exact no-symlink lstat check mirroring Nexus Launcher GameContent.validate()."""
    root = ET.parse(layout_path).getroot()
    groups = [n for n in root.iter() if xml_tag(n) == "FileGroup"]
    if not groups:
        return ["layout XML has no FileGroup entries"], 0
    errors, matched = [], 0
    for grp in groups:
        dest_attr = grp.get("DestinationPath")
        if dest_attr is None:
            dest_attr = grp.get("SourcePath") or ""
        inc_attr = grp.get("Include") or ""
        excl_attr = grp.get("Exclude") or ""
        dest_parts = [p for p in re.split(r"[\\/]+", dest_attr) if p and p != "."]
        inc_parts = [p for p in re.split(r"[\\/]+", inc_attr) if p and p != "."]
        if not inc_parts:
            errors.append(f"invalid FileGroup Include={inc_attr!r}")
            continue
        dir_parts = dest_parts + inc_parts[:-1]
        pat = _layout_pattern_re(inc_parts[-1])
        excl_parts = [p for p in re.split(r"[\\/]+", excl_attr) if p and p != "."] if excl_attr else []
        cur = dest
        dir_ok = True
        for part in dir_parts:
            try:
                entries = os.listdir(cur)
            except OSError as exc:
                errors.append(f"cannot list {cur}: {exc}")
                dir_ok = False
                break
            hits = [e for e in entries if e.lower() == part.lower()]
            if len(hits) != 1:
                errors.append(f"missing or ambiguous directory {part!r} under {cur}")
                dir_ok = False
                break
            cur = os.path.join(cur, hits[0])
            if os.path.islink(cur) or not os.path.isdir(cur):
                errors.append(f"symlink or non-directory in layout path: {cur}")
                dir_ok = False
                break
        if not dir_ok:
            continue
        ok_file = False
        for fname in os.listdir(cur):
            if not pat.match(fname):
                continue
            if excl_parts and len(excl_parts) == len(inc_parts):
                rel_p = inc_parts[:-1] + [fname]
                if all(_layout_pattern_re(ep).match(rp) for ep, rp in zip(excl_parts, rel_p)):
                    continue
            fpath = os.path.join(cur, fname)
            if os.path.islink(fpath):
                errors.append(f"symlink forbidden in DLC layout: {fpath}")
                break
            if os.path.isfile(fpath):
                ok_file = True
                matched += 1
        if not ok_file and not any(cur in e for e in errors):
            errors.append(f"missing payload for FileGroup {dest_attr!r} Include={inc_attr!r}")
    return errors, matched


def verify_dlc(dest):
    meta = load_dlc_meta(dest)
    source = meta["source"]
    problems, notes = [], []
    if not os.path.isfile(source["container"]) or not is_container(source["container"]):
        problems.append(f"Windows container is unavailable: {source['container']} (is the Windows disk mounted?)")
        print(f"{dest}: FAIL"); [print("  - " + p) for p in problems]
        return 1
    container = xvdinfo.Container(source["container"])
    if container.vduid != source["vduid"]:
        notes.append(f"Windows updated this DLC ({source['vduid']} -> {container.vduid}); run `refresh`")
    for rec in meta["copied"]:
        if rec["kind"] != "package":
            continue
        target = os.path.join(dest, rec["path"])
        entry = container.package_files.get(rec["container_entry"])
        if entry is None or not os.path.isfile(target) or os.path.islink(target):
            problems.append(f"missing or invalid root manifest: {rec['path']}")
        elif container.r.read(entry["offset"], entry["length"]) != open(target, "rb").read():
            problems.append(f"{rec['path']} differs from container copy")
    container.close()
    marker_path = os.path.join(dest, DLC_MARKER)
    if not os.path.isfile(marker_path) or os.path.islink(marker_path):
        problems.append(f"missing {DLC_MARKER}")
    unmounted = []
    dest_dev = os.stat(dest).st_dev
    world_writable = 0
    for dirpath, dirnames, _filenames in os.walk(dest, followlinks=False):
        for d in dirnames:
            dp = os.path.join(dirpath, d)
            if os.lstat(dp).st_dev != dest_dev:
                problems.append(f"directory crosses mount boundary (Wine marks this <JUNCTION> and xgameruntime rejects it): {dp}")
    for bm in meta.get("bind_mounts", []):
        info = findmnt_info(bm["dst"])
        if info is None:
            unmounted.append(bm["dst"])
            problems.append(f"bind mount not active: {bm['dst']} (run `sudo python3 -I {os.path.abspath(__file__)} mount-dlc '{dest}'`)")
        else:
            if not info["options"].startswith("ro") and ",ro," not in info["options"] and not info["options"].endswith(",ro"):
                problems.append(f"bind mount is NOT read-only: {bm['dst']} ({info['options']})")
            if os.lstat(bm["dst"]).st_mode & 0o002:
                world_writable += 1
    if world_writable:
        notes.append(f"{world_writable} bind-mounted file(s) are world-writable (mode o+w); add umask=022 to the Windows NTFS mount (harden.sh >= 0.1.1) for Nexus 0.6.x")
    layouts = [os.path.join(dest, r["path"]) for r in meta["copied"] if r["kind"] == "layout"]
    matched_files = 0
    if not unmounted and layouts and os.path.isfile(layouts[0]):
        l_errs, matched_files = verify_dlc_layout_tree(dest, layouts[0])
        problems.extend(l_errs)
    state_label = "OK" if not problems else "FAIL"
    print(f"{dest}: {state_label}  (DLC {source['name']} v{source['version']}, StoreId {source['store_id']})")
    print(f"  parent        : {meta['parent']['title']} ({meta['parent']['id']})")
    print(f"  source        : {source['game_dir']}")
    print(f"  ext4 footprint: {human(meta['copied_bytes'])}   bind mounts: {len(meta.get('bind_mounts', []))}   layout-matched files: {matched_files}")
    for note in notes:
        print(f"  note          : {note}")
    for p in problems:
        print(f"  - PROBLEM     : {p}")
    return 0 if not problems else 1


def refresh_dlc(dest):
    meta = load_dlc_meta(dest)
    source = meta["source"]
    if not os.path.isfile(source["container"]) or not is_container(source["container"]):
        raise SystemExit(f"xodusimport: {source['container']} is unavailable (is the Windows disk mounted?)")
    container = xvdinfo.Container(source["container"])
    package_root = package_table_root(container)
    disk_entries = {e.lower(): e for e in os.listdir(source["content"]) if os.path.isfile(os.path.join(source["content"], e))}
    updated = 0
    for rec in meta["copied"]:
        target = os.path.join(dest, rec["path"])
        if rec["kind"] == "package":
            pair = package_root.get(rec["path"].lower())
            if pair:
                data = container.r.read(pair[1]["offset"], pair[1]["length"])
                if not os.path.isfile(target) or open(target, "rb").read() != data:
                    with open(target, "wb") as out:
                        out.write(data)
                    os.chmod(target, 0o644)
                    updated += 1
        elif rec["kind"] == "layout":
            src_name = disk_entries.get(rec["path"].lower())
            if src_name:
                src_p = os.path.join(source["content"], src_name)
                if not os.path.isfile(target) or open(target, "rb").read() != open(src_p, "rb").read():
                    shutil.copy2(src_p, target)
                    os.chmod(target, 0o644)
                    updated += 1
        elif rec["kind"] == "dir_copy":
            copy_real_tree(os.path.join(source["content"], rec["path"]), target)
        elif rec["kind"] == "payload_copy":
            src_p = os.path.join(source["content"], rec["path"])
            if os.path.isfile(src_p):
                os.makedirs(os.path.dirname(target), mode=0o755, exist_ok=True)
                if not os.path.isfile(target) or os.path.getsize(target) != os.path.getsize(src_p):
                    shutil.copy2(src_p, target)
                    os.chmod(target, 0o644)
                    updated += 1
    meta["source"]["vduid"] = container.vduid
    meta["source"]["version"] = container.package_version
    meta["refreshed"] = now_iso()
    container.close()
    write_json_atomic(dlc_meta_path(dest), meta)
    print(f"{dest}: refreshed DLC ({updated} manifest file(s) updated); run `verify`")
    return 0


def remove_dlc(dest, quiet=False):
    meta = load_dlc_meta(dest)
    mounted = [bm["dst"] for bm in meta.get("bind_mounts", []) if findmnt_info(bm["dst"]) is not None]
    if mounted:
        raise SystemExit("xodusimport: unmount active DLC bind mount(s) before removing:\n  " + "\n  ".join(mounted)
                         + f"\nRun: sudo python3 -I {os.path.abspath(__file__)} unmount-dlc '{dest}'")
    shutil.rmtree(dest)
    meta_file = dlc_meta_path(dest)
    if os.path.exists(meta_file):
        os.unlink(meta_file)
    if not quiet:
        print(f"{dest}: removed DLC import")
    return 0


def _fstab_escape(path):
    return path.replace("\\", "\\134").replace(" ", "\\040").replace("\t", "\\011")


def _disk_mountpoint(path):
    res = subprocess.run(["findmnt", "-rn", "-T", path, "-o", "TARGET"], capture_output=True, text=True)
    return res.stdout.strip().splitlines()[0] if res.returncode == 0 and res.stdout.strip() else "/media/barnabe/DISK"


def mount_dlc(dest, persist=False, dry_run=False):
    meta = load_dlc_meta(dest)
    bms = meta.get("bind_mounts", [])
    if not bms:
        print(f"{dest}: no bind mounts required")
        return 0
    if not dry_run and os.geteuid() != 0:
        raise SystemExit(f"xodusimport: mounting requires root; run with sudo:\n  sudo python3 -I {os.path.abspath(__file__)} mount-dlc '{dest}'"
                         + (" --persist" if persist else ""))
    for bm in bms:
        if findmnt_info(bm["dst"]):
            print(f"already mounted: {bm['dst']}")
            continue
        if dry_run:
            print(f"would mount --bind -o ro: {bm['src']} -> {bm['dst']}")
        else:
            kind = bm.get("kind") or ("file" if os.path.isfile(bm["src"]) else "dir")
            if kind == "file":
                os.makedirs(os.path.dirname(bm["dst"]), mode=0o755, exist_ok=True)
                if not os.path.exists(bm["dst"]):
                    with open(bm["dst"], "wb"):
                        pass
                    os.chmod(bm["dst"], 0o644)
            else:
                os.makedirs(bm["dst"], mode=0o755, exist_ok=True)
            subprocess.run(["mount", "--bind", bm["src"], bm["dst"]], check=True)
            subprocess.run(["mount", "-o", "remount,ro,bind", bm["dst"]], check=True)
            print(f"mounted read-only: {bm['dst']} -> {bm['src']}")
    if persist:
        fstab = os.environ.get("FSTAB", "/etc/fstab")
        mark = f"{FSTAB_DLC_MARK_PREFIX}{meta['source']['store_id']}"
        disk_mp = _disk_mountpoint(meta["source"]["content"])
        opts = f"bind,ro,nofail,x-systemd.requires-mounts-for={disk_mp}"
        block = [mark] + [f"{_fstab_escape(bm['src'])}\t{_fstab_escape(bm['dst'])}\tnone\t{opts}\t0\t0" for bm in bms]
        existing = open(fstab, encoding="utf-8").read()
        if mark in existing:
            print(f"{fstab} already contains entries for {meta['source']['store_id']}")
        elif dry_run:
            print(f"would append to {fstab}:\n" + "\n".join(block))
        else:
            backup = backup_path(fstab)
            shutil.copy2(fstab, backup)
            new_text = existing.rstrip("\n") + "\n\n" + "\n".join(block) + "\n"
            tmp = f"{fstab}.xodus-tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                fh.write(new_text)
            check = subprocess.run(["findmnt", "--verify", "--verbose", "--tab-file", tmp], capture_output=True, text=True)
            if check.returncode != 0 and meta["source"]["store_id"] in check.stdout + check.stderr:
                os.unlink(tmp)
                raise SystemExit(f"xodusimport: fstab check failed:\n{check.stdout}{check.stderr}")
            with open(fstab, "w", encoding="utf-8") as fh:
                fh.write(new_text)
            os.unlink(tmp)
            subprocess.run(["systemctl", "daemon-reload"], capture_output=True)
            print(f"updated {fstab} (backup: {backup}) so DLC bind mounts come back read-only at boot")
    return 0


def unmount_dlc(dest, unpersist=False):
    meta = load_dlc_meta(dest)
    bms = meta.get("bind_mounts", [])
    if os.geteuid() != 0:
        raise SystemExit(f"xodusimport: unmounting requires root; run with sudo:\n  sudo python3 -I {os.path.abspath(__file__)} unmount-dlc '{dest}'"
                         + (" --unpersist" if unpersist else ""))
    for bm in reversed(bms):
        if findmnt_info(bm["dst"]):
            subprocess.run(["umount", bm["dst"]], check=True)
            print(f"unmounted: {bm['dst']}")
    if unpersist:
        fstab = os.environ.get("FSTAB", "/etc/fstab")
        mark = f"{FSTAB_DLC_MARK_PREFIX}{meta['source']['store_id']}"
        lines = open(fstab, encoding="utf-8").read().splitlines()
        dst_escaped = {_fstab_escape(bm["dst"]) for bm in bms}
        out, skip = [], False
        for line in lines:
            if line == mark:
                skip = True
                continue
            if skip and any(("\t" + d + "\t") in line or (" " + d + " ") in line for d in dst_escaped):
                continue
            skip = False
            out.append(line)
        while out and not out[-1].strip():
            out.pop()
        backup = backup_path(fstab)
        shutil.copy2(fstab, backup)
        with open(fstab, "w", encoding="utf-8") as fh:
            fh.write("\n".join(out) + "\n")
        subprocess.run(["systemctl", "daemon-reload"], capture_output=True)
        print(f"removed {meta['source']['store_id']} entries from {fstab} (backup: {backup})")
    return 0


def build(game_dir, dest, container_path=None, copy_container=True):
    container_path, content, container, config, appx = parse_source(game_dir, containers_for(game_dir, container_path))
    copies, placeholders, blockers, exe = plan_import(container, content, config, appx)
    if blockers:
        container.close()
        raise SystemExit("xodusimport: cannot import, the local files do not satisfy xodus-cli run:\n  - " + "\n  - ".join(blockers))
    if os.path.lexists(dest) and os.listdir(dest):
        container.close()
        raise SystemExit(f"xodusimport: {dest} already exists and is not empty (use `verify` or `remove` first)")
    created = not os.path.lexists(dest)
    if created:
        os.makedirs(dest)
    try:
        return _populate(dest, game_dir, content, container, container_path, copies, placeholders, exe, copy_container=copy_container)
    except BaseException:
        container.close()
        if created:
            discard_partial(dest)
        raise


def discard_partial(directory):
    """After a failed build: remove links and regular files this process may have written, then empty dirs."""
    for dirpath, dirnames, filenames in os.walk(directory, followlinks=False, topdown=False):
        for name in filenames:
            full = os.path.join(dirpath, name)
            if os.path.islink(full) or os.path.isfile(full):
                os.unlink(full)
        for name in dirnames:
            full = os.path.join(dirpath, name)
            if os.path.islink(full):
                os.unlink(full)
        try:
            os.rmdir(dirpath)
        except OSError:
            pass


def package_table_root(container):
    """Root files stored in the container's user data (the package's original copies).

    Windows rewrites the deployed appxmanifest.xml (GameLaunchHelper.exe entry, VCLibs version,
    appLicensing); the Nexus runtime refuses a game whose appxmanifest.xml is not byte-identical to
    the container's copy, so these are taken from the container exactly as a Nexus install does."""
    root = {}
    for name, info in container.package_files.items():
        if "/" not in name.replace("\\", "/"):
            root[name.rsplit("\\", 1)[-1].lower()] = (name, info)
    return root


def _populate(dest, game_dir, content, container, container_path, copies, placeholders, exe, copy_container=True):
    package_root = package_table_root(container)
    placeholder_set = set(placeholders)
    real_dirs = set()
    for rel in list(copies) + list(placeholders):
        parent = os.path.dirname(rel)
        while parent:
            real_dirs.add(parent)
            parent = os.path.dirname(parent)
    stats = {"copied_files": 0, "copied_bytes": 0, "file_links": 0, "dir_links": 0, "package_files": 0, "placeholders": 0}
    records = []

    def keep_copy(rel, kind, length, stored_length, padded_bytes, source, **extra):
        info = os.stat(source)
        records.append({"path": rel, "kind": kind, "length": length, "stored_length": stored_length, "padded_bytes": padded_bytes,
                        "source_size": info.st_size, "source_mtime_ns": info.st_mtime_ns, **extra})
        stats["copied_files"] += 1
        stats["copied_bytes"] += length

    for dirpath, dirnames, filenames in os.walk(content):
        rel_dir = os.path.relpath(dirpath, content)
        rel_dir = "" if rel_dir == "." else rel_dir
        keep = []
        for name in dirnames:
            rel = f"{rel_dir}/{name}" if rel_dir else name
            if rel in real_dirs:
                os.makedirs(os.path.join(dest, rel), exist_ok=True)
                keep.append(name)
            else:
                os.symlink(os.path.join(dirpath, name), os.path.join(dest, rel))
                stats["dir_links"] += 1
        dirnames[:] = keep
        for name in sorted(filenames):
            rel = f"{rel_dir}/{name}" if rel_dir else name
            src, target = os.path.join(dirpath, name), os.path.join(dest, rel)
            if rel in placeholder_set:
                # Omit Windows Intelligent Delivery 0-byte stubs (container length > 0): under Xodus
                # every chunk is reported Ready, so exposing a 0-byte archive stub (e.g. Cyberpunk's
                # lang_de_voice.archive) aborts archive loading and locks out all other languages.
                stats["placeholders"] += 1
                continue
            entry = copies.get(rel)
            package_entry = package_root.get(name.lower()) if rel_dir == "" and entry is None else None
            if package_entry is not None:
                # The package's own copy from the container; the runtime compares appxmanifest.xml to it byte for byte.
                data = container.r.read(package_entry[1]["offset"], package_entry[1]["length"])
                with open(target, "wb") as out:
                    out.write(data)
                keep_copy(rel, "package", len(data), None, 0, src, container_entry=package_entry[0])
                stats["package_files"] += 1
            elif entry is not None and entry["kind"] == "pruned_langmap":
                pruned, _ = prune_archive_language_map(open(src, "rb").read(), {os.path.basename(p).lower() for p in placeholders})
                with open(target, "wb") as out:
                    out.write(pruned)
                os.chmod(target, 0o644)
                keep_copy(rel, "pruned_langmap", len(pruned), None, 0, src)
            elif entry is not None or (is_manifest(rel_dir, name) and os.path.getsize(src) <= MAX_MANIFEST_BYTES):
                if entry is None and placeholders and any(fnmatch.fnmatch(name.lower(), g) for g in MANIFEST_GLOBS):
                    pruned, count = prune_layout_xml(open(src, "rb").read(), {win_key(p) for p in placeholders})
                    if count > 0:
                        with open(target, "wb") as out:
                            out.write(pruned)
                        os.chmod(target, 0o644)
                        keep_copy(rel, "pruned_layout", len(pruned), None, 0, src, pruned_chunks=count)
                        continue
                entry = entry or {"kind": "manifest", "stored_length": None, "padded_bytes": 0}
                keep_copy(rel, entry["kind"], copy_file(src, target, entry["stored_length"]), entry["stored_length"], entry["padded_bytes"], src)
            else:
                os.symlink(src, target)
                stats["file_links"] += 1
    container_dst = os.path.join(dest, CONTAINER_NAME)
    if copy_container:
        # Nexus Launcher 0.6.x opens .xodus-streaming.msixvc with O_NOFOLLOW; copying it as a regular
        # file keeps the import launchable on both 0.5.1 and 0.6.x without root bind mounts.
        copy_file(container_path, container_dst)
        os.chmod(container_dst, 0o644)
    else:
        os.symlink(container_path, container_dst)
    marker = {
        "tool": "xodusimport", "version": VERSION, "created": now_iso(),
        "source": {"game_dir": os.path.abspath(game_dir), "content": os.path.abspath(content), "container": os.path.abspath(container_path),
                   "container_size": container.r.size, "container_mode": "copy" if copy_container else "symlink", "vduid": container.vduid,
                   "package": getattr(container, "package_full_name", None), "package_version": container.package_version,
                   "executable": exe},
        "copied": records, "stats": stats, "placeholders": placeholders,
    }
    with open(os.path.join(dest, MARKER), "w", encoding="utf-8") as fh:
        json.dump(marker, fh, indent=1)
    container.close()
    return marker


def load_marker(dest):
    path = os.path.join(dest, MARKER)
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        raise SystemExit(f"xodusimport: {dest} is not an import made by this tool ({MARKER} is missing or invalid)")


def source_file(source, rel):
    """Locate a copied file's source again (case may differ, the tree may have changed)."""
    content = source["content"]
    direct = os.path.join(content, rel)
    if os.path.isfile(direct):
        return direct
    return None if (resolved := resolve_on_disk(content, rel.replace("/", "\\"))) is None else os.path.join(content, resolved)


def verify(dest, quiet=False):
    marker = load_marker(dest)
    source, problems, notes = marker["source"], [], []
    container_link = os.path.join(dest, CONTAINER_NAME)
    container_mode = source.get("container_mode", "symlink")
    if container_mode == "copy":
        if not os.path.isfile(container_link) or os.path.islink(container_link) or not is_container(container_link):
            problems.append(f"{CONTAINER_NAME} is not a readable regular XVD container file")
            print(f"{dest}: FAIL"); [print("  - " + p) for p in problems]
            return 1
    elif not os.path.islink(container_link) or not is_container(container_link):
        problems.append(f"{CONTAINER_NAME} does not resolve to an XVD container (is the Windows disk mounted at {os.path.dirname(source['container'])}?)")
        print(f"{dest}: FAIL"); [print("  - " + p) for p in problems]
        return 1
    container = xvdinfo.Container(container_link)
    live_vduid = container.vduid
    if container_mode == "copy":
        if os.path.isfile(source["container"]) and is_container(source["container"]):
            live = xvdinfo.Container(source["container"])
            live_vduid = live.vduid
            live.close()
        else:
            problems.append(f"source container is unavailable at {source['container']} (is the Windows disk mounted?)")
    if live_vduid != source["vduid"]:
        notes.append("the Windows install was updated: container vduid changed "
                     f"{source['vduid']} -> {live_vduid}; run `refresh`")
    encrypted = {win_key(n): (n, i) for n, i in container.files.items() if i["keep_encrypted"]}
    copied = {win_key(r["path"]): r for r in marker["copied"]}
    stale = {"encrypted": [], "other": []}
    padded, checked = [], 0
    for record in marker["copied"]:
        target = os.path.join(dest, record["path"])
        if not os.path.isfile(target) or os.path.islink(target):
            problems.append(f"copied file is missing or was replaced by a link: {record['path']}")
            continue
        if record["kind"] == "package":
            entry = container.package_files.get(record.get("container_entry"))
            if entry is None:
                problems.append(f"the container no longer holds package file {record.get('container_entry')}")
            elif container.r.read(entry["offset"], entry["length"]) != open(target, "rb").read():
                problems.append(f"{record['path']} no longer matches the container's copy (the Nexus runtime needs them identical)")
            continue
        src = source_file(source, record["path"])
        if src is None:
            problems.append(f"source file is gone: {record['path']}")
            continue
        info = os.stat(src)
        if info.st_size != record["source_size"] or info.st_mtime_ns != record["source_mtime_ns"]:
            stale["encrypted" if record["kind"] == "encrypted" else "other"].append(record["path"])
    for key, (name, meta) in encrypted.items():
        record = copied.get(key)
        if record is None:
            problems.append(f"the container now declares an encrypted image that is not imported: {name}")
            continue
        if record["path"] in stale["encrypted"]:
            continue
        check = container.verify_file(os.path.join(dest, record["path"]), meta)
        checked += 1
        if not check["ok"]:
            problems.append(f"imported image no longer matches the container: {name} ({check['pages_ok']}/{check['pages_hashed']} pages)")
        elif check["zero_tail"]:
            padded.append(name)
    container.close()
    for path in stale["other"]:
        notes.append(f"Windows changed {path} since the import; run `refresh`")
    if padded:
        notes.append(f"zero-filled last data unit for {', '.join(padded)}: Windows keeps no ciphertext beyond the logical file size, "
                     "so those trailing bytes decrypt to noise after the PE's end")
    missing = stale_links = 0
    for dirpath, dirnames, filenames in os.walk(dest, followlinks=False):
        for name in dirnames + filenames:
            full = os.path.join(dirpath, name)
            if os.path.islink(full) and not os.path.exists(full):
                missing += 1
    exe = source.get("executable")
    resolved = resolve_in_import(dest, exe) if exe else None
    if resolved in (None, "ESCAPES"):
        problems.append(f"the manifest executable {exe} does not resolve inside the import ({resolved})")
    if stale["encrypted"]:
        problems.append(f"Windows changed {len(stale['encrypted'])} imported image(s) (probably a game update); run `refresh`: "
                        + ", ".join(stale["encrypted"]))
    config, appx = read_manifest(dest)
    if config is None or (config[2] == 0 and appx[2] == 0):
        problems.append("MicrosoftGame.config / appxmanifest.xml are missing from the import")
    state = "OK" if not problems else "FAIL"
    print(f"{dest}: {state}  ({source['package']} v{source['package_version']}, vduid {source['vduid']})")
    print(f"  source        : {source['game_dir']}")
    print(f"  copied files  : {len(marker['copied'])} ({human(sum(r['length'] for r in marker['copied']))}), "
          f"hash-checked images: {checked}, dangling links: {missing}")
    print(f"  links         : {marker['stats']['file_links']} files + {marker['stats']['dir_links']} directories into the NTFS tree, "
          f"{marker['stats']['placeholders']} zero-byte chunk stubs omitted (content Windows never downloaded)")
    for note in notes:
        print(f"  note          : {note}")
    for problem in problems:
        print(f"  - PROBLEM     : {problem}")
    return 0 if not problems else 1


def rebuild(dest, source, images_changed):
    """A game update rewrites the container; the link already follows it, the copies have to follow too."""
    print(f"the Windows install was updated ({'other encrypted images' if images_changed else 'another container version'}): rebuilding the import")
    marker = load_marker(dest)
    recorded = {r["path"] for r in marker["copied"]} | {MARKER, CONTAINER_NAME, LAUNCHER_LOCK}
    expected_dirs = set()
    for rel in recorded | set(marker.get("placeholders", [])):
        parent = os.path.dirname(rel)
        while parent:
            expected_dirs.add(parent)
            parent = os.path.dirname(parent)
    lock = os.path.join(dest, LAUNCHER_LOCK)
    foreign = []
    for dirpath, dirnames, filenames in os.walk(dest, followlinks=False):
        rel_dir = os.path.relpath(dirpath, dest)
        for name in dirnames:
            if not os.path.islink(os.path.join(dirpath, name)) and (name if rel_dir == "." else os.path.join(rel_dir, name)) not in expected_dirs:
                foreign.append(name + "/")
        for name in filenames:
            rel = name if rel_dir == "." else os.path.join(rel_dir, name)
            if not os.path.islink(os.path.join(dirpath, name)) and rel not in recorded:
                foreign.append(rel)
    # Everything is checked before anything is removed, so a refused rebuild leaves the import as it was.
    if foreign:
        raise SystemExit(f"xodusimport: {dest} holds files this tool did not create ({', '.join(foreign[:6])}); remove or move them, "
                         "then run `refresh` again")
    if os.path.lexists(lock) and (launcher_running() or os.path.getsize(lock) != 0):
        raise SystemExit("xodusimport: the Nexus Launcher is using this import; close it, then run `refresh` again")
    remove(dest, quiet=True)
    if os.path.lexists(lock):
        os.unlink(lock)  # the launcher's own empty lock; it is recreated on the next launch
    try:
        os.rmdir(dest)
    except OSError:
        pass  # `build` refuses a directory that is not empty
    copy_container = source.get("container_mode", "symlink") == "copy"
    marker = build(source["game_dir"], dest, source["container"] if os.path.isfile(source["container"]) else None, copy_container=copy_container)
    s = marker["stats"]
    print(f"{dest}: rebuilt {marker['source']['package']} v{marker['source']['package_version']}; copied {s['copied_files']} files "
          f"({human(s['copied_bytes'])}), linked {s['file_links']} files + {s['dir_links']} directories, {s['placeholders']} zero-byte placeholders")
    print("  next: xodusimport verify, then `register` again if the manifest executable changed (the launcher reads the new version itself)")
    return 0


def refresh(dest):
    """Bring an import back in line with its Windows source.

    Same container: only the files Windows touched are re-copied. A game update rewrites the container
    and the set and sizes of encrypted images come from the container, so the import is rebuilt then."""
    marker = load_marker(dest)
    source = marker["source"]
    updated = 0
    container_link = os.path.join(dest, CONTAINER_NAME)
    live_container_path = source["container"] if source.get("container_mode") == "copy" else container_link
    if not os.path.exists(live_container_path) or not is_container(live_container_path):
        raise SystemExit(f"xodusimport: {live_container_path} does not resolve to an XVD container (is the Windows disk mounted?)")
    container = xvdinfo.Container(live_container_path)
    before = sorted((win_key(r["path"]), r["length"]) for r in marker["copied"] if r["kind"] == "encrypted")
    after = sorted((win_key(n), i["length"]) for n, i in container.files.items() if i["keep_encrypted"])
    if (source["vduid"], before) != (container.vduid, after):
        container.close()
        return rebuild(dest, source, before != after)
    for record in marker["copied"]:
        if record["kind"] == "package" and container is not None:
            entry = container.package_files.get(record.get("container_entry"))
            target = os.path.join(dest, record["path"])
            if entry and not os.path.islink(target) and open(target, "rb").read() != container.r.read(entry["offset"], entry["length"]):
                open(target, "wb").write(container.r.read(entry["offset"], entry["length"]))
                print(f"  refreshed {record['path']} from the container")
            continue
        src = source_file(source, record["path"])
        if src is None:
            print(f"  ! source gone, left as is: {record['path']}")
            continue
        info = os.stat(src)
        if info.st_size == record["source_size"] and info.st_mtime_ns == record["source_mtime_ns"] and os.path.isfile(os.path.join(dest, record["path"])):
            continue
        target = os.path.join(dest, record["path"])
        if os.path.islink(target) or os.path.isdir(target):
            print(f"  ! refusing to replace a link or directory: {target}")
            continue
        os.makedirs(os.path.dirname(target), exist_ok=True)
        if record["kind"] == "pruned_layout":
            pruned, count = prune_layout_xml(open(src, "rb").read(), {win_key(p) for p in marker.get("placeholders", [])})
            with open(target, "wb") as out:
                out.write(pruned)
            os.chmod(target, 0o644)
            record["length"] = len(pruned)
            record["pruned_chunks"] = count
        elif record["kind"] == "pruned_langmap":
            pruned, _ = prune_archive_language_map(open(src, "rb").read(), {os.path.basename(p).lower() for p in marker.get("placeholders", [])})
            with open(target, "wb") as out:
                out.write(pruned)
            os.chmod(target, 0o644)
            record["length"] = len(pruned)
        else:
            record["length"] = copy_file(src, target, record["stored_length"])
        record["source_size"], record["source_mtime_ns"] = info.st_size, info.st_mtime_ns
        updated += 1
        print(f"  refreshed {record['path']}")
    if container is not None:
        container.close()
    marker["refreshed"] = now_iso()
    with open(os.path.join(dest, MARKER), "w", encoding="utf-8") as fh:
        json.dump(marker, fh, indent=1)
    print(f"{dest}: {updated} file(s) refreshed; run `verify` to hash-check them")
    return 0


def xvs_urls(game_dir):
    """Base .msixvc URLs Windows recorded in the <GUID>.xvs sidecar. They carry no credentials."""
    urls = []

    def walk(node):
        if isinstance(node, dict):
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)
        elif isinstance(node, str) and node.lower().startswith("[xbl:]\\http") and node.lower().endswith(".msixvc"):
            urls.append(node.split("]", 1)[1].lstrip("\\"))

    for path in sorted(glob.glob(os.path.join(game_dir, "*.xvs"))):
        try:
            raw = open(path, "rb").read()
            text = raw.decode("utf-16") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw.decode("utf-16-le")
            walk(json.loads(text.lstrip("\ufeff")).get("Request", {}).get("Sources", {}))
        except (OSError, ValueError):
            continue
    return list(dict.fromkeys(urls))


def fetch_tails(dest, dry_run=False):
    """Optional, uses the network: Windows keeps no ciphertext past an image's logical size, so a
    padded copy ends in zero-filled bytes that decrypt to noise. This replaces that one last data
    unit with the genuine page (4 KiB per image) and keeps it only if it matches the hash tree."""
    marker = load_marker(dest)
    container = xvdinfo.Container(os.path.join(dest, CONTAINER_NAME))
    by_key = {win_key(name): (name, meta) for name, meta in container.files.items() if meta["keep_encrypted"]}
    urls = xvs_urls(os.path.dirname(marker["source"]["container"]))
    if not urls and not dry_run:
        container.close()
        raise SystemExit("xodusimport: no CDN URL found in a .xvs sidecar next to the Windows container")
    done = skipped = 0
    for record in marker["copied"]:
        if record["kind"] != "encrypted" or not record.get("padded_bytes"):
            continue
        name, meta = by_key[win_key(record["path"])]
        last = pages(meta["length"]) - 1
        _at, (expected, _unit) = container.level0_entry(meta["offset"] // PAGE - container.user_data_page + last)
        target = os.path.join(dest, record["path"])
        with open(target, "rb+") as fh:
            fh.seek(last * PAGE)
            if sha256_20(fh.read(PAGE)) == expected:
                skipped += 1
                continue
            if dry_run:
                print(f"  would fetch {name}'s last data unit ({record['padded_bytes']} padding bytes today)")
                continue
            for url in urls:
                request = urllib.request.Request(url, headers={"Range": f"bytes={meta['offset'] + last * PAGE}-{meta['offset'] + (last + 1) * PAGE - 1}",
                                                               "User-Agent": f"xodusimport/{VERSION}"})
                try:
                    with urllib.request.urlopen(request, timeout=20) as response:
                        data = response.read()
                except OSError as error:
                    print(f"  ! {url.split('/')[2]}: {str(error)[:80]}")
                    continue
                if sha256_20(data) == expected:
                    fh.seek(last * PAGE)
                    fh.write(data)
                    print(f"  fetched {name}'s last data unit from {url.split('/')[2]}; hash tree confirms it")
                    record.update(padded_bytes=0, tail_source="cdn")
                    done += 1
                    break
            else:
                print(f"  ! no CDN copy matched the hash tree for {name}; zero padding kept")
    container.close()
    if not dry_run:
        with open(os.path.join(dest, MARKER), "w", encoding="utf-8") as fh:
            json.dump(marker, fh, indent=1)
        print(f"{dest}: {done} image(s) completed, {skipped} already genuine")
    return 0


def remove(dest, quiet=False):
    """Delete only what this tool created: links, the recorded copies, then empty directories."""
    marker = load_marker(dest)
    recorded = {r["path"] for r in marker["copied"]} | {MARKER, CONTAINER_NAME}
    removed = 0
    for dirpath, dirnames, filenames in os.walk(dest, followlinks=False, topdown=False):
        for name in filenames:
            full = os.path.join(dirpath, name)
            if os.path.islink(full):
                os.unlink(full)
                removed += 1
            elif os.path.relpath(full, dest) in recorded:
                os.unlink(full)
                removed += 1
        for name in dirnames:
            full = os.path.join(dirpath, name)
            if os.path.islink(full):
                os.unlink(full)
                removed += 1
        try:
            os.rmdir(dirpath)
        except OSError:
            if not quiet:
                print(f"  ! {dirpath} is not empty and was kept (it holds files this tool did not create)")
    if not quiet:
        print(f"{dest}: removed {removed} entries")
    return 0


def inspect_like_launcher(directory):
    canonical = os.path.realpath(directory)
    config, appx = read_manifest(canonical)
    if config is None or (config[2] == 0 and appx[2] == 0):
        raise SystemExit(f"xodusimport: {directory} has no MicrosoftGame.config or appxmanifest.xml")
    config_xml, appx_xml = config[0], appx[0]

    def attr(root, tag, name):
        node = root.find(f".//{tag}") if root is not None else None
        return node.get(name) if node is not None else None

    def text(root, tag):
        node = root.find(f".//{tag}") if root is not None else None
        return node.text.strip() if node is not None and node.text else None

    title = attr(config_xml, "ShellVisuals", "DefaultDisplayName") or text(appx_xml, "DisplayName") or os.path.basename(canonical)
    executable = manifest_executable((config_xml, None, 0), (appx_xml, None, 0))
    cover = attr(config_xml, "ShellVisuals", "Square480x480Logo") or attr(config_xml, "ShellVisuals", "Square150x150Logo")
    game = {
        "id": hashlib.sha256(canonical.encode()).hexdigest()[:16],
        "title": title,
        "path": canonical,
        "storeId": text(config_xml, "StoreId"),
        "publisher": attr(config_xml, "ShellVisuals", "PublisherDisplayName") or text(appx_xml, "PublisherDisplayName"),
        "installedVersion": attr(config_xml, "Identity", "Version") or attr(appx_xml, "Identity", "Version"),
        "packageName": attr(config_xml, "Identity", "Name") or attr(appx_xml, "Identity", "Name"),
        "executable": executable,
        "coverDataUrl": None,
        "installState": None,
        "vcRedistEncrypted": False,
        "addedAt": now_iso(),
    }
    if cover:
        try:
            with open(os.path.join(canonical, cover.replace("\\", os.path.sep)), "rb") as fh:
                data = fh.read(3_000_001)
            if len(data) < 3_000_000:
                import base64
                game["coverDataUrl"] = "data:image/png;base64," + base64.b64encode(data).decode()
        except OSError:
            pass
    vc_path = os.path.join(canonical, "Engine", "Extras", "Redist", "en-us", "vc_redist.x64.exe")
    vc14 = config_xml is not None and any((n.get("Name") or "").upper() == "VC14" for n in config_xml.iter("KnownDependency"))
    if vc14 and os.access(vc_path, os.R_OK) and open(vc_path, "rb").read(2) != b"MZ":
        game["vcRedistEncrypted"] = True
    for directory in ("EasyAntiCheat", "EasyAntiCheat_EOS"):
        try:
            settings = json.loads(open(os.path.join(canonical, directory, "Settings.json"), encoding="utf-8").read())
            exe = settings.get("executable")
            game["antiCheat"] = {"provider": "Easy Anti-Cheat", "executable": exe if isinstance(exe, str) and exe.strip() else None, "encryptedTarget": False}
            break
        except (OSError, ValueError):
            continue
    game = {key: value for key, value in game.items() if value is not None}
    has_container = os.access(os.path.join(canonical, CONTAINER_NAME), os.R_OK)
    exe_ok = resolve_in_import(canonical, executable) not in (None, "ESCAPES") if executable else False
    game["installState"] = "ready" if has_container and exe_ok else "imported"
    if not has_container:
        game["installMessage"] = "The .xodus-streaming.msixvc container is missing; Xodus run may not work."
    elif not exe_ok:
        game["installMessage"] = "The manifest executable is missing, ambiguous, or outside the installation directory."
    return game


def launcher_running():
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as fh:
                cmdline = fh.read().replace(b"\0", b" ").decode(errors="replace")
            exe = os.readlink(f"/proc/{pid}/exe")
        except OSError:
            continue
        if "Nexus-Launcher" in cmdline and "xodusimport" not in cmdline and "launch-nexus" not in cmdline:
            return pid
        if exe.startswith("/tmp/.mount_Nexus"):
            return pid
    return None


def backup_path(path):
    stem = f"{path}.bak-{datetime.datetime.now().strftime('%Y%m%d-%H%M%S')}"
    backup, serial = stem, 1
    while os.path.exists(backup):  # never overwrite an earlier backup
        serial += 1
        backup = f"{stem}-{serial}"
    return backup


def write_json_atomic(path, data):
    temporary = f"{path}.xodusimport-tmp"
    with open(temporary, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)


def register(dest, profile, dry_run=False):
    pid = launcher_running()
    if pid and not dry_run:
        raise SystemExit(f"xodusimport: Nexus Launcher is running (pid {pid}); close it before changing its state")
    state_file = os.path.join(profile, "launcher-state.json")
    game = inspect_like_launcher(dest)
    if game["installState"] != "ready":
        raise SystemExit("xodusimport: the import is not ready for the launcher: the manifest executable does not resolve inside it")
    try:
        with open(state_file, encoding="utf-8") as fh:
            state = json.load(fh)
    except (OSError, ValueError) as error:
        raise SystemExit(f"xodusimport: cannot read {state_file}: {error}")
    games = state.get("games", [])
    real = lambda path: os.path.realpath(path) if path else None
    source_content = real(load_marker(dest)["source"]["content"])
    index, action, previous = None, "add", {}
    for i, entry in enumerate(games):
        path = real(entry.get("path"))
        if entry.get("id") == game["id"] or path == game["path"]:
            index, action, previous = i, "update", entry
            break
        if path == source_content:
            # An entry pointing straight at the Windows Content folder: the launcher's own import leaves it
            # unusable, and an Install/Update click there would stream into the Windows install.
            index, action, previous = i, "repoint", entry
            break
    if action == "repoint":
        game.update({key: previous[key] for key in ("addedAt", "coverUrl", "heroUrl") if key in previous})
    was = f", replacing {previous.get('id')} -> {previous.get('path')}" if action == "repoint" else ""
    if dry_run:
        shown = {key: (value[:48] + "…" if isinstance(value, str) and len(value) > 64 else value) for key, value in game.items()}
        print(json.dumps({"action": action, "replaces": previous.get("id") if previous else None, "game": shown}, indent=1, ensure_ascii=False))
        return 0
    backup = backup_path(state_file)
    shutil.copy2(state_file, backup)
    os.chmod(backup, 0o600)
    if index is not None:
        games[index] = game
    else:
        games.insert(0, game)
    state["games"] = games
    write_json_atomic(state_file, state)
    print(f"registered {game['title']!r} as {game['id']} ({action}){was}; state backup: {backup}")
    print(f"  launch with: {os.path.join(profile, 'shortcuts', 'launch-game')} {game['id']}")
    return 0


def unregister(dest, profile, dry_run=False):
    pid = launcher_running()
    if pid and not dry_run:
        raise SystemExit(f"xodusimport: Nexus Launcher is running (pid {pid}); close it before changing its state")
    state_file = os.path.join(profile, "launcher-state.json")
    with open(state_file, encoding="utf-8") as fh:
        state = json.load(fh)
    canonical = os.path.realpath(dest)
    keep = [g for g in state.get("games", []) if os.path.realpath(g.get("path", "")) != canonical]
    if len(keep) == len(state.get("games", [])):
        print("no library entry points at this directory")
        return 0
    if dry_run:
        print(f"would remove {len(state['games']) - len(keep)} library entr(y/ies)")
        return 0
    backup = backup_path(state_file)
    shutil.copy2(state_file, backup)
    os.chmod(backup, 0o600)
    state["games"] = keep
    write_json_atomic(state_file, state)
    print(f"removed {len(state['games']) - len(keep)} library entry/ies; state backup: {backup}")
    return 0


def mount(device):
    mounts = subprocess.run(["findmnt", "-rn", "-o", "TARGET,FSTYPE,OPTIONS", device], capture_output=True, text=True).stdout.strip()
    if mounts:
        target, fstype, options = mounts.splitlines()[0].split(" ")
        print(f"{device} is already mounted at {target} ({fstype}, {options})")
        if not options.startswith("ro") and ",ro," not in options:
            print("  WARNING: it is not read-only. Windows Fast Startup leaves this volume unsafe to write.")
        return 0
    result = subprocess.run(["udisksctl", "mount", "-b", device, "-o", "ro"], capture_output=True, text=True)
    print((result.stdout + result.stderr).strip())
    return result.returncode


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", action="version", version=f"xodusimport {VERSION}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    scan = sub.add_parser("scan", help="list Windows Xbox installs that can be imported")
    scan.add_argument("--games", default=DEFAULT_GAMES, help=f"the Windows .GAMES folder (default {DEFAULT_GAMES})")
    scan.add_argument("--profile", default=DEFAULT_PROFILE)
    imp = sub.add_parser("import", help="build a Nexus-compatible view of a Windows install (base game or DLC)")
    imp.add_argument("game_dir", help="the Windows game folder, e.g. '/media/barnabe/DISK/.GAMES/Hogwarts Legacy'")
    imp.add_argument("--name", help="folder name under --dest-root (default: the game name with dashes)")
    imp.add_argument("--dest-root", default=DEFAULT_ROOT)
    imp.add_argument("--profile", default=DEFAULT_PROFILE)
    imp.add_argument("--container", help="explicit container when a folder holds several")
    imp.add_argument("--symlink-container", action="store_true",
                     help="symlink .xodus-streaming.msixvc instead of copying it (saves ~200-1100 MiB on Nexus 0.5.1; Nexus 0.6.x requires a regular file)")
    imp.add_argument("--dry-run", action="store_true", help="classify and hash-check, write nothing")
    for name, help_text in (("verify", "hash-check an import against its container and its Windows source"),
                            ("refresh", "re-sync an import with its Windows source (rebuilds it after a game update)"),
                            ("remove", "delete the import (links and recorded copies only)")):
        parser = sub.add_parser(name, help=help_text)
        parser.add_argument("dest")
    mdlc = sub.add_parser("mount-dlc", help="bind-mount a DLC import's large payload folders read-only (requires sudo)")
    mdlc.add_argument("dest")
    mdlc.add_argument("--persist", action="store_true", help="also add bind entries to /etc/fstab so they survive reboots")
    mdlc.add_argument("--dry-run", action="store_true")
    udlc = sub.add_parser("unmount-dlc", help="unmount a DLC import's read-only bind mounts (requires sudo)")
    udlc.add_argument("dest")
    udlc.add_argument("--unpersist", action="store_true", help="also remove the entries from /etc/fstab")
    tails = sub.add_parser("fetch-tails", help="optional, network: replace zero padding with the genuine last 4 KiB page of each encrypted image")
    tails.add_argument("dest")
    tails.add_argument("--dry-run", action="store_true")
    reg = sub.add_parser("register", help="add an import to the Nexus Launcher library (launcher must be closed)")
    reg.add_argument("dest")
    reg.add_argument("--profile", default=DEFAULT_PROFILE)
    reg.add_argument("--dry-run", action="store_true")
    unreg = sub.add_parser("unregister", help="remove the library entry of an import (launcher must be closed)")
    unreg.add_argument("dest")
    unreg.add_argument("--profile", default=DEFAULT_PROFILE)
    unreg.add_argument("--dry-run", action="store_true")
    mnt = sub.add_parser("mount", help="mount the Windows partition read-only through udisks (may ask for the session password)")
    mnt.add_argument("device", nargs="?", default="/dev/nvme0n1p3")
    args = ap.parse_args()
    if args.cmd == "scan":
        if not os.path.isdir(args.games):
            raise SystemExit(f"xodusimport: {args.games} is not a folder; is the Windows disk mounted read-only? (`xodusimport mount`)")
        found = 0
        for name, game_dir, containers in find_games(args.games):
            found += 1
            try:
                container_path, content, container, config, appx = parse_source(game_dir, containers)
            except (OSError, ValueError) as error:
                print(f"{name}: unreadable container ({error})")
                continue
            dlc_meta = read_dlc_metadata(content, container, config, appx)
            if dlc_meta is not None:
                parent, state, items, blockers = plan_dlc(container, content, dlc_meta, args.profile)
                parent_str = f" -> {parent['title']}" if parent else ""
                copy_b = sum(i["bytes"] for i in items if i["mode"] == "copy")
                bind_b = sum(i["bytes"] for i in items if i["mode"] == "bind")
                n_bind = sum(1 for i in items if i["mode"] == "bind")
                print(f"{name}\n    DLC container {os.path.basename(container_path)} ({human(container.r.size)}), {dlc_meta['version']}, "
                      f"StoreId {dlc_meta['store_id']} for {dlc_meta['dependency']}{parent_str}; "
                      f"ext4 ~{human(copy_b)}, {n_bind} file bind(s) ~{human(bind_b)}"
                      + ("\n    BLOCKED: " + "; ".join(blockers) if blockers else "\n    importable DLC"))
                container.close()
                continue
            copies, placeholders, blockers, exe = plan_import(container, content, config, appx)
            enc = sum(1 for c in copies.values() if c["kind"] == "encrypted")
            print(f"{name}\n    container {os.path.basename(container_path)} ({human(container.r.size)}), {container.package_version}, "
                  f"{enc} encrypted image(s) = {human(sum(c['length'] for c in copies.values() if c['kind'] == 'encrypted'))}, "
                  f"{len(placeholders)} zero-byte placeholder(s)" + (f", exe {exe}" if exe else "")
                  + ("\n    BLOCKED: " + "; ".join(blockers) if blockers else "\n    importable"))
            container.close()
        if not found:
            print(f"no XVD installs found under {args.games}")
        return 0
    if args.cmd == "import":
        target_dir = os.path.abspath(args.game_dir)
        container_path, content, container, config, appx = parse_source(target_dir, containers_for(target_dir, args.container))
        dlc_meta = read_dlc_metadata(content, container, config, appx)
        if dlc_meta is not None:
            parent, state, items, blockers = plan_dlc(container, content, dlc_meta, args.profile)
            if args.dry_run:
                dest, _ = dlc_dest_for(parent, state, dlc_meta["store_id"]) if parent else ("<parent missing>", None)
                print(f"  DLC {dlc_meta['title']} ({dlc_meta['store_id']}) -> {dest}")
                copy_b = sum(i["bytes"] for i in items if i["mode"] == "copy")
                copy_n = sum(1 for i in items if i["mode"] == "copy")
                print(f"  copy  {human(copy_b):>10}  ({copy_n} small files < {human(DLC_BIND_MIN_BYTES)})")
                for item in items:
                    if item["mode"] == "bind":
                        print(f"  bind  {human(item['bytes']):>10}  {item['rel']}")
                for blocker in blockers:
                    print(f"  BLOCKED: {blocker}")
                container.close()
                return 1 if blockers else 0
            container.close()
            meta = build_dlc(target_dir, args.profile, args.container)
            print(f"imported DLC {meta['source']['name']} v{meta['source']['version']} -> {meta['dest']}")
            print(f"  parent: {meta['parent']['title']} ({meta['parent']['id']})")
            print(f"  copied {human(meta['copied_bytes'])} onto ext4; {len(meta['bind_mounts'])} large payload file(s) need read-only bind mounts")
            if meta["bind_mounts"]:
                print(f"  next: sudo python3 -I {os.path.abspath(__file__)} mount-dlc '{meta['dest']}' --persist")
            print(f"  then: python3 -I {os.path.abspath(__file__)} verify '{meta['dest']}'")
            return 0
        container.close()
        name = args.name or re.sub(r"[^\w.-]+", "-", os.path.basename(target_dir)).strip("-")
        dest = os.path.join(args.dest_root, name)
        if args.dry_run:
            container_path, content, container, config, appx = parse_source(target_dir, containers_for(target_dir, args.container))
            copies, placeholders, blockers, exe = plan_import(container, content, config, appx)
            for rel, entry in sorted(copies.items()):
                print(f"  copy{'+pad ' if entry['padded_bytes'] else '     '} {human(entry['length']):>12}  {rel}"
                      + (f"  (+{entry['padded_bytes']} zero bytes)" if entry["padded_bytes"] else ""))
            print(f"  {len(placeholders)} zero-byte placeholders, exe {exe}, {len(blockers)} blocker(s)")
            for blocker in blockers:
                print(f"  BLOCKED: {blocker}")
            container.close()
            return 1 if blockers else 0
        marker = build(target_dir, dest, args.container, copy_container=not args.symlink_container)
        s = marker["stats"]
        print(f"imported {marker['source']['package']} v{marker['source']['package_version']} -> {dest}")
        print(f"  copied {s['copied_files']} files ({human(s['copied_bytes'])}), {s['package_files']} of them the package's original "
              f"manifests from the container; linked {s['file_links']} files + {s['dir_links']} directories into {marker['source']['content']}; "
              f"{s['placeholders']} zero-byte chunk stubs omitted")
        print(f"  next: xodusimport verify '{dest}'   then   xodusimport register '{dest}'")
        return 0
    if args.cmd == "verify":
        return verify_dlc(args.dest) if is_dlc_dir(args.dest) else verify(args.dest)
    if args.cmd == "refresh":
        return refresh_dlc(args.dest) if is_dlc_dir(args.dest) else refresh(args.dest)
    if args.cmd == "remove":
        return remove_dlc(args.dest) if is_dlc_dir(args.dest) else remove(args.dest)
    if args.cmd == "mount-dlc":
        return mount_dlc(args.dest, args.persist, args.dry_run)
    if args.cmd == "unmount-dlc":
        return unmount_dlc(args.dest, args.unpersist)
    if args.cmd == "fetch-tails":
        return fetch_tails(args.dest, args.dry_run)
    if args.cmd == "register":
        return register(args.dest, args.profile, args.dry_run)
    if args.cmd == "unregister":
        return unregister(args.dest, args.profile, args.dry_run)
    if args.cmd == "mount":
        return mount(args.device)
    return 0


if __name__ == "__main__":
    sys.exit(main())
