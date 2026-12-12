# Research notes

What had to be true for a Windows Xbox install to run through Nexus Launcher, how each point was
checked, and what the tools do about it. Written 2026-12-12 against nexus-backend `9b55c2d`,
`xodus-nexus-backend-0.2.16`, Nexus Launcher 0.5.1 and runtime release `31b64141…`.

Terms: **Windows install** = what the Xbox app keeps at `<disk>\.GAMES\<Game>\`; **Nexus install** =
what Nexus Launcher downloads into its library.

## 1. Summary

| # | Fact | Consequence |
|---|---|---|
| 1 | The Windows `<GUID>` container is a byte-identical prefix of Nexus's `.xodus-streaming.msixvc` | the container can be linked, not copied or rebuilt |
| 2 | "Keep encrypted" images are the same ciphertext on disk as in the container, only not padded to 4 KiB units | copy a handful of files, zero-pad the last unit |
| 3 | every encrypted region uses key id 0 | no per-file key handling; `xodus-cli` decrypts as for a Nexus install |
| 4 | `xodus-cli run` refuses an encrypted image whose canonical path leaves the install directory | those files must be real copies inside real directories |
| 5 | the Nexus runtime requires the on-disk `appxmanifest.xml` to equal the container's copy | take the root manifests from the container's package table |
| 6 | nothing may be written to the Windows volume | read-only mount; everything else is a symlink |

## 2. Two container flavours

- Windows: `<Game>\<GUID>` plus `<Game>\Content\` (and `Shaders\`, sidecars `.xsp .smd .xct .xvi .xvs`).
- Nexus: `<install>\.xodus-streaming.msixvc` plus the package files next to it.

The Windows file ends exactly where the `FS-MD` region ends. Nexus's file continues with one more
region that Nexus keeps cached. Up to that point the two files are identical, byte for byte.

Checked with `xvdinfo.py info` on both files of the same title (Minecraft Dungeons II was installed
both ways), by comparing the bytes of the Windows file with the start of the Nexus file, and by
listing the package images through the nexus-backend code itself (`xvdfiles.rs`, section 5). Both
files give the same image list, which is all `run` reads from the container before launching.

## 3. Container format, as parsed by `xvdinfo.py`

Header: three 4 KiB pages. The RSA signature occupies the first 0x200 bytes, the magic `msft-xvd`
sits at 0x200, and the fields run from 0x208 to the end of the first page. Read in order: volume
flags, format version, creation time, drive size, vduid, uduid, top hash block hash, original xvc
data hash, xvd type, content type, embedded xvd length, user data length, xvc data length, dynamic
header length, block size, ext entries, capabilities, PE catalog hash, embedded xvd pduid,
reserved, key material, user data hash, sandbox id, product id, package version id, package version,
PE catalog caps and catalogs. The parser asserts that the cursor lands exactly on 4096.

Layout, in file order: `header | embedded_xvd | mutable_data | hash tree | user_data | xvc_info |
dynamic_header | drive_data`. `xvc_info` is a 3496-byte structure followed by `XvcRegionHeader`
records of 128 bytes each; these give the region table below.

Hash tree. Each page holds 170 entries of 24 bytes: a SHA-256 truncated to 20 bytes, then the data
unit number as u32. With `lvl(n) = ceil(n / 170)` and `L0 = max(lvl(hashed pages), 1)`, `L1 = lvl(L0)`
and so on, the level-0 entry for hashed page `p` is at

```
hash_tree_page * 4096 + (L1 + L2 + L3 + p / 170) * 4096 + (p % 170) * 24
```

with hashed pages numbered from the start of `user_data`. The formula mirrors
`calculate_hash_block_num_and_run_for_block_num` in the backend. Checking a file against the tree
needs no key and no network.

Regions seen so far: `XVC-HD`, `XVC-EXVD`, `XVC-MDU`, `XVC-MD` (metadata), `FS-MD` (the NTFS
metadata of the package volume), one unlabelled region holding the package's root files, then the
encrypted regions. All encrypted regions had `key_id = 0`; the XvcInfo key table lists ids 0 and 1.
`xvdinfo.py` refuses to continue if it ever meets another key id.

User data. A `XvdUserDataHeader {length, version, t, unknown}`, then entries of 528 bytes: path as
UTF-16[260] (520 bytes), size u32, offset u32. This is the package's own copy of its small files:
`appxmanifest.xml`, `MicrosoftGame.config`, `Resources.pri`, `SegmentMetadata.bin`, `Metadata.json`,
`P7X`, `Summary.json`, sometimes artwork.

`SegmentMetadata.bin`: magic `" PFX"`, a 100-byte header, then 16-byte segments `{flags u16,
path_length u16, path_offset u32, filesize u64}`. Flag `KEEP_ENCRYPTED_ON_DISK = 1` marks an image
that stays encrypted at rest. File offsets are implicit: within each encrypted region, files are laid
out page after page starting from the region's `first_segment_index`.

## 4. What is on the Windows disk

**Unpadded images.** Windows keeps an encrypted image at its logical size. Nexus keeps
`ceil(length / 4096) * 4096` bytes and `run` reports an "incomplete local file" for anything shorter.
The padding observed: Hogwarts `CrashReportClient.exe` 2,560 bytes, Cyberpunk `cpLauncher.exe` 1,072,
Forza `forzahorizon6.exe` 512, Palworld `Palworld-WinGDK-Shipping.exe` 2,048. The main executables of
Hogwarts and Palworld already ended on a page boundary.

**Same ciphertext.** `xvdinfo.py verify` compares every complete 4 KiB page of each encrypted image
with the level-0 hash entries. All pages matched for every importable title. No `.xsp` sidecar was
needed: there was no drift between what Windows stores and what the container describes.

**Trimmed languages.** Files for languages other than the installed ones exist as 0-byte
placeholders: Hogwarts Legacy 36 files (15 GiB), Cyberpunk 2077 six voice archives (30 GiB), Forza
Horizon 6 about 1,079 files (10 GiB). All four games start without them.

**Not-downloaded modules.** Call of Duty keeps 14,660 empty files out of 34,495. Its `sp26\` module
is almost entirely absent, including three encrypted images, which is why it cannot be imported.

## 5. What `xodus-cli run` requires

From `crates/xodus-cli/src/commands/run.rs` in nexus-backend:

- the container is `<SOURCE>/.xodus-streaming.msixvc`;
- each package image is found with `resolve_package_file`, component by component,
  case-insensitively, and the canonical path must stay under the install root;
- an encrypted file must be at least `stored_length` bytes long;
- the images are decrypted into memory files; `--materialize-chain` then builds a temporary view
  `.xodus-chain-XXXXXX` in the SOURCE's parent directory: real directories along the paths of the
  decrypted executables, symlinks for everything else;
- `write_launch_stub` writes the launch stub only if the decrypted bytes start with `MZ` and contain
  `PE\0\0`.

The last point is the proof of decryption without touching a key: the launch log reports
"created a temporary launch view with N decrypted executables", and that line cannot appear unless
the production backend validated a PE header it produced itself from the Windows ciphertext.

## 6. What the Nexus runtime requires at registration

`share/xodus-nexus/compat/package-registration.exe` is run by the runtime's loader as
`register-normal <game_dir> <container>`. Disassembled with `objdump` (the program code carries no
debug information), it:

1. parses the header (format version 3, magic, encryption enabled, xvd type 0);
2. verifies an RSA-4096 PKCS#1 signature over SHA-256 of `header[0x200:0x1000]`;
3. verifies the user-data pages against the hash tree;
4. requires the container's package full name to equal `GetCurrentPackageFullName()`;
5. requires `<game_dir>\appxmanifest.xml` on disk to be byte-identical to the container's package
   table entry, otherwise it returns `E_INVALIDARG` (`0x8007000D`).

Windows rewrites the `appxmanifest.xml` it deploys: the entry point becomes `GameLaunchHelper.exe`,
the VCLibs minimum version is raised, and an `appLicensing` element is added. So a Windows install
fails step 5 as it stands. This was the only launch failure in the whole exercise: the first attempt
log shows `Nexus package registration hr=8007000d` and exit code 70. The fix is to take the root
manifests from the container's package table, which is what a Nexus install has on disk too.

## 7. Launcher behaviour that matters

- Library state lives in `~/.config/xodus-nexus/launcher-state.json`. A game's id is
  `sha256(realpath(path))[:16]`. `installState` is `ready` when the container is readable and the
  manifest executable resolves inside the real path, otherwise `imported` with an
  `installMessage`.
- The launcher re-evaluates its entries while it runs. Observed on 2026-12-12: booted without the
  Windows disk, all four imports were `imported`; within two minutes of the disk being mounted, with
  the launcher already open, all four were back to `ready`.
- "Import Game" on a Windows `Content` folder produces an entry that points into the NTFS tree with
  "The .xodus-streaming.msixvc container is missing; Xodus run may not work." That is upstream issue
  #593, which the maintainer declined (see `upstream.md`).
- Per-game Proton prefix: `~/.local/share/xodus-nexus/compatdata/<id>/`. Logs:
  `~/.local/share/xodus-nexus/logs/<id>-latest.log`, truncated at each launch. The launcher leaves an
  empty `.nexus-streaming.lock` in the game directory and writes nothing else there.
- The VC++ runtime installation is driven by the launcher; credentials stay in the launcher's
  keyring, so `xodus-cli run` is only practical through the launcher.

## 8. Machine facts (Zorin OS, kernel 7.0)

- Zorin blacklists the kernel `ntfs3` driver in `zorin-os-default-settings` (Ubuntu #2062972). The
  disk is mounted by ntfs-3g through udisks.
- ntfs-3g here: 1.37–1.64 GB/s cold sequential reads for request sizes from 64 KiB to 16 MiB, about
  8,700 non-sequential 64 KiB reads per second, small-file opens at 4,300 per second (ext4: 4,300).
  The daemon is single-threaded and uses 40–46 % of one core while saturated.
- Windows Fast Startup is enabled (`hiberfil.sys`, 13 GB). Whether Windows is actually hibernated can
  be read without root from the mounted disk: the first four bytes of `hiberfil.sys` are `hibr` for
  a live hibernation image. On 2026-12-12 they were zero, i.e. the last Windows exit was a full
  shutdown, and ntfs-3g mounted read-write without complaint.
- Nothing mounts that disk at boot. See `harden.sh` in the project root.
- Wine processes: `/proc/<pid>/exe` is the Wine loader for every process of a prefix, and `ps`
  truncates names to 15 characters (`Cyberpunk2077.`, `forzahorizon6.e`). Identify game processes by
  command line or by the prefix of `/proc/<pid>/comm`.
- On this GNOME Wayland session, desktop capture is blocked, but a game window can be captured
  through cua-driver `list_windows` then `get_window_state(pid=<game pid>)`.

## 9. Experiment log

All launches through `~/.config/xodus-nexus/shortcuts/launch-game <id>`.

| When | Game | Result |
|---|---|---|
| 12:35 | Hogwarts Legacy, first import, built with Windows' `appxmanifest.xml` | registration `hr=8007000d`, exit 70 |
| 12:35 | Hogwarts Legacy, import rebuilt with the container's manifests | `2 decrypted executables (346,706,592 bytes)`, `hr=00000000`, ran 5 min on "Preparing Shaders", exit 0 |
| 12:45 | Cyberpunk 2077 | `1 decrypted executable (85,031,888 bytes)`, `hr=00000000`, title screen, GPU 96 %, exit 0 |
| 12:47 | Forza Horizon 6 | `1 decrypted executable (184,323,584 bytes)`, `hr=00000000`, title screen, exit 0 |
| 12:49 | Palworld | `2 decrypted executables (176,846,848 bytes)`, `hr=00000000`, main menu, exit 0 |
| 12:51 | Hogwarts Legacy, second launch | title screen reached after about 2.5 min of shader preparation, exit 0 |

Games were stopped with the launcher's own stop path
(`compatdata/<id>/xodus-proton-wine --nexus-stop-prefix`). No launch view was left behind.

## 10. Reproduce

```sh
python3 -I xvdinfo.py info   '/media/barnabe/DISK/.GAMES/Hogwarts Legacy/C1084505-ABC1-4C27-B3FE-AB7040A5F302'
python3 -I xvdinfo.py verify '/media/barnabe/DISK/.GAMES/Hogwarts Legacy/C1084505-ABC1-4C27-B3FE-AB7040A5F302' \
                             '/media/barnabe/DISK/.GAMES/Hogwarts Legacy/Content'
python3 -I xodusimport.py scan
python3 -I xodusimport.py import --dry-run '/media/barnabe/DISK/.GAMES/Hogwarts Legacy'
```

`research/xvdfiles.rs` is a cargo example for the backend's `msixvc` crate. Drop it into
`crates/msixvc/examples/` of nexus-backend at `9b55c2d` and run
`cargo run -p msixvc --example xvdfiles -- <container>`; add `--plain` for the plain NTFS view.
