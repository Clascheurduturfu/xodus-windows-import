# xodus-windows-import

Play a game that the **Xbox app for Windows** already downloaded (`<disk>\.GAMES\<Game>`) through
**Nexus Launcher / `xodus-cli run`** on Linux. No re-download, nothing written to the Windows disk,
and these tools never touch a content key: `xodus-cli` still does the decrypting, at launch, under
your licence.

| File | What it is |
|---|---|
| `xodusimport.py` 0.2.5 | scans `.GAMES`, builds a Nexus-compatible view of a base game or standalone DLC, prunes uninstalled Intelligent Delivery stubs/chunks, verifies / refreshes / removes / registers it |
| `xvdinfo.py` 0.1.0 | parses XVD / MSIXVC containers and hash-checks local files against the container's hash tree (no key, no network) |
| `harden.sh` 0.1.1 | one fstab entry so the Windows disk is mounted read-only with `umask=022` at every boot (needs sudo) |
| `research/notes.md` | the technical record: container format, what `run` and the runtime require, Intelligent Delivery stubs, DLC file bind mounts, Nexus 0.6.x checks, experiment log |
| `research/upstream.md` | the upstream repositories, what was already declined, and the comment/PR options |
| `research/xvdfiles.rs` | harness built against nexus-backend (commit `9b55c2d`) that lists package images exactly as `xodus-cli run` does |
| `research/screenshots/` | the four imported games at their title screen |

Python 3 stdlib only. Run with `python3 -I` (the tools read files that come from another OS).

## Why it works

1. The Windows `<GUID>` file is a **byte-identical prefix** of the `.xodus-streaming.msixvc`
   container Nexus wants. Nexus merely caches one more trailing region.
2. The images marked *keep encrypted* in `SegmentMetadata.bin` (the EXE, sometimes a helper EXE) are
   stored by Windows as the **same ciphertext as in the container**, page for page (checked against the
   level-0 hash tree). The only difference: Windows keeps them at logical size, `xodus-cli` wants them
   padded to whole 4 KiB data units.
3. `xodus-cli run` refuses an encrypted image whose canonical path leaves the install directory, so
   those few files have to be real copies. Everything else can be a symlink.

So an import is small. The four games below take **322 GiB** on the Windows disk; their imports hold
**760 MiB** of copied encrypted images/manifests plus **2.36 GiB** of copied `.xodus-streaming.msixvc`
containers (default since 0.2.4 so **Nexus Launcher 0.6.x** accepts them via `O_NOFOLLOW`; pass
`--symlink-container` on Nexus 0.5.1 to keep the 0-byte container symlink):

```
~/Games/Xodus Nexus/<Game>/
  .xodus-streaming.msixvc                                 regular copy of <GUID> (or symlink with --symlink-container on 0.5.1)
  appxmanifest.xml, MicrosoftGame.config, layout_*.xml    real files (manifests from container; layout XML pruned of uninstalled stubs)
  Phoenix/Binaries/WinGDK/HogwartsLegacy.exe              real copy of the ciphertext, zero-padded
  Engine/, Phoenix/Content/, …                            symlinks into the NTFS tree (0-byte chunk stubs omitted)
  .xodus-import.json                                      what was copied/omitted (used by verify / refresh / remove)
```

## Usage

```sh
python3 -I xodusimport.py mount                     # read-only mount through udisks (asks for the session password)
python3 -I xodusimport.py scan                      # which Windows installs can be imported, and why one cannot
python3 -I xodusimport.py import '/media/barnabe/DISK/.GAMES/Hogwarts Legacy'
python3 -I xodusimport.py verify  ~/Games/Xodus\ Nexus/Hogwarts-Legacy
python3 -I xodusimport.py register ~/Games/Xodus\ Nexus/Hogwarts-Legacy    # Nexus 0.5.1 (closed); on 0.6.x use Import Game in the UI
~/.config/xodus-nexus/shortcuts/launch-game <id>    # or just press Play in the launcher
python3 -I xodusimport.py refresh ~/Games/Xodus\ Nexus/Hogwarts-Legacy      # after Windows updated the game
python3 -I xodusimport.py unregister … && python3 -I xodusimport.py remove …

# Standalone DLC in its own container (e.g. Cyberpunk 2077: Phantom Liberty):
python3 -I xodusimport.py import '/media/barnabe/DISK/.GAMES/Cyberpunk 2077- Phantom Liberty'
sudo python3 -I xodusimport.py mount-dlc ~/.local/share/xodus-nexus/content/<key>/9NMJD11KCRL0 --persist
python3 -I xodusimport.py verify ~/.local/share/xodus-nexus/content/<key>/9NMJD11KCRL0
```

Defaults on this machine: games in `/media/barnabe/DISK/.GAMES`, imports in `~/Games/Xodus Nexus`,
launcher profile `~/.config/xodus-nexus` (`--games`, `--dest-root`, `--profile` override them).

`xvdinfo.py info <container>` prints a container's layout; `xvdinfo.py verify <container> <root>`
hash-checks a Nexus or Windows install without the import machinery.

## After a reboot

By default nothing mounts the Windows disk at boot, so the imports are dead until someone mounts
it, and clicking the disk in Files mounts it **read-write**. To make the disk come back read-only on
its own, every boot:

```sh
sudo sh harden.sh          # adds one entry to /etc/fstab, after backing it up; --dry-run shows it first
sudo sh harden.sh --remove # exact undo
```

The launcher copes on its own once the disk is there: it re-checks its library and flips the games
back to `ready`.

## Safety

- **The Windows volume is only ever meant to be mounted read-only.** Windows Fast Startup is on
  (`hiberfil.sys`, 13 GB), so after a plain "Shut down" the volume is half-hibernated: fine to read,
  risky to write. Do not rely on remembering this; run `harden.sh`.
- **Launcher state is backed up before every change** (`launcher-state.json.bak-<timestamp>`), the
  tools refuse to touch it while the launcher runs, and `register --dry-run` shows the entry first.
- **Nothing is decrypted here.** The tools compare ciphertext against hash trees. Keys, licences and
  the decryption itself stay inside `xodus-cli` and the launcher.
- **Don't use the launcher's Update / Verify / Uninstall on an imported game.** I have not tested what
  they do to a directory of symlinks. Update the game on Windows, then run `refresh`. Remove an import
  with `unregister` + `remove`.
- A rebuild (`refresh` after a game update) checks the whole directory first and refuses, without
  touching anything, if it finds files the tool did not create.

## Results (2026-12-12, updated 2026-12-17)

Tested on Zorin OS, kernel 7.0, AMD GPU (`radv`), Windows volume mounted read-only through `ntfs-3g`
with `umask=022` (`harden.sh` 0.1.1). All four base games reach their title screen under Nexus
Launcher 0.5.1 (`xodus-nexus-backend-0.2.16`) with `hr=00000000` and exit code 0, and all four
import as `installState: "ready"` in Nexus Launcher 0.6.2 (native Rust, `xodus-cli 0.2.22`).

| Game | Encrypted images (real copies) | Uninstalled chunk stubs omitted | Verified |
|---|---|---|---|
| Hogwarts Legacy 1.0.26.0 (74 GiB) | `HogwartsLegacy.exe` 327 MB + `CrashReportClient.exe` 19.6 MB | 36 (12 chunks) | title screen on 0.5.1 (~2.5 min shader compile); `ready` on 0.6.2 |
| Cyberpunk 2077 2.5.3.0 (67 GiB) | `cpLauncher.exe` 85 MB | 6 (6 voice chunks) | main menu + Settings -> Language on 0.5.1 (all 8 text + EN/FR voices); `ready` on 0.6.2 |
| Forza Horizon 6 3.498.592.0 (150 GiB) | `forzahorizon6.exe` 184 MB | 1,078 (21 chunks; genuine empty `ForzaHorizon6.identity` preserved) | title screen on 0.5.1 (~1 min); `ready` on 0.6.2 |
| Palworld 1.10.2999.0 / 1.10.6683.0 (31 GiB) | `Palworld-WinGDK-Shipping.exe` 154 MB + `CrashReportClient.exe` 22.9 MB | 0 | main menu on 0.5.1 (1.10.2999.0); updated via `refresh` to 1.10.6683.0; `ready` on 0.6.2 |

Base games were tested up to the main menu / Settings only (starting a save game was not part of
the test). Cyberpunk 2077: Phantom Liberty (30.11 GiB, `StoreId 9NMJD11KCRL0`) passes `verify` and
`xgameruntime` discovery (`layout_destination 00000000 51`, `load_accepted 00000000 1`,
`discover_accepted 00000000 1`) via 15 read-only file bind mounts (`61.04 MiB` on ext4); Nexus 0.5.1
(`0.2.16`) still fails to mount it on a small root partition (`ERROR_DISK_FULL`) because zero-copy
FUSE DLC projection (`xodus-dlc-projection-host` + runtime `package_view_open`) requires Nexus
Launcher 0.6.x. Full in-game Phantom Liberty loading under 0.6.2 has not yet been tested (requires
interactive Microsoft sign-in in 0.6.2).

| Hogwarts Legacy | Cyberpunk 2077 |
|---|---|
| ![Hogwarts Legacy](research/screenshots/hogwarts-legacy-title.png) | ![Cyberpunk 2077](research/screenshots/cyberpunk-2077-title.png) |

| Forza Horizon 6 | Palworld |
|---|---|
| ![Forza Horizon 6](research/screenshots/forza-horizon-6-title.png) | ![Palworld](research/screenshots/palworld-menu.png) |

## Findings worth knowing

- **The runtime compares `appxmanifest.xml` byte for byte with the container's copy** and fails with
  `E_INVALIDARG` (`0x8007000D`) otherwise. Windows rewrites its deployed copy (entry point becomes
  `GameLaunchHelper.exe`, VCLibs version bump, added `appLicensing`). The import therefore takes the
  root manifests from the container's package table, exactly as a Nexus install does. This was the
  only launch failure, and it was found by disassembling `package-registration.exe`.
- **Windows Intelligent Delivery leaves 0-byte stubs that break games in-game.** Uninstalled
  language packs exist on NTFS as 0-byte files whose XVD container length is > 0 (Cyberpunk: 6 voice
  archives; Hogwarts: 36 pak/ucas/utoc files; Forza: 1,078 audio/radio files — distinct from genuine
  empty files like `ForzaHorizon6.identity` where container length is 0). Left in place, Cyberpunk
  opened `lang_de_text.archive`, hit 0-byte `lang_de_voice.archive`, aborted its archive scan, and
  locked UI/subtitles to German with zero voiceovers. Simply omitting those stubs from disk also
  crashes Cyberpunk (`Assert: Unexpected XPackageChunkAvailability: 3` in
  `archiveHelperScarlett.cpp(108)`) because Nexus's `xgameruntime` (`Chunks.h`) returns
  `Unavailable (3)` instead of `Installable (2)` for any chunk declared in `layout_*.xml` whose
  files are absent. `xodusimport.py` 0.2.3+ therefore omits the 0-byte stubs, prunes their `<Chunk>`
  blocks from the copied `layout_<GUID>.xml`, and prunes uninstalled voice entries (repointing
  dangling `default_vo` to an installed voice) in `archive/pc/ArchiveLanguageMap.xml`.
- **Standalone DLC requires file-level bind mounts, not directory bind mounts.** Nexus 0.6.x's
  `core_content_files.rs` and `xodus-dlc-projection-host` refuse symlinks (`O_NOFOLLOW` /
  `RESOLVE_NO_SYMLINKS`), while directory-level bind mounts cross `st_dev` so Wine (`fd_is_mount_point`)
  tags them as `<JUNCTION>` (`FILE_ATTRIBUTE_REPARSE_POINT`), which `xgameruntime`'s
  `content_directory()` rejects (`layout_none 80070002`). Putting real directories on ext4, copying
  manifests and files `< 16 MiB`, and read-only bind-mounting only the large regular files (`>= 16 MiB`)
  avoids both `<JUNCTION>` and `O_NOFOLLOW` while requiring `umask=022` on the NTFS mount
  (`harden.sh` 0.1.1) to satisfy Nexus 0.6.x's `owned_game_data` (`mode & 0o002 == 0`).
- **Nexus Launcher 0.6.x requires `.xodus-streaming.msixvc` to be a regular file and real directories.**
  `core_import.rs` opens `.xodus-streaming.msixvc` with `O_NOFOLLOW`, rejecting the symlink used on
  0.5.1, and `core_vc_runtime.rs` / `open_windows_package_path` walk subdirectories (such as
  `Engine/Extras/Redist/...`) with `O_DIRECTORY | O_NOFOLLOW`, which returns `ENOTDIR (os error 20)`
  if a folder like Cyberpunk's `engine/` is a directory symlink. Since 0.2.5, `import` mirrors all
  subdirectories as real `ext4` directories, symlinks only regular files inside them, preserves the
  root directory inode across `rebuild`, and copies `.xodus-streaming.msixvc` by default (pass
  `--symlink-container` on 0.5.1 to omit the copy).
- **Zero padding is enough.** The report this project started from worried that Forza Horizon 6 checks
  its own executable. It boots fine with a copy whose last data unit is zero-filled (512 bytes past
  the PE's end). `fetch-tails` can replace that one 4 KiB page with the genuine one from the CDN
  (HTTP range request, kept only if the hash tree confirms it) if a game ever turns out to care. It
  is opt-in and no game has needed it.
- **ntfs-3g is not the bottleneck here.** Cold sequential reads: 1.37–1.64 GB/s from 64 KiB to 16 MiB
  requests, about 8,700 non-sequential 64 KiB reads/s, small-file opens identical to ext4 (4,300
  files/s). The daemon is single-threaded and spends about 40–46 % of one core while streaming flat out.
- **Zorin blacklists the kernel `ntfs3` driver on purpose** (`zorin-os-default-settings`, Ubuntu
  #2062972: "seems to always fail"). Leave it that way; there is nothing to gain.
- Hogwarts Legacy's first launch sits on "Preparing Shaders…" for a few minutes and floods
  `~/.local/share/xodus-nexus/logs/<id>-latest.log` with vkd3d-proton lines (220 MB in 5 minutes).
  That is the game plus vkd3d-proton, not the import; the launcher truncates the file at each launch.
- Library entries that point straight at the NTFS `Content` folder (what adding an existing folder
  gives you) are unusable ("container is missing"). `register` repoints them at the import and keeps
  their artwork and add date, because an Install/Update click on such an entry would write into the
  Windows install.

## Not handled / caveats

- **Zero-copy DLC mounting requires Nexus Launcher 0.6.x.** `xodusimport.py` stages standalone
  `MainPackageDependency` DLCs (such as Cyberpunk 2077: Phantom Liberty) with read-only file bind
  mounts, and `xgameruntime` accepts the layout (`layout_destination 00000000`, `load_accepted`,
  `discover_accepted`). Nexus 0.5.1 (`0.2.16`) still copies the full DLC tree on mount and runs out
  of space on small Linux root partitions; use Nexus 0.6.x (`0.2.18+` with FUSE DLC projection) for
  zero-copy DLC mounts. DLCs that contain `keep_encrypted` images are not yet handled.
- **Call of Duty.** Its container lists 12 encrypted images and `xodus-cli run` needs every one of
  them complete. Three belong to the `sp26\` module, which is not downloaded on this install (3,043 of
  its 3,118 files are 0-byte), so `import` refuses the game. Those three images (221 MiB) would have to
  come from the CDN.
- **Saves are not shared with Windows.** The games run in their own Proton prefix under
  `~/.local/share/xodus-nexus/compatdata/<id>/` (or Nexus 0.6.x's profile); whatever the title syncs
  through the Xbox cloud comes back on its own.
- **After a Windows game update** the copied container and encrypted images are stale. `verify`
  checks the live Windows container to detect updates and `refresh` rebuilds the import.

## Upstream

Nexus Launcher's maintainer declined a request for exactly this feature (issue #593, November
2026), citing NTFS reliability. `research/upstream.md` has the details, what this project adds to
that discussion, and which smaller upstream contributions would still make sense.
