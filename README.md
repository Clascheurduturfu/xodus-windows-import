# xodus-windows-import

Play a game that the **Xbox app for Windows** already downloaded (`<disk>\.GAMES\<Game>`) through
**Nexus Launcher / `xodus-cli run`** on Linux. No re-download, nothing written to the Windows disk,
and these tools never touch a content key: `xodus-cli` still does the decrypting, at launch, under
your licence.

| File | What it is |
|---|---|
| `xodusimport.py` 0.1.3 | scans `.GAMES`, builds a Nexus-compatible view of an install, verifies / refreshes / removes it, registers it in the launcher library |
| `xvdinfo.py` 0.1.0 | parses XVD / MSIXVC containers and hash-checks local files against the container's hash tree (no key, no network) |
| `harden.sh` 0.1.0 | one fstab entry so the Windows disk is mounted read-only at every boot (needs sudo) |
| `research/notes.md` | the technical record: container format, what `run` and the runtime require, experiment log |
| `research/upstream.md` | the three upstream repositories, what was already declined, and how a PR could look |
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
**759 MiB** of real data in total:

```
~/Games/Xodus Nexus/<Game>/
  .xodus-streaming.msixvc -> …/.GAMES/<Game>/<GUID>      symlink, so it follows Windows updates
  appxmanifest.xml, MicrosoftGame.config, …               real files, taken from the container's package table
  Phoenix/Binaries/WinGDK/HogwartsLegacy.exe              real copy of the ciphertext, zero-padded
  Engine/, Phoenix/Content/, …                            symlinks into the NTFS tree
  .xodus-import.json                                      what was copied (used by verify / refresh / remove)
```

## Usage

```sh
python3 -I xodusimport.py mount                     # read-only mount through udisks (asks for the session password)
python3 -I xodusimport.py scan                      # which Windows installs can be imported, and why one cannot
python3 -I xodusimport.py import '/media/barnabe/DISK/.GAMES/Hogwarts Legacy'
python3 -I xodusimport.py verify  ~/Games/Xodus\ Nexus/Hogwarts-Legacy
python3 -I xodusimport.py register ~/Games/Xodus\ Nexus/Hogwarts-Legacy    # launcher must be closed; --dry-run available
~/.config/xodus-nexus/shortcuts/launch-game <id>    # or just press Play in the launcher
python3 -I xodusimport.py refresh ~/Games/Xodus\ Nexus/Hogwarts-Legacy      # after Windows updated the game
python3 -I xodusimport.py unregister … && python3 -I xodusimport.py remove …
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

## Results (2026-12-12)

Nexus Launcher 0.5.1, backend `xodus-nexus-backend-0.2.16`, Zorin OS, kernel 7.0, AMD GPU (radv),
Windows volume mounted read-only through ntfs-3g. All four reach their title screen under the user's
Xbox profile, register with `hr=00000000` and exit with code 0.

| Game | Encrypted images (real copies) | Zero-byte placeholders | Boot to title screen |
|---|---|---|---|
| Hogwarts Legacy 1.0.26.0 (74 GiB) | `HogwartsLegacy.exe` 327 MB + `CrashReportClient.exe` 19.6 MB | 36 | yes, after ~2.5 min of "Preparing Shaders" |
| Cyberpunk 2077 2.5.3.0 (67 GiB) | `cpLauncher.exe` 85 MB | 6 | yes, ~1 min |
| Forza Horizon 6 3.498.592.0 (150 GiB) | `forzahorizon6.exe` 184 MB | 1,079 | yes, ~1 min |
| Palworld 1.10.2999.0 (31 GiB) | `Palworld-WinGDK-Shipping.exe` 154 MB + `CrashReportClient.exe` 22.9 MB | 0 | yes, ~1.5 min |

Tested up to the title screen only. Starting a save game was not part of the test.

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
- **Windows installs are language-trimmed.** Other-language files exist as 0-byte placeholders
  (Forza: 1,079). The games start anyway; those languages are simply not on disk.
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

## Not handled

- **DLC that ships in its own container** (Cyberpunk 2077: Phantom Liberty has a sibling folder and
  a second container with no encrypted images). The base game runs without it.
- **Call of Duty.** Its container lists 12 encrypted images and `xodus-cli run` needs every one of
  them complete. Three belong to the `sp26\` module, which is not downloaded on this install (3,043 of
  its 3,118 files are 0-byte), so `import` refuses the game. Those three images (221 MiB) would have to
  come from the CDN.
- **Saves are not shared with Windows.** The games run in their own Proton prefix under
  `~/.local/share/xodus-nexus/compatdata/<id>/`; whatever the title syncs through the Xbox cloud comes
  back on its own.
- **After a Windows game update** the encrypted copies are stale. The launcher then fails loudly
  ("not a PE file"); `verify` says so and `refresh` rebuilds the import.

## Upstream

Nexus Launcher's maintainer declined a request for exactly this feature (issue #593, November
2026), citing NTFS reliability. `research/upstream.md` has the details, what this project adds to
that discussion, and which smaller upstream contributions would still make sense.
