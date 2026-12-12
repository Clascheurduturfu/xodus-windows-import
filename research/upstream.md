# Upstream: where this could become a PR

State of 2026-12-12. The tool is published as
[`Clascheurduturfu/xodus-windows-import`](https://github.com/Clascheurduturfu/xodus-windows-import).
Nothing has been posted, forked or pushed to any Nexus repository.

## The three upstream repositories

Nexus is split in three, each in its own repository (`domsvoboda/nexus-launcher/CONTRIBUTING.md`):

| Repository | Language | Role | Issues | Outside PRs |
|---|---|---|---|---|
| `domsvoboda/nexus-launcher` | TypeScript / Electron | the desktop app | open | yes: 22 of the last 100 merged PRs |
| `domsvoboda/nexus-backend` | Rust, fork of `xodus-gaming/xodus` | accounts, licences, downloads, `xodus-cli run` | disabled | unknown |
| `domsvoboda/nexus-runtime` | Proton-based | the Wine runtime, incl. package registration | disabled | unknown |

Rules worth knowing for the launcher (from its `CONTRIBUTING.md` and PR template):

- feature and fix branches, PRs target **`develop`**, not `main`;
- MIT licence;
- "Do not publish internal work logs or debugging narratives in user guides";
- "Include redacted reproduction steps, versions and actual test results in bug reports and PRs";
- never commit credentials, game files, saves, prefixes or raw diagnostics.

## The maintainer has already said no to the headline feature

Issue **#593, "Import Existing XboxGames folder Games from an NTFS mounted partition"**
(2026-11-11, closed 2026-11-16). Another user hit the same wall: importing a `Content` folder
gives "The .xodus-streaming.msixvc container is missing; Xodus run may not work."
`domsvoboda` closed it:

> My main concern with supporting shared NTFS game libraries is reliability on Linux. Depending on
> the driver and mount configuration, NTFS can introduce permission and filesystem compatibility
> issues. These could lead to game failures that are difficult to distinguish from launcher bugs
> and troubleshoot. For reliability, I recommend keeping the Linux game library on a native Linux
> filesystem.

So a PR that adds "import from a Windows NTFS install" to the launcher would be arguing against a
decision made four weeks ago. It could still be worth asking, but as a question first, not as a
surprise PR.

The topic is not frozen, though. Merged in the backend in the weeks after that issue was closed:
#34 "Preserve empty NTFS files in streaming installs" (2026-12-05) and #24 "Pin DLC projection
directories until cleanup" (2026-12-01, refers to launcher issue #657). The second says the backend
already builds short-lived *view* directories for DLC content. That is the same idea as this
project's import directory, and it is where DLC support for imports should start.

## What this project adds to that discussion

1. It works: four titles, including two of the ones people name (Forza Horizon 6, Hogwarts Legacy),
   reach their title screen from a Windows install, with screenshots.
2. The reliability concern can be contained. Only the bulk assets are reached through NTFS. The
   container link, the manifests and the encrypted images live on the native Linux filesystem, in a
   directory the launcher owns, so `xodus-cli run` and the runtime see a normal install.
3. On ntfs-3g the disk is not the limit: 1.4–1.6 GB/s cold, small-file opens equal to ext4.
4. Three precise causes for "does not work", each with a fix: unpadded encrypted images, the
   container's different name, and the runtime's `appxmanifest.xml` comparison.

## Options, in the order I would take them

**A. Publish the tool as your own repository.** No permission needed, works today, and gives the
issue discussion something to link to. This is the only step with nothing to lose. Done.

**B. Comment on #593** (closed issues still take comments) or open a short new issue that references
it: evidence, the two or three facts a maintainer needs, a link to A, and one question: would an
opt-in path, labelled unsupported, be acceptable? A draft is below. Cheap, and it is the answer to
"how do we make a PR about this" that respects the maintainer's earlier decision.

**C. Backend PR, `domsvoboda/nexus-backend`: let `xodus-cli run` accept unpadded encrypted images.**
Today `run` fails with "incomplete local file" when an encrypted image is shorter than
`ceil(length / 4096) * 4096`. Windows stores exactly that. Reading the file and zero-filling the rest
of the last data unit, in the memory file that `run` builds anyway, is a small change. It has
nothing to do with NTFS, it removes one copy step from any import, and it is easy to test. Needs a
look at their contributing rules first (issues are disabled on that repository).

**D. Runtime PR, `domsvoboda/nexus-runtime`: registration accepts Windows' `appxmanifest.xml`.**
This is the bug that actually blocks a launch (`0x8007000D`). Requires reading their source first to
see whether the comparison is deliberate.

**E. Launcher PR: "Import Game" recognises the Windows layout.** The real feature. Only after B
comes back positive; otherwise it will be closed like #593.

## Mechanics

`gh` is logged in as `Clascheurduturfu` on the machine this was written on. For any upstream PR:

```sh
gh repo fork domsvoboda/nexus-backend --clone
cd nexus-backend && git checkout -b run/accept-unpadded-encrypted-images
# change, test
git commit -m "run: accept encrypted images that Windows left unpadded"
git push -u origin run/accept-unpadded-encrypted-images
gh pr create --repo domsvoboda/nexus-backend --base develop --fill
```

`develop` is the base in both repositories (the launcher's CONTRIBUTING says so; the backend has the
same two branches). Expect to describe the change in the launcher PR template's three parts:
change / checkpoint, evidence, known limitations.

Option A is done. Its repository lives on the ext4 side, not on the Windows disk: git on ntfs-3g is
slow and cannot store file modes.

## Draft: comment on #593

> Reopening this as a data point rather than a request. I got a Windows Xbox-app install
> (`.GAMES\<Game>`) to run through Nexus Launcher without copying the game, and it took less than the
> error message suggests. Four titles reach their title screen: Forza Horizon 6, Hogwarts Legacy,
> Cyberpunk 2077, Palworld. Tool and evidence: `<link>`.
>
> What the Windows layout needed:
>
> 1. The `<GUID>` file next to `Content` *is* the container: it is a byte-identical prefix of
>    `.xodus-streaming.msixvc`. Linking it under that name is enough.
> 2. Windows stores "keep encrypted" images at logical size; `xodus-cli run` wants them padded to
>    whole 4 KiB units and reports "incomplete local file". The ciphertext itself is identical, page
>    for page, to what the container's hash tree describes.
> 3. The Nexus runtime compares the on-disk `appxmanifest.xml` with the container's copy and fails
>    with `0x8007000D` otherwise. Windows rewrites its deployed copy (`GameLaunchHelper.exe`,
>    VCLibs version, `appLicensing`), so the container's copy has to be used.
>
> On the reliability concern: the import keeps everything the launcher and runtime read (container
> link, manifests, a few encrypted images) inside a normal library directory on the native
> filesystem, and only the bulk assets are reached through NTFS, read-only. On ntfs-3g I measured
> 1.4–1.6 GB/s cold and small-file opens equal to ext4.
>
> I understand not wanting to support shared NTFS libraries. Would an opt-in path that is clearly
> labelled as unsupported be acceptable, or would you rather keep this outside the launcher?

## Draft: PR description for option C

> **Change:** `xodus-cli run` accepts an encrypted image whose size is the logical file size instead
> of the padded `stored_length`. The missing bytes of the last data unit are zero-filled in the
> memory file. `run` currently refuses such a file with "incomplete local file".
>
> **Why:** the Windows Xbox app stores encrypted images unpadded. With this change a Windows install
> needs no padded copies before `run` can launch it. Nothing changes for Nexus installs, whose files
> are already padded.
>
> **Evidence:** `cargo test -p xodus-cli`; launched `<title>` from an install whose encrypted images
> were truncated to their logical size: "created a temporary launch view with N decrypted
> executables", `Nexus package registration hr=00000000`.
>
> **Known limitations:** a file shorter than the logical size is still refused. The last 4 KiB page
> decrypts to noise past the end of the PE; no tested title reads it.
