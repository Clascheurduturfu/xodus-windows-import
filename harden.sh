#!/bin/sh
# harden.sh (xodus-windows-import) - mount the Windows disk read-only at every boot.
#
# The imports in ~/Games/Xodus Nexus/ are symlinks into the Windows disk. After a reboot nothing
# mounts that disk: the launcher marks every imported game as not ready, and clicking the disk in
# Files brings it back read-write. With Windows Fast Startup that is the one unsafe setup, and the
# launcher's Update / Verify / Uninstall buttons could then write into the Windows install.
#
# This adds one entry to /etc/fstab so that systemd mounts the disk read-only at boot, always at the
# same path. udisks (and so Files) follow that entry afterwards, so mounting by hand cannot bring it
# back read-write either. `nofail` means a boot never waits on this disk.
#
#   sudo sh harden.sh            apply (backs up /etc/fstab first)
#   sh harden.sh --dry-run       print the entry, change nothing
#   sudo sh harden.sh --remove   undo
#
# Takes effect at the next boot. To switch a running system over without rebooting, once no game is
# running:   udisksctl unmount -b /dev/nvme0n1p3 && udisksctl mount -b /dev/nvme0n1p3
set -eu

VERSION=0.1.1
UUID=027ADB677ADB564F            # /dev/nvme0n1p3, NTFS, label DISK
MOUNTPOINT=/media/barnabe/DISK   # what the imports' symlinks point at
FSTYPE=ntfs-3g                   # Zorin blacklists the kernel ntfs3 driver, and it is not needed
OPTIONS="ro,nofail,nodev,nosuid,uid=1000,gid=1000,umask=022,windows_names,x-systemd.device-timeout=10s,x-gvfs-show"
MARK="# xodus-windows-import: Windows disk, read-only at boot (harden.sh)"
FSTAB=${FSTAB:-/etc/fstab}

present() { grep -qF "$MARK" "$FSTAB" 2>/dev/null; }
need_root() { [ "$(id -u)" -eq 0 ] || { echo "harden.sh: run this with sudo" >&2; exit 1; }; }
show_entry() { grep -F -A1 "$MARK" "$FSTAB"; }

case "${1:-}" in
    --dry-run)
        entry_line=$(printf 'UUID=%s\t%s\t%s\t%s\t0\t0' "$UUID" "$MOUNTPOINT" "$FSTYPE" "$OPTIONS")
        if present; then
            if grep -qF "$entry_line" "$FSTAB" 2>/dev/null; then
                echo "$FSTAB already has the current entry:"
                show_entry
            else
                echo "would update entry in $FSTAB to:"
                printf '%s\n%s\n' "$MARK" "$entry_line"
            fi
            exit 0
        fi
        echo "would append to $FSTAB:"
        printf '\n%s\n%s\n' "$MARK" "$entry_line"
        exit 0
        ;;
    --remove)
        need_root
        if ! present; then echo "$FSTAB has no entry from this script"; exit 0; fi
        backup="$FSTAB.bak-xodus-$(date +%Y%m%d-%H%M%S)"
        cp -p "$FSTAB" "$backup"
        tmp="$FSTAB.xodus-tmp"
        # Drop our comment line and the entry right below it, then the blank line this script added.
        awk -v mark="$MARK" -v entry="UUID=$UUID" '
            $0 == mark { skip = 1; next }
            skip && index($0, entry) == 1 { skip = 0; next }
            { skip = 0; lines[++n] = $0 }
            END { while (n > 0 && lines[n] ~ /^[[:space:]]*$/) n--; for (i = 1; i <= n; i++) print lines[i] }' "$FSTAB" > "$tmp"
        cat "$tmp" > "$FSTAB"  # rewrite in place: keeps the file's owner and mode
        rm -f "$tmp"
        systemctl daemon-reload 2>/dev/null || true
        echo "removed the entry (previous fstab kept as $backup); from the next boot the disk is mounted only by hand"
        exit 0
        ;;
    "") ;;
    *) echo "usage: harden.sh [--dry-run | --remove]" >&2; exit 2 ;;
esac

need_root
entry_line=$(printf 'UUID=%s\t%s\t%s\t%s\t0\t0' "$UUID" "$MOUNTPOINT" "$FSTYPE" "$OPTIONS")
if present; then
    if grep -qF "$entry_line" "$FSTAB" 2>/dev/null; then
        echo "$FSTAB already has the current entry:"
        show_entry
        exit 0
    fi
    # Replace older harden.sh entry in place (e.g. adding umask=022).
    backup="$FSTAB.bak-xodus-$(date +%Y%m%d-%H%M%S)"
    cp -p "$FSTAB" "$backup"
    tmp="$FSTAB.xodus-tmp"
    awk -v mark="$MARK" -v prefix="UUID=$UUID" -v repl="$entry_line" '
        $0 == mark { print; repl_next = 1; next }
        repl_next && index($0, prefix) == 1 { print repl; repl_next = 0; next }
        { repl_next = 0; print }' "$FSTAB" > "$tmp"
    cat "$tmp" > "$FSTAB"
    rm -f "$tmp"
else
    device=$(blkid -U "$UUID") || device=""
    [ -n "$device" ] || { echo "harden.sh: no disk has UUID $UUID; is the Windows disk connected?" >&2; exit 1; }
    backup="$FSTAB.bak-xodus-$(date +%Y%m%d-%H%M%S)"
    cp -p "$FSTAB" "$backup"
    printf '\n%s\n%s\n' "$MARK" "$entry_line" >> "$FSTAB"
fi
device=$(blkid -U "$UUID") || device="/dev/nvme0n1p3"

restore() {
    cat "$backup" > "$FSTAB"
    echo "harden.sh: $FSTAB did not pass the check below, so it was put back as it was ($backup)" >&2
    exit 1
}
report=$(mktemp)
# findmnt --verify parses the whole file and resolves every UUID; only a problem with the new entry counts.
if ! findmnt --verify --verbose --tab-file "$FSTAB" > "$report" 2>&1 && grep -q -e "$UUID" -e "$MOUNTPOINT" "$report"; then
    cat "$report" >&2
    rm -f "$report"
    restore
fi
rm -f "$report"
systemctl daemon-reload 2>/dev/null || true  # the next boot re-reads fstab regardless

echo "Added to $FSTAB (backup: $backup):"
show_entry
echo
echo "From the next boot on, $device is mounted read-only at $MOUNTPOINT before anything else starts."
echo "To switch this running system over without rebooting, once no game is running:"
echo "  udisksctl unmount -b $device && udisksctl mount -b $device"
