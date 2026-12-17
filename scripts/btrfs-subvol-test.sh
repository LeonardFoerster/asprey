#!/usr/bin/env bash
# Inode rules across btrfs subvolumes, on a throwaway image. Builds as you,
# then asks sudo to mount the image and attach the probes. Needs BPF LSM.
# Not part of check.sh.
#   ./scripts/btrfs-subvol-test.sh
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

if [[ "$(id -u)" -eq 0 ]]; then
  echo "run without sudo; the script asks for it after the build" >&2
  exit 2
fi

bin=$(cargo test -p asprey --no-run --message-format=json |
  python3 -I -c '
import json, sys
for line in sys.stdin:
    item = json.loads(line)
    if item.get("executable") and item.get("profile", {}).get("test"):
        print(item["executable"])
')

sudo bash -s -- "$bin" <<'ROOT'
set -euo pipefail
work=$(mktemp -d /var/tmp/asprey-btrfs.XXXXXX)
trap 'umount "$work/mnt" 2>/dev/null || true; rm -rf --one-file-system "$work"' EXIT
truncate -s 256M "$work/image"
mkfs.btrfs -q "$work/image"
mkdir "$work/mnt"
mount -o loop "$work/image" "$work/mnt"
for sub in a b; do
  btrfs subvolume create "$work/mnt/$sub" >/dev/null
  # The first file of a new subvolume: the same inode number in both.
  : >"$work/mnt/$sub/file"
done
sync
ASPREY_PINNED=$work/mnt/a/file ASPREY_OTHER=$work/mnt/b/file \
  "$1" --ignored --exact load::btrfs_tests::a_pin_does_not_reach_into_another_subvolume
ROOT
