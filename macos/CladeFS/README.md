# CladeFS for macOS (Standalone FSKit + Hardened AOT `wasm2c` Unkernel)

Standalone macOS `.app` bundling an FSKit `UnaryFileSystemExtension` (`CladeFSExtension.appex`)
that mounts Linux disk images (`ext4`, `xfs`) and `cladefs` `Kind::Disk` cells via `unkernel`
(AOT-compiled with WABT’s `wasm2c`) and `cladefs-lisafsd` (PID 1) with zero V8 and zero Node.js.

## Architecture

- **`crates/unkernel_host` (`w2c`) & `crates/cladefs_fskit`**: Rust engine + C FFI (`libcladefs_fskit.dylib`)
  - For local `ext4` and `xfs` disk images, spawns one hardened AOT `wasm2c` helper process per
    mount (`unkernel-fs-hardened --blk-fd FD[:ro] --vsock-fd FD --initrd /dev/fd/N [--sandbox]`)
    providing two-layer defense-in-depth (Wasm64 bounds + hardened Linux 7.3.8 kernel inside an
    OS-sandboxed process), zero JIT / `MAP_JIT`, ~25–30 ms cold boots with zero V8/Node.js, and
    clean GPL-2.0 process separation from BSD-3-Clause `libcladefs_fskit.dylib`.
  - Synthesizes a minimal PID-1 `newc` CPIO initramfs containing `cladefs-lisafsd --init-dev /dev/wda`,
    passed over an unlinked anonymous FD (`/dev/fd/N`), and cleanly unmounts via
    `MID_INTERNAL_SHUTDOWN`.
  - Translates Linux wire flags/errnos and maps macOS xattrs into Linux's `user.*` namespace.
- **`macos/CladeFS`**: SwiftUI host app + FSKit `.appex`
  - Bundles `unkernel-fs-hardened` plus static aarch64
    `cladefs-lisafsd` inside `CladeFSExtension.appex/Contents/Resources/`.
  - Declares `FSShortName = cladefs`, `FSSupportsPathURLs`, and `FSSupportsGenericURLs` (`cladefs://`).

## Building

```bash
./macos/CladeFS/scripts/build-app.sh
# Or build a Developer ID signed + Apple notarized DMG/zip distribution:
./macos/CladeFS/scripts/release-macos.py --team D9G32AG3E5 --notary-profile pablo-notary
# Or point at a prebuilt unkernel-fs-hardened binary:
UNKERNEL_W2C_BIN=/path/to/unkernel-fs-hardened ./macos/CladeFS/scripts/build-app.sh
```

> **Signing** requires the FSKit Mounter capability for the host app
> (`com.semistrict.cladefs`) and the FSKit Module capability for the extension
> (`com.semistrict.cladefs.filesystem`). If `xcodebuild` reports “No Accounts” or
> selects the wildcard profile, open `macos/CladeFS/CladeFS.xcodeproj` in Xcode,
> select the CladeFS scheme and My Mac, and choose **Product → Build** (⌘B).
> Xcode can provision the app using an existing team account even when the
> command line cannot see it. Then rerun the build script.

## Usage

1. Launch `macos/CladeFS/build/CladeFS.app` (or copy it to `/Applications` and launch once).
2. Enable **Linux File Systems** in **System Settings → General → Login Items & Extensions → File System Extensions**.
3. Choose **Mount Linux Disk Image…** from the menu bar or mount directly from Terminal.
   Local images work without an object store or a running service.

   ```bash
   mkdir -p /tmp/mnt

   # Raw Linux disk image (ext4 / xfs / erofs / vfat / exfat / squashfs) — no hdiutil needed:
   mount -F -t cladefs /path/to/disk.ext4 /tmp/mnt

   # Immutable bucket-backed hotbed cell version (read-only):
   mount -F -t cladefs -o ro,cell=0/<base32_cell_id>/<version> ~/.hotbed/machined/cladefs /tmp/mnt
   # (or prefix raw decimal tenant/cell IDs with `dec:`, e.g. `cell=0/dec:309055293751347/<version>`)

   # Clean unmount:
   umount /tmp/mnt
   ```

## Creating local images

On macOS 27 or later, choose **New Disk Image…** (⌘N), select a format and size, then
choose **Create…** and save to a new filename. Images are sparse raw files with
no partition table. The maximum is 1 TiB. No object store is required.

| Format | Minimum | Formatter |
| --- | ---: | --- |
| ext4 | 64 MiB | Linux `mke2fs` |
| XFS | 300 MiB | Linux `mkfs.xfs` |
| FAT32 | 64 MiB | macOS `newfs_msdos` |
| exFAT | 64 MiB | Linux `mkfs.exfat` |
| NTFS | 64 MiB | Linux `mkntfs` and `ntfs-3g` |

The Mac downloads each Linux tool and its ARM64 dependencies on first use.
Ordinary kernel mounts work offline without any downloads. Local NTFS images
use NTFS-3G through FUSE inside the guest. The driver runs until unmount.
Creating an NTFS image fetches both the formatter and the driver. The app only
runs formatters on new temporary images. It mounts each Linux-formatted image
and waits for clean shutdown before publishing the file.

The app and extension share verified packages in the app group's
`Library/Caches/GuestTools` directory. Cached packages work offline until the
cache is cleared. A damaged package fails verification and is removed. Retry
online to fetch it again. If Alpine retires a pinned package, first use requires
an updated catalog. The app never substitutes a different package version.

With a running service, **New Cell…** (⇧⌘N) creates a cloud-backed XFS cell.

### Updating and testing the guest tools

Run `python3 macos/CladeFS/scripts/guest-tools.py` on a release machine with
Docker. It resolves dependencies inside a pinned Alpine image, verifies the
signed packages with apk, and records URLs, sizes, SHA-256 hashes and the exact
file ranges for each tool in `GuestCatalog.swift`. Review and commit that file
with the generator changes. The Mac app signature covers the catalog. Only
the listed executables, libraries and configuration files enter the initramfs.
The guest has no package manager or network dependency.

Run `macos/CladeFS/scripts/test-setup.sh --packages` for download, offline and
corruption checks. Use `--images` to also create every offered format, write a
file, unmount, reopen read-only and verify the saved bytes and write refusal.
These tests use an isolated package cache and require network access on first
use. They also check that an existing destination stays intact.

After installing the build and enabling its extension on macOS 27 or later,
add `--live` to test the same FSClient call used by the menu. It writes a file
on a temporary NTFS volume, unmounts it, remounts it read-only, checks the
contents and verifies that opening the file for writing returns `EROFS`.
The test host leaves its own extension unembedded so macOS uses the installed
copy.

## Optional object storage

**Settings…** offers one button per provider on an unconfigured Mac. Each click creates
a private bucket in the active CLI account and can incur storage charges. Sign in first.

- **Google Cloud Storage** uses the active `gcloud` project, the US multi-region, and
  application default credentials (`gcloud auth application-default login`).
- **Amazon S3** uses the AWS CLI region and copies the active profile’s persistent
  access keys to the private service configuration. Temporary session credentials
  are refused before creating a bucket.
- **Cloudflare R2** uses `cf auth login`, automatic placement, and an account token
  scoped to read and write objects in the new bucket. The account needs R2 and
  permission to create tokens. Set `CLOUDFLARE_ACCOUNT_ID` in the app environment
  if the CLI can access multiple accounts.

The app generates a master key, formats the bucket, imports the configuration and
starts CladeFS. Back up `~/.cladefs/secrets` securely. Losing the key loses access to
the data. **Resume Setup** reuses the recorded bucket after a formatting failure.
**Connect Existing Bucket…** accepts a formatted bucket or a configuration folder.
Existing installations start the service automatically when a bucket is configured.

After staging the app, run `macos/CladeFS/scripts/test-setup.sh` to check the local
menu and all three setups with fake CLIs and temporary file buckets.

## Checking menu bar windows across Spaces

Repeat this check for **Settings…**, **Mount Image or Cell…** and, with the service running,
**New Cell…**. Leave the forms unsaved.

1. Open the window from the status menu on a desktop. Enter a recognizable value in a text field.
2. Take another app full screen. Reveal the menu bar and choose the same CladeFS command.
3. After the Space transition settles, check that the same form is in front, the value remains,
   and the full-screen app is still visible behind it. Checking only the window title misses
   a window left on a different desktop.
4. Click the other app to check that the form can go behind it. Reopen the form from the menu,
   close it with the red close button, then reopen it again and check that the draft is gone.

## Linux Filesystems: Mounting vs. Embedded Seed + Online Kernel Resize

`unkernel.wasm` (`v0.3.0-261211-8c60aa6`) compiles in writable `xfs`, `ext4`, `vfat`, and `exfat`
plus read-only `erofs`, `squashfs`, and `iso9660`. For creating new Linux cells on macOS without
bundling `mkfs.*` tools, `crates/cladefs_fskit` writes a tiny RLE-encoded seed image, stamps a
fresh RFC 4122 v4 UUID + checksum, and boots `unkernel` once with `cladefs-lisafsd --grow` to
expand it online via the Linux kernel's resize ioctl:

| Filesystem | In `unkernel.wasm` | Mount RW/RO | Online Kernel Grow Ioctl | Embedded Seed + Grow Status |
|---|---|---|---|---|
| **XFS v5** | Yes | RW / RO | `XFS_IOC_FSGROWFSDATA` (`0x4010586e`) | **Implemented** (`xfs_seed.bin`, 11,204 B for 300 MiB min; `META_UUID` + 4 AG SB + log header UUID stamp) |
| **ext4** | Yes | RW / RO | `EXT4_IOC_RESIZE_FS` (`0x40086610`) | **Implemented** (`ext4_seed.bin`, 8,036 B for 32 MiB min; `meta_bg,^resize_inode,metadata_csum_seed` + primary SB raw CRC32C) |
| **btrfs** | No (`CONFIG_BTRFS_FS` off) | — | `BTRFS_IOC_RESIZE` (`0x50009403`, `"max"`) | **`--grow` wired** in `cladefs-lisafsd`; seed trick works via `BTRFS_FEATURE_INCOMPAT_METADATA_UUID` once enabled in `unkernel.wasm` |
| **vfat / exfat** | Yes | RW / RO | None in Linux kernel | Mounts existing images RW; no POSIX perms/symlinks/hardlinks/xattrs/journal, so unsuitable for CladeFS Linux cells (trivial ~150-line pure-Rust formatter if ever needed for removable media) |
| **f2fs** | No | — | None (offline `resize.f2fs` only) | Cannot use template + online kernel resize |
| **nilfs2 / bcachefs** | No | — | `NILFS_IOCTL_RESIZE` / `BCH_IOCTL_DISK_RESIZE` | Kernel ioctls exist, but filesystems are not compiled into `unkernel.wasm` |
| **erofs / squashfs / iso9660** | Yes | RO only | None (immutable by design) | Supported for read-only image mounts |
