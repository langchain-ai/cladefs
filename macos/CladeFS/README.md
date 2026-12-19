# CladeFS for macOS (Standalone FSKit + Hardened AOT `wasm2c` Unkernel)

Standalone macOS `.app` bundling an FSKit `UnaryFileSystemExtension` (`CladeFSExtension.appex`)
that mounts XFS, on local disk images and on `cladefs` `Kind::Disk` cells, in a fused guest: the
`unkernel` kernel with the guest's LISAFS server (`cladefs-guest lisafsd`, wasm64) linked into it,
AOT-compiled with WABT’s `wasm2c` into one executable, `unkernel-fs-hardened`. Zero V8, zero
Node.js, and no guest binary, initramfs or Arm code. CladeFS supports XFS only.

## Architecture

- **`crates/unkernel_host` (`w2c`) & `crates/cladefs_fskit`**: Rust engine + C FFI (`libcladefs_fskit.dylib`)
  - For local XFS disk images, spawns one hardened AOT `wasm2c` helper process per mount
    (`unkernel-fs-hardened --mem M --cpus N --blk-fd FD[:ro] --vsock-fd FD --sandbox --cmdline
    '… -- lisafsd --init-dev /dev/wda --root /mnt/cell --vsock 5641'`) providing two-layer
    defense-in-depth (Wasm64 bounds + hardened Linux 7.3.8 kernel inside an OS-sandboxed process),
    zero JIT / `MAP_JIT`, and clean GPL-2.0 process separation from BSD-3-Clause
    `libcladefs_fskit.dylib`. The kernel command line after `--` is the guest program's: its
    subcommand, then its arguments. It unmounts cleanly via `MID_INTERNAL_SHUTDOWN`.
  - Refuses a device holding no XFS superblock by name, before any guest boots.
  - Makes every new XFS, a local image's or a cell's, from an embedded XFS seed grown in the guest
    (`xfs_seed::make_xfs`, `lisafsd --grow`), never `mkfs`.
  - Translates Linux wire flags/errnos and maps macOS xattrs into Linux's `user.*` namespace.
- **`macos/CladeFS`**: SwiftUI host app + FSKit `.appex`
  - Bundles the fused guest `unkernel-fs-hardened` (code-signed on copy) inside
    `CladeFSExtension.appex/Contents/Resources/`.
  - Declares `FSShortName = cladefs`, `FSSupportsPathURLs`, and `FSSupportsGenericURLs` (`cladefs://`).

## Building

```bash
./macos/CladeFS/scripts/build-app.sh
# Or build a Developer ID signed + Apple notarized DMG/zip distribution:
./macos/CladeFS/scripts/release-macos.py --team D9G32AG3E5 --notary-profile pablo-notary
# build-app.sh does not build the fused guest: stage a macOS unkernel-fs-hardened in
# macos/CladeFS/staged/, or point at one:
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

   # Raw XFS disk image — no hdiutil needed:
   mount -F -t cladefs /path/to/disk.img /tmp/mnt

   # Immutable bucket-backed hotbed cell version (read-only):
   mount -F -t cladefs -o ro,cell=0/<base32_cell_id>/<version> ~/.hotbed/machined/cladefs /tmp/mnt
   # (or prefix raw decimal tenant/cell IDs with `dec:`, e.g. `cell=0/dec:309055293751347/<version>`)

   # Clean unmount:
   umount /tmp/mnt
   ```

## Creating local images

On macOS 27 or later, choose **New Disk Image…** (⌘N), choose a size, then choose **Create…**
and save to a new filename. Images are sparse raw files with no partition table, each holding a
new XFS: the embedded XFS seed (300 MiB), grown in the guest to fill the image. The size runs
from 300 MiB to 64 GiB, the most the seed's allocation groups are grown to. No `mkfs`, no
download and no object store is required. The app publishes the file only after the guest has
unmounted the grown XFS cleanly.

With a running service, **New Cell…** (⇧⌘N) creates a cloud-backed XFS cell the same way.

### Testing images

Run `macos/CladeFS/scripts/test-setup.sh --images` to create XFS images at the seed's size and
grown past it, write a file, unmount, reopen read-only and verify the saved bytes and write
refusal. It also checks the sizes refused and that an existing destination stays intact.

After installing the build and enabling its extension on macOS 27 or later,
add `--live` to test the same FSClient call used by the menu. It writes a file
on a temporary XFS volume, unmounts it, remounts it read-only, checks the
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

## XFS only: embedded seed + online grow

CladeFS mounts and makes XFS alone (the user's decision). To make a new XFS without `mkfs`,
`crates/cladefs_fskit` writes a tiny RLE-encoded XFS v5 seed (`xfs_seed.bin`, 11,204 B for the
300 MiB minimum), stamps a fresh RFC 4122 v4 UUID into its 4 allocation-group superblocks and its
log header (`META_UUID`) with their CRC32Cs, and, on a larger device, boots the fused guest once
with `lisafsd --init-dev /dev/wda --grow`, whose `XFS_IOC_FSGROWFSDATA` grows it to fill the
device.
