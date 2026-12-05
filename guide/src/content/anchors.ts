// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// Every place the guide's content versions into the code: a file and an exact snippet of it,
// unique in that file (tools/check.ts fails the build otherwise). Content names anchors by id,
// never by line: lines drift with every edit, a snippet only when its code changes.

export interface Anchor {
  path: string;
  snippet: string;
  /** What the reader finds there, in a line. */
  note: string;
}

export const anchors = {
  block_device: { path: "crates/block_device/src/block_device.rs", snippet: "pub struct BlockDevice {", note: "The host-side extent-backed block device (Kind::Disk) serving XFS guests." },
  vext_disk_add: { path: "guest/linux/drivers/virtio_extent/disk.c", snippet: "struct vext_disk *vext_disk_add(struct virtio_extent *vext, struct device *dev)", note: "Probes the guest's /dev/vext0 DAX block device (VIRTIO_EXTENT_F_DISK)." },
  vext_disk_submit_bio: { path: "guest/linux/drivers/virtio_extent/disk.c", snippet: "static void vext_disk_submit_bio(struct bio *bio)", note: "Serves guest block I/O (XFS metadata and data) directly over the DAX window." },
  vext_disk_flush: { path: "guest/linux/drivers/virtio_extent/disk.c", snippet: "static int vext_disk_flush(struct vext_disk *vd)", note: "Drains dirty page runs and issues COMMIT on the extent device." },
  vext_disk_mark_dirty: { path: "guest/linux/drivers/virtio_extent/disk.c", snippet: "void vext_disk_mark_dirty(struct vext_disk *vd, u64 offset, u64 len)", note: "Records written pages in the guest disk driver's dirty bitmap before flush." },
  device_trait: { path: "crates/storage_device/src/lib.rs", snippet: "pub trait Device: DeviceSend + DeviceSync", note: "Fuchsia's Device trait, which cladefs extended with extents." },
  extent_id: { path: "crates/storage_device/src/extent.rs", snippet: "pub struct ExtentId {", note: "cladefs's own: an extent is named by (cell, sequence)." },
  virtio_submit: { path: "guest/linux/drivers/virtio_extent/driver.c", snippet: "int virtio_extent_submit(struct virtio_extent *vext, struct vext_request *req)", note: "Onto a virtqueue, one per CPU." },
  vmm_handle: { path: "crates/virtio_extent/src/device.rs", snippet: "pub struct Device {", note: "The device serving guest requests through the daemon: virtio_extent, which every VMM hosting the device shares." },
  vmm_window: { path: "crates/virtio_extent/src/window.rs", snippet: "pub(crate) struct WindowMemory", note: "The DAX window in the VM process: guest physical addresses and the host memory KVM maps there." },
  cell_client: { path: "crates/cladefs_wire/src/client.rs", snippet: "pub struct CellClient", note: "The VM process's handle on its cell, which the extent daemon serves." },
  daemon_commit: { path: "crates/cladefs_wire/src/client.rs", snippet: "pub fn commit(&self, root: Option<&[u8]>) -> Result<()>", note: "COMMIT with COMMIT_UPLOADED, over the daemon socket." },
  server_serve: { path: "crates/cladefsd/src/server.rs", snippet: "fn serve(&self, request: &Request<'_>, answer: Answer)", note: "cladefsd serving one request of a VM process." },
  flush_behind: { path: "crates/cladefsd/src/server.rs", snippet: "async fn flush_behind(", note: "Every 50 ms: the commits ordered so far made local." },
  server_fault: { path: "crates/cladefsd/src/server.rs", snippet: "async fn fault(self: Arc<Self>, fault: Fault, answer: Answer)", note: "A guest fault on the window, which userfaultfd reported, resolved by the daemon." },
  open_cell: { path: "crates/cladefs_core/src/open_cell.rs", snippet: "pub struct OpenCell", note: "A cell, open, as a VM's extent store device serves it." },
  es_write: { path: "crates/cladefs_core/src/open_cell.rs", snippet: "pub async fn write(", note: "WRITE: bytes into an open extent." },
  es_commit: { path: "crates/cladefs_core/src/open_cell.rs", snippet: "pub async fn commit(&self, root: Option<&[u8]>) -> Result<()>", note: "COMMIT: seals the extents written before it; nothing in a window changes." },
  es_uploaded: { path: "crates/cladefs_core/src/open_cell.rs", snippet: "fn make_uploaded(&self) -> Result<()>", note: "Uploaded: local, synced to the host's disk, then acknowledged by the bucket if the store has one." },
  es_map: { path: "crates/cladefs_core/src/open_cell.rs", snippet: "pub async fn map(", note: "MAP: a sealed extent's pages into the window, read-only." },
  es_fork: { path: "crates/cladefs_core/src/open_cell.rs", snippet: "pub async fn fork(&self, path: impl AsRef<Path>, tenant: u64) -> Result<CellId, Error>", note: "A fork: a new cell, as of the last commit, made uploaded first, its ID the bucket's to give." },
  local_cell: { path: "crates/local_cell/src/cell.rs", snippet: "pub struct LocalCell<D: Dir>", note: "A cell on the host's disk: the bucket's write-ahead log and cache." },
  local_commit: { path: "crates/local_cell/src/cell.rs", snippet: "pub async fn commit(&self, root: Option<&[u8]>) -> Result<(), Error> {", note: "The commit of a cell on the host." },
  fork_head: { path: "crates/local_cell/src/upload.rs", snippet: "pub async fn forked(", note: "The fork of a version: the child's head, made in the bucket." },
  upload: { path: "crates/bucket_cell/src/writer.rs", snippet: "pub async fn upload(&self, segment: u64) -> Result<(), Error>", note: "A segment to the bucket." },
  acknowledge: { path: "crates/bucket_cell/src/writer.rs", snippet: "pub async fn acknowledge(&self) -> Result<Option<u64>, Error>", note: "Acknowledged by swapping the cell's head, only while it is still the writer's." },
  head_swap: { path: "crates/bucket_cell/src/head.rs", snippet: "pub async fn swap(", note: "The cell's head, swapped on the condition that it is the version its holder wrote." },
  bucket: { path: "crates/bucket_cell/src/bucket.rs", snippet: "pub trait Bucket: BucketSend + BucketSync + 'static", note: "Anything with conditional writes: S3, GCS, a directory." },
  origin: { path: "crates/bucket_cell/src/layout.rs", snippet: "pub struct Origin {", note: "A child's origin: its parent and the segment its version closed. It inherits its parent's extents without copying." },
  fetcher: { path: "crates/bucket_cell/src/fetch.rs", snippet: "pub struct Fetcher<B: Bucket>", note: "Reads extents from a bucket by parts, under a budget." },
  dax_window: { path: "crates/cladefs_core/src/dax.rs", snippet: "pub struct DaxWindow(Arc<Window>);", note: "A DAX window of an extent-store device." },
  dax_fault: { path: "crates/cladefs_core/src/dax.rs", snippet: "pub async fn fault(&self, offset: u64, access: Access) -> Result<()> {\n        self.0.fault(offset, access).await", note: "The guest's fault on the window: map the page." },
  cow: { path: "crates/cladefs_core/src/dax/uffd.rs", snippet: "pub struct PrivateMemory {", note: "How a window copies on write: the VM process's private memory, laid out as the window is, holding private_max pages at most." },
  second_stage: { path: "crates/cladefs_core/src/dax.rs", snippet: "pub trait SecondStage: Send + Sync", note: "A window's translation outside the daemon: the VM process's memory." },
  uffd_serve: { path: "crates/cladefs_core/src/dax/uffd.rs", snippet: "pub fn serve(self: &Arc<Self>, window: Arc<dyn Faults>) -> Result<FaultThread, Error> {", note: "The VM process's thread taking KVM's faults by userfaultfd." },
  cached_extent: { path: "crates/cladefs_core/src/cache.rs", snippet: "pub struct CachedExtent", note: "One sealed extent in the cache: a table of its pages." },
  evict: { path: "crates/cladefs_core/src/cache.rs", snippet: "pub fn evict_least_used(arena: Option<ArenaId>, enough: impl FnMut(u64) -> bool) -> u64 {", note: "Eviction, least used first, windows' mappings last." },
  relieve: { path: "crates/cladefs_core/src/slabs/relief.rs", snippet: "pub fn relieve_with(", note: "Relief of arenas starved at their caps." },
  arena: { path: "crates/cladefs_core/src/pages.rs", snippet: "pub struct Arena {", note: "An arena of physical memory: a tenant's." },
  es_commit_ordered: { path: "crates/cladefs_core/src/open_cell.rs", snippet: "pub async fn commit_ordered(&self, root: Option<&[u8]>) -> Result<()>", note: "A barrier: ordered, not yet local." },
  window_make_private: { path: "crates/cladefs_core/src/dax/uffd.rs", snippet: "pub async fn make_private(", note: "The host side of PRIVATE, in the VM process: each page copied from its arena, at the same offset." },
  server_make_private: { path: "crates/cladefs_wire/src/client.rs", snippet: "pub async fn make_private_async(&self, window_offset: u64, len: u64) -> Result<()> {", note: "The VM process serving a PRIVATE itself, no round trip to cladefsd (doc-26)." },
  vmm_private_max: { path: "crates/virtio_extent/src/config.rs", snippet: "pub fn private_max(len: u64, configured: Option<u64>) -> u64 {", note: "private_max: 1 GiB by default, whatever the window's size." },
  cache_cached: { path: "crates/cladefs_core/src/cache.rs", snippet: "    pub async fn cached(", note: "A sealed extent in the cache, read in from a cell that holds it if it isn't." },
  uffd_copy_on_write: { path: "crates/cladefs_core/src/dax/uffd.rs", snippet: "pub fn copy_on_write(&self, most: u64) -> Result<(), Error> {", note: "The VM process's second stage made to copy on write, bounding its private pages." },
  extent_cache: { path: "crates/cladefs_core/src/cache.rs", snippet: "struct ExtentCache", note: "The process's one cache of sealed extents, shared by every open cell and window." },
} as const satisfies Record<string, Anchor>;

export type AnchorId = keyof typeof anchors;
