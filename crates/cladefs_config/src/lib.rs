// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Project-wide TOML configuration for `cladefsd`, `cladefsctl`, `cladefs-gc`, and `libcladefs`.
//!
//! A single `cladefs.toml` (or per-service TOML file) configures the daemon, its managed JBOD
//! `[[disks]]` with per-disk caps and governance, bucket/KMS settings, peers, telemetry,
//! CLI client defaults, and garbage collection. Unknown fields are rejected at load time
//! (`#[serde(deny_unknown_fields)]`) so typos fail hard on boot rather than being ignored.
//!
//! Bucket-level invariants (bucket identity/number, multi-bucket registry including KMS URI or
//! `master_key_id`, and `formats` storage-version upgrade ratchets) live in the bucket at format
//! time. Environment variables are reserved for external ecosystem conventions (`AWS_*`,
//! `GOOGLE_*`, `AZURE_*`, `OTEL_*`, `SSL_CERT_FILE`), secret material (`CLADEFS_MASTER_KEY*`,
//! `CLADEFS_KMS_*_TOKEN*`, `CLADEFSD_BUCKET_<N>_<CRED>`), bootstrap (`CLADEFS_CONFIG`,
//! `CLADEFSD_TOKEN`), and test/fault-injection hooks.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

/// Default environment variable pointing to a TOML configuration file when `--config` is omitted.
pub const CONFIG_ENV: &str = "CLADEFS_CONFIG";

/// What the disk governor leaves free of a filesystem (bytes or percentage of the disk).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskHeadroom {
    /// Fixed number of bytes left free.
    Bytes(u64),
    /// Percentage (`0..100`) of the filesystem (or cap) left free.
    Percent(u64),
}

impl DiskHeadroom {
    /// Computes the headroom in bytes for a capacity of `size` bytes, falling back to the
    /// default when `set` is `None`: on Linux, a host's own disk, 5% of `size`, at least 4 GiB
    /// (the user, 2026-11-18); on macOS, a developer's working disk, whose APFS volumes share one
    /// container's space and often most of it, 8 GiB (the user, 2026-11-27: 5% of a 1.8 TiB disk
    /// was 93 GiB, more than it had free, and the daemon refused every cell); half of `size` at
    /// most.
    pub fn resolve(size: u64, set: Option<Self>) -> u64 {
        match set {
            Some(Self::Bytes(bytes)) => bytes,
            Some(Self::Percent(percent)) => ((u128::from(size) * u128::from(percent)) / 100) as u64,
            None if cfg!(target_os = "macos") => (8u64 << 30).min(size / 2),
            None => (size / 20).max(4 << 30).min(size / 2),
        }
    }
}

/// Administrative placement/write policy for a managed host disk.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum DiskPlacement {
    /// Normal operation: accepts new cells, writes, and part-cache fills.
    #[default]
    ReadWrite = 0,
    /// Draining: no new cells are placed on this disk, while existing cells keep running.
    Drain = 1,
    /// Read-only: refuses new cells, cell writes, and part-cache fills; reads still serve.
    ReadOnly = 2,
}

impl DiskPlacement {
    /// Encodes as numeric gauge value (`0=read_write, 1=drain, 2=read_only`).
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decodes from its numeric representation, defaulting to `ReadWrite`.
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Drain,
            2 => Self::ReadOnly,
            _ => Self::ReadWrite,
        }
    }

    /// Human-readable name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadWrite => "read_write",
            Self::Drain => "drain",
            Self::ReadOnly => "read_only",
        }
    }
}

/// Per-disk governance policy configured from TOML or updated live at runtime.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiskPolicy {
    /// Optional human-readable disk identifier (e.g. `"nvme0"`).
    pub id: Option<String>,
    /// Hard ceiling in bytes on `cells + reserve + pledged + cache` for this disk (`None` = uncapped).
    pub cap: Option<u64>,
    /// Per-disk headroom override (`None` = inherit global default).
    pub headroom: Option<DiskHeadroom>,
    /// Hard ceiling in bytes on the part-cache shard on this disk (`None` = uncapped).
    pub cache_cap: Option<u64>,
    /// Explicit per-disk dirty-page hard ceiling in `local_cell::pages` (`None` = auto-divided).
    pub dirty_budget: Option<u64>,
    /// Placement / write mode for this disk.
    pub placement: DiskPlacement,
}

/// Top-level project configuration loaded from TOML.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Daemon sockets, placement token, drain policy, and runtime tuning (`cladefsd`).
    #[serde(default)]
    pub daemon: DaemonConfig,
    /// Home object-storage bucket and upload settings.
    #[serde(default)]
    pub bucket: BucketConfig,
    /// Optional per-bucket overrides keyed by bucket number (`[buckets.2]`, etc.).
    #[serde(default)]
    pub buckets: BTreeMap<u16, BucketOverrideConfig>,
    /// Key management configuration (external KMS URL, key-file paths, and registry trust
    /// allowlists).
    #[serde(default)]
    pub kms: KmsConfig,
    /// Daemon memory cache and memory governor settings.
    #[serde(default)]
    pub memory: MemoryConfig,
    /// Global disk governance defaults and ephemeral metadata journal location.
    #[serde(default)]
    pub disk: DiskDefaultsConfig,
    /// Managed local disks (JBOD pool), each with independent caps and governance.
    #[serde(default)]
    pub disks: Vec<DiskEntryConfig>,
    /// Peer-to-peer part sharing and live ephemeral migration settings.
    #[serde(default)]
    pub peers: PeersConfig,
    /// Metrics, z-pages, tracing, stats file, and logging settings.
    #[serde(default)]
    pub telemetry: TelemetryConfig,
    /// `cladefsctl` client defaults.
    #[serde(default)]
    pub ctl: CtlConfig,
    /// `cladefs-gc` garbage collector settings.
    #[serde(default)]
    pub gc: GcConfig,
    /// The daemon's content-addressed blob store and action cache (`cladefs.cas.v1`, board 15894).
    #[serde(default)]
    pub cas: CasConfig,
    /// Remote 9P2000.L cell exports (`Serve9p`, board 16073), served through `unkernel` workers.
    #[serde(default)]
    pub serve_9p: Serve9pConfig,
    /// Remote NFSv4 (`knfsd`) cell exports (`ServeNfs`, board 16074), served through `unkernel`
    /// workers.
    #[serde(default)]
    pub serve_nfs: ServeNfsConfig,
    /// Every disk cell of the daemon's disks as a file of a FUSE mount (`volume.img`, board 16153).
    #[serde(default)]
    pub fuse: FuseConfig,
    /// Host-shared POSIX write-ahead log (`Fsync::Wal`, board 16717).
    #[serde(default)]
    pub wal: WalConfig,
}

/// `[daemon]` section: sockets, placement token, drain behaviour, and pager thread tuning.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonConfig {
    /// Default VM socket path (`cladefsd` own socket, mode 0600).
    #[serde(default)]
    pub vm_socket: Option<PathBuf>,
    /// Control gRPC Unix socket path (mode 0600; under madsim, a `HOST:PORT` socket address).
    #[serde(default)]
    pub control_socket: Option<PathBuf>,
    /// Directory where granted tenant VM sockets are created (defaults to `tenants` beside
    /// `control_socket`).
    #[serde(default)]
    pub tenants_dir: Option<PathBuf>,
    /// Placement fencing token from the control plane (must be non-zero for `cladefsd`; may also
    /// be supplied via `--token` or `CLADEFSD_TOKEN`).
    #[serde(default)]
    pub token: Option<u64>,
    /// Maximum seconds to wait for clean drain on SIGTERM/SIGINT/SIGHUP (default 60).
    #[serde(default)]
    pub drain_secs: Option<u64>,
    /// Polling interval in milliseconds for global control-plane bucket events.
    #[serde(default)]
    pub events_poll_ms: Option<u64>,
    /// Optional override for the dedicated extent-pager worker thread count.
    #[serde(default)]
    pub pager_threads: Option<usize>,
}

/// `[bucket]` section: home bucket URL and uploader tuning.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BucketConfig {
    /// Home bucket URL (`s3://...`, `gs://...`, `az://...`, `file:///...`, `memory:///...`).
    #[serde(default)]
    pub url: Option<String>,
    /// Maximum bytes of in-flight upload buffers across all open cells (default 512 MiB).
    #[serde(default)]
    pub upload_memory: Option<ByteSize>,
    /// Optional default upload interval in seconds for durable commits.
    #[serde(default)]
    pub upload_interval_secs: Option<u64>,
    /// Optional zstd compression level for framed segments (default 1; 0 disables compression).
    #[serde(default)]
    pub zstd_level: Option<i32>,
    /// Optional override for the shared bucket-I/O worker thread count.
    #[serde(default)]
    pub threads: Option<usize>,
    /// Start home bucket conditional-write probing and object-ID block allocation in the
    /// background without blocking `control.sock` readiness (for ephemeral single-workload
    /// containers; conditional-write probing still runs concurrently with take recovery and
    /// finishes before any conditional write). Default `false`.
    #[serde(default)]
    pub defer_warm: bool,
}

/// Upper-case non-secret per-bucket override keys permitted under `[buckets.<N>]` in TOML.
/// Kept in lockstep with `bucket_cell::object_bucket` (`object_store`) and `extent_keys::kms::vars`
/// (cross-checked by unit test in `bucket_cell`; review 427 #2667).
pub const ALLOWED_BUCKET_OVERRIDE_KEYS: &[&str] = &[
    // KMS per-bucket non-secret overrides
    "CLADEFS_KMS",
    "CLADEFS_MASTER_KEY_FILE",
    "CLADEFS_KMS_OPENBAO_TOKEN_FILE",
    // S3 non-secret routing / credential-source options
    "AWS_REGION",
    "AWS_DEFAULT_REGION",
    "AWS_ENDPOINT",
    "AWS_ENDPOINT_URL",
    "AWS_ENDPOINT_URL_S3",
    "AWS_ENDPOINT_URL_STS",
    "AWS_ALLOW_HTTP",
    "AWS_VIRTUAL_HOSTED_STYLE_REQUEST",
    "AWS_CHECKSUM_ALGORITHM",
    "AWS_CONDITIONAL_PUT",
    "AWS_COPY_IF_NOT_EXISTS",
    "AWS_PROFILE",
    "AWS_ROLE_ARN",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AWS_ROLE_SESSION_NAME",
    "AWS_SHARED_CREDENTIALS_FILE",
    "AWS_CONFIG_FILE",
    "AWS_ACCESS_KEY_ID",
    "AWS_METADATA_ENDPOINT",
    "AWS_SKIP_SIGNATURE",
    "AWS_UNSIGNED_PAYLOAD",
    "AWS_S3_EXPRESS",
    "AWS_REQUEST_PAYER",
    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
    // GCS non-secret routing / credential-source options
    "GOOGLE_SERVICE_ACCOUNT",
    "GOOGLE_SERVICE_ACCOUNT_PATH",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "GOOGLE_CLOUD_QUOTA_PROJECT",
    "GOOGLE_SKIP_SIGNATURE",
    // Azure non-secret routing / credential-source options
    "AZURE_STORAGE_ACCOUNT_NAME",
    "AZURE_STORAGE_ENDPOINT",
    "AZURE_STORAGE_USE_EMULATOR",
    "AZURE_AUTHORITY_HOST",
    "AZURE_TENANT_ID",
    "AZURE_CLIENT_ID",
    "AZURE_STORAGE_TENANT_ID",
    "AZURE_STORAGE_CLIENT_ID",
    "AZURE_STORAGE_AUTHORITY_HOST",
    "AZURE_FEDERATED_TOKEN_FILE",
    "AZURE_USE_AZURE_CLI",
    "AZURE_MSI_ENDPOINT",
    "AZURE_MSI_RESOURCE_ID",
    "AZURE_OBJECT_ID",
    "AZURE_SKIP_SIGNATURE",
];

/// `[buckets.<N>]` per-bucket non-secret option and KMS overrides (e.g. `AWS_REGION`,
/// `CLADEFS_KMS`, `CLADEFS_MASTER_KEY_FILE`). Secret credentials may still be injected via
/// `CLADEFSD_BUCKET_<N>_<CRED>` environment variables.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BucketOverrideConfig {
    /// Key-value overrides applied for bucket `N`.
    #[serde(default, flatten)]
    pub env: BTreeMap<String, String>,
}

/// `[kms]` section: encryption key management and trust allowlists for bucket-recorded KMS URLs.
///
/// Raw inline master keys are intentionally excluded from TOML: supply `master_key_file` (or the
/// `CLADEFS_MASTER_KEY` / `CLADEFS_MASTER_KEY_FILE` environment variables, e.g. via systemd
/// `LoadCredential`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KmsConfig {
    /// External KMS URL (`aws-kms://...`, `gcp-kms://...`, `openbao://...`, `local:///...`).
    #[serde(default)]
    pub url: Option<String>,
    /// File holding bucket KMS master key(s) (mode 0400).
    #[serde(default)]
    pub master_key_file: Option<PathBuf>,
    /// File holding an OpenBao Transit token (re-read automatically on renewal).
    #[serde(default)]
    pub openbao_token_file: Option<PathBuf>,
    /// Allowed KMS hostnames for bucket-recorded OpenBao / Azure Key Vault / custom AWS endpoints.
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    /// Allowed GCP Cloud KMS project IDs for bucket-recorded `gcp-kms://` URLs.
    #[serde(default)]
    pub allowed_gcp_projects: Vec<String>,
    /// Allowed 12-digit AWS account IDs for bucket-recorded `aws-kms://` key template ARNs.
    #[serde(default)]
    pub allowed_aws_accounts: Vec<String>,
    /// Allow `local://` KMS URLs recorded in bucket registries (for development/tests).
    #[serde(default)]
    pub allow_local: Option<bool>,
}

/// `[memory]` section: extent page cache and memory governor settings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryConfig {
    /// Fixed memory limit in bytes; when omitted, the memory governor sizes dynamically.
    #[serde(default)]
    pub bytes: Option<ByteSize>,
    /// Free memory headroom left for VMs and host (`default: max(host/16, 1GiB)`).
    #[serde(default)]
    pub headroom: Option<ByteSize>,
    /// Minimum memory floor kept by the governor before declaring the host full (default:
    /// `limit / 8`).
    #[serde(default)]
    pub floor: Option<ByteSize>,
    /// Allow proactive VM `memory.reclaim` without `CAP_DAC_OVERRIDE` when VM cgroups are
    /// delegated to `cladefsd`'s user.
    #[serde(default)]
    pub vm_cgroup_delegated: Option<bool>,
    /// Per-VM clean private DAX page target (bytes) when reclaiming under host or VM-cgroup memory
    /// pressure (default: 2 GiB; 0 reclaims eagerly after every commit).
    #[serde(default)]
    pub disk_private_bytes: Option<ByteSize>,
}

/// `[disk]` section: global disk defaults shared across `[[disks]]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiskDefaultsConfig {
    /// Optional aggregate hard cap across all managed disks combined.
    #[serde(default)]
    pub cap: Option<ByteSize>,
    /// Default headroom left free per disk (`bytes` or `"N%"`; default `max(5%, 4GiB)`).
    #[serde(default)]
    pub headroom: Option<HeadroomSpec>,
    /// Optional aggregate part-cache cap across all shards.
    #[serde(default)]
    pub cache_cap: Option<ByteSize>,
    /// Optional default per-disk `PageCache` dirty-page hard ceiling.
    #[serde(default)]
    pub dirty_budget: Option<ByteSize>,
    /// Small metadata journal directory for ephemeral cells (`ephemeral-host` format v2).
    #[serde(default)]
    pub ephemeral_journal: Option<PathBuf>,
    /// Whether the daemon opens a part-cache shard on each managed disk (default `true`).
    #[serde(default = "default_true")]
    pub part_cache: bool,
}

impl Default for DiskDefaultsConfig {
    fn default() -> Self {
        Self {
            cap: None,
            headroom: None,
            cache_cap: None,
            dirty_budget: None,
            ephemeral_journal: None,
            part_cache: true,
        }
    }
}

fn default_true() -> bool {
    true
}

/// One `[[disks]]` entry describing a managed local SSD / filesystem in the daemon's JBOD pool.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiskEntryConfig {
    /// Stable operator-facing identifier for this disk (defaults to `disk-<index>`).
    #[serde(default)]
    pub id: Option<String>,
    /// Root directory owned by `cladefsd` on this filesystem (`cells/` and `part-cache/`
    /// are managed automatically inside it).
    pub path: PathBuf,
    /// Per-disk hard byte cap (`cells + reserve + pledged + cache`). Unset = uncapped (governed
    /// by filesystem free space minus headroom).
    #[serde(default)]
    pub cap: Option<ByteSize>,
    /// Per-disk headroom override (`bytes` or `"N%"`), overriding `[disk].headroom`.
    #[serde(default)]
    pub headroom: Option<HeadroomSpec>,
    /// Per-disk hard byte cap for the part-cache shard on this disk.
    #[serde(default)]
    pub cache_cap: Option<ByteSize>,
    /// Per-disk `PageCache` dirty-page hard ceiling override.
    #[serde(default)]
    pub dirty_budget: Option<ByteSize>,
    /// Placement/write policy for this disk (`"read_write"`, `"drain"`, or `"read_only"`).
    #[serde(default)]
    pub placement: PlacementSpec,
}

/// `[peers]` section: peer-to-peer part sharing and live migration.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeersConfig {
    /// This host's `HOST:PORT` peer service bind/advertised address. Omit on standalone hosts
    /// with no same-site peers (zero listening socket / zero ingress).
    #[serde(default)]
    pub address: Option<String>,
    /// Optional locality / datacenter / private-network site identifier (e.g. `"home-lan"`,
    /// `"vultr-cdg"`). Direct mTLS TCP peering (`GetPart`, CAS peer RPCs, live migration) is
    /// strictly intra-site; hosts in different sites sharing a bucket exchange data through the
    /// bucket alone. Omit for the default unscoped site.
    #[serde(default)]
    pub site: Option<String>,
    /// Initial peer `HOST:PORT` list (same site as this host).
    #[serde(default)]
    pub peers: Vec<String>,
    /// Directory containing mTLS credentials (`ca.crt`, `peer.crt`, `peer.key`). Required with
    /// `address` unless `insecure_disable_mtls`.
    #[serde(default)]
    pub tls_dir: Option<PathBuf>,
    /// Serve and make peer calls in the clear, unauthenticated, with no `tls_dir`: only on a
    /// network every host of which is trusted, as whoever reaches `address` may make any peer
    /// call (live migrations' included) and read peer traffic. Every host sharing the bucket must
    /// set it alike. Off by default.
    #[serde(default)]
    pub insecure_disable_mtls: bool,
    /// Seconds an idle incoming migration is kept before timing out.
    #[serde(default)]
    pub migration_idle_secs: Option<u64>,
}

/// Maximum byte length of a peer site label (`[peers].site` and `PeerEndpoint.site`).
pub const MAX_PEER_SITE_LEN: usize = 64;

/// Validates a peer site label (`""` for the default unscoped site, or `1..=64` ASCII bytes of
/// letters, digits, `.`, `_`, and `-`).
pub fn validate_site_label(site: &str) -> Result<(), String> {
    if site.is_empty() {
        return Ok(());
    }
    if site.len() > MAX_PEER_SITE_LEN {
        return Err(format!(
            "peer site: {} bytes, past the {MAX_PEER_SITE_LEN}-byte limit",
            site.len()
        ));
    }
    if !site.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) {
        return Err(format!(
            "peer site {site:?}: must contain only ASCII letters, digits, '.', '_', or '-'"
        ));
    }
    Ok(())
}

/// `[telemetry]` section: observability, tracing, stats, and logging.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryConfig {
    /// HTTP bind address (`HOST:PORT`) for `/metrics` (and `/z/` unless `zpages` overrides).
    #[serde(default)]
    pub metrics: Option<String>,
    /// Separate `/z/` bind address, `"off"`, or omitted to share `metrics`.
    #[serde(default)]
    pub zpages: Option<String>,
    /// Optional periodic text stats file path.
    #[serde(default)]
    pub stats_file: Option<PathBuf>,
    /// Optional directory for per-VM boot read traces.
    #[serde(default)]
    pub read_traces_dir: Option<PathBuf>,
    /// Export spans over OTLP (`OTEL_EXPORTER_OTLP_ENDPOINT` and standard `OTEL_*` env vars).
    #[serde(default)]
    pub otlp: bool,
    /// Log level filter (e.g. `"info"`, `"info,bucket_cell::object_bucket=debug"`).
    #[serde(default)]
    pub log_level: Option<String>,
    /// Log output format (`"text"` or `"json"`).
    #[serde(default)]
    pub log_format: Option<String>,
}

/// `[ctl]` section: `cladefsctl` client defaults.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CtlConfig {
    /// Control gRPC socket (falls back to `[daemon].control_socket`).
    #[serde(default)]
    pub control_socket: Option<PathBuf>,
    /// Default RPC timeout in seconds.
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

/// `[gc]` section: `cladefs-gc` garbage collector configuration.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GcConfig {
    /// Bucket URL to collect (falls back to `[bucket].url`).
    #[serde(default)]
    pub bucket: Option<String>,
    /// Continuous sweep cadence in seconds (`None` = single pass).
    #[serde(default)]
    pub every_secs: Option<u64>,
    /// Concurrent cell passes (default 16).
    #[serde(default)]
    pub at_once: Option<usize>,
    /// Per-cell collector lease duration in seconds (default 600).
    #[serde(default)]
    pub lease_secs: Option<u64>,
    /// Prometheus textfile metrics output path.
    #[serde(default)]
    pub metrics_file: Option<PathBuf>,
    /// JSON sweep report output path.
    #[serde(default)]
    pub report_file: Option<PathBuf>,
    /// Maximum objects deleted per sweep.
    #[serde(default)]
    pub max_delete_objects: Option<u64>,
    /// Maximum bytes deleted per sweep.
    #[serde(default)]
    pub max_delete_bytes: Option<ByteSize>,
    /// Maximum bucket requests per second.
    #[serde(default)]
    pub max_requests_per_second: Option<f64>,
    /// Maximum consecutive refused passes before aborting sweep.
    #[serde(default)]
    pub max_refused_passes: Option<usize>,
}

/// `[cas]` section: the daemon's content-addressed blob store and action cache (`cladefs.cas.v1`,
/// board 15894), kept under its own prefix of the home bucket, apart from every cell's.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CasConfig {
    /// Whether the daemon serves `cladefs.cas.v1` (and its peers' CAS calls).
    #[serde(default)]
    pub enabled: bool,
    /// The prefix of the home bucket its objects go under (default [`CasConfig::DEFAULT_PREFIX`]):
    /// ending with `/`, of letters, digits, `_`, `-`, `.` and `/` alone, and none of cladefs's
    /// cells' (`tenants/`), nor the bucket's own records'.
    #[serde(default)]
    pub prefix: Option<String>,
    /// The managed disk (`[[disks]]` ID) its packs are kept on: the first one if unset.
    #[serde(default)]
    pub disk: Option<String>,
    /// The most its packs take of that disk (default 16 GiB): those in the bucket already are given
    /// back past it, and puts refused while those not yet uploaded fill it.
    #[serde(default)]
    pub disk_bytes: Option<ByteSize>,
    /// The most memory its recent blobs take (default 256 MiB), within the daemon's governed
    /// memory.
    #[serde(default)]
    pub memory_bytes: Option<ByteSize>,
    /// A pack is closed and uploaded once its blobs take this much (default 16 MiB; 1 MiB to 256
    /// MiB).
    #[serde(default)]
    pub pack_bytes: Option<ByteSize>,
    /// A pack is closed and uploaded at most this long after its first blob (default 2000 ms; a
    /// day at most).
    #[serde(default)]
    pub flush_ms: Option<u64>,
    /// Blobs of this many bytes or more are packs of their own, uploaded at once (default 2 MiB).
    #[serde(default)]
    pub large_blob_bytes: Option<ByteSize>,
    /// Blobs below this many bytes are given to their owner with their location (default 64 KiB;
    /// 0 for none).
    #[serde(default)]
    pub push_below_bytes: Option<ByteSize>,
    /// The most blobs whose locations the daemon keeps in memory (default 1048576).
    #[serde(default)]
    pub index_entries: Option<u64>,
    /// How often the daemon writes the index manifest of the packs it uploaded since its last
    /// (default 30 s; a day at most).
    #[serde(default)]
    pub manifest_secs: Option<u64>,
}

impl CasConfig {
    /// The prefix of the home bucket the CAS's objects go under unless `prefix` says another.
    pub const DEFAULT_PREFIX: &'static str = "_cas/";

    /// The longest prefix it takes: its packs' keys, `<prefix>packs/<yyyymmdd>/<32 hex>.pack`,
    /// within the 512 bytes the CAS's formats name a key in (cladefsd's `cas::format::MAX_KEY`,
    /// which asserts it; review 501 finding 3173).
    pub const MAX_PREFIX: usize = 460;

    /// The longest `flush_ms` and `manifest_secs` it takes: a day. Another host reads the
    /// manifests of today and yesterday alone as it keeps up; and a deadline this far off is one
    /// a clock holds (review 501 finding 3179).
    pub const MAX_FLUSH_MS: u64 = 86_400_000;
    pub const MAX_MANIFEST_SECS: u64 = 86_400;

    /// The prefix its objects go under.
    pub fn prefix(&self) -> &str {
        self.prefix.as_deref().unwrap_or(Self::DEFAULT_PREFIX)
    }

    /// Validates a CAS key prefix against the full config grammar (also reused when decoding
    /// persisted `.origin` markers; review 578 #3720).
    pub fn validate_prefix(prefix: &str) -> Result<(), String> {
        let allowed = |byte: u8| byte.is_ascii_alphanumeric() || b"_-./".contains(&byte);
        if prefix.len() < 2
            || prefix.len() > Self::MAX_PREFIX
            || !prefix.ends_with('/')
            || prefix.starts_with('/')
            || !prefix.bytes().all(allowed)
            || prefix.split('/').any(|part| part == "." || part == "..")
            || prefix.contains("//")
        {
            return Err(format!(
                "cas.prefix {prefix:?}: a relative key prefix ending with `/`, of letters, digits, \
                 `_`, `-`, `.` and `/` alone, of {} bytes at most",
                Self::MAX_PREFIX
            ));
        }
        // What cladefs keeps at the bucket's root (`bucket_cell::layout`): its tenants' cells, its
        // buckets' record, its events, its gates, its identity, its object IDs' blocks, and its
        // ephemeral cells' references.
        let first = prefix.split('/').next().unwrap_or_default();
        let ours = ["tenants", "buckets", "events", "formats", "identity", "objectid"];
        if ours.contains(&first) || first.starts_with("ephemeral") {
            return Err(format!("cas.prefix {prefix:?}: cladefs's own objects are under {first}/"));
        }
        Ok(())
    }

    /// Checks what it says, if enabled.
    fn validate(&self) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }
        Self::validate_prefix(self.prefix())?;
        let bytes = |name: &str, value: Option<ByteSize>, (least, most): (u64, u64)| match value {
            Some(value) if !(least..=most).contains(&value.bytes()) => {
                Err(format!("cas.{name} must be {least} to {most} bytes, got {}", value.bytes()))
            }
            _ => Ok(()),
        };
        bytes("disk_bytes", self.disk_bytes, (64 << 20, u64::MAX))?;
        bytes("memory_bytes", self.memory_bytes, (0, u64::MAX))?;
        bytes("pack_bytes", self.pack_bytes, (1 << 20, 256 << 20))?;
        bytes("large_blob_bytes", self.large_blob_bytes, (64 << 10, 48 << 20))?;
        bytes("push_below_bytes", self.push_below_bytes, (0, 1 << 20))?;
        if self.flush_ms.is_some_and(|ms| !(1..=Self::MAX_FLUSH_MS).contains(&ms)) {
            return Err(format!("cas.flush_ms must be 1 to {}", Self::MAX_FLUSH_MS));
        }
        if self.manifest_secs.is_some_and(|secs| !(1..=Self::MAX_MANIFEST_SECS).contains(&secs)) {
            return Err(format!("cas.manifest_secs must be 1 to {}", Self::MAX_MANIFEST_SECS));
        }
        if self.index_entries.is_some_and(|entries| entries < 1024) {
            return Err("cas.index_entries must be 1024 or more".to_owned());
        }
        Ok(())
    }
}

/// Shared `unkernel` Wasm/Linux runtime paths used by in-process remote filesystem exports
/// (`[serve_9p]` and `[serve_nfs]`; boards 16073, 16074, 16258).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnkernelRuntimeConfig {
    /// Path to the `arch/wasm` memory64 Linux `vmlinux` / `unkernel.wasm` image.
    #[serde(default)]
    pub kernel: Option<PathBuf>,
    /// Optional path to the `unkernel` guest `initrd` (`base.cpio`).
    #[serde(default)]
    pub initrd: Option<PathBuf>,
    /// Guest RAM per export VM in MiB (default 512).
    #[serde(default)]
    pub memory_mib: Option<u32>,
    /// Legacy/ignored: accepted for backwards-compatible TOML deserialization of pre-in-process
    /// export configs (board 16258).
    #[serde(default, skip_serializing)]
    pub node_bin: Option<PathBuf>,
    /// Legacy/ignored: accepted for backwards-compatible TOML deserialization of pre-in-process
    /// export configs (board 16258).
    #[serde(default, skip_serializing)]
    pub unkernel_dir: Option<PathBuf>,
    /// Legacy/ignored: accepted for backwards-compatible TOML deserialization of pre-in-process
    /// export configs (board 16258).
    #[serde(default, skip_serializing)]
    pub worker_script: Option<PathBuf>,
    /// Legacy/ignored: accepted for backwards-compatible TOML deserialization of pre-in-process
    /// export configs (board 16258).
    #[serde(default, skip_serializing)]
    pub addon_path: Option<PathBuf>,
}

/// `[serve_9p]` section: remote 9P2000.L cell exports (`Serve9p`, board 16073).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Serve9pConfig {
    /// Whether `Serve9p` is enabled on this daemon.
    #[serde(default)]
    pub enabled: bool,
    /// Default TCP bind address for each export (e.g. `"127.0.0.1:0"` or `"10.0.0.5:0"`).
    #[serde(default)]
    pub listen: Option<String>,
    /// Optional directory containing mutual TLS credentials (`ca.crt`, `server.crt`/`peer.crt`,
    /// `server.key`/`peer.key`). When unset, listeners accept plain TCP on `listen`.
    #[serde(default)]
    pub tls_dir: Option<PathBuf>,
    /// Path to the static `aarch64-unknown-linux-musl` `cladefs-9pd` guest binary.
    #[serde(default)]
    pub guest_9pd_bin: Option<PathBuf>,
    /// Maximum concurrent TCP client connections per export (default 64).
    #[serde(default)]
    pub max_connections: Option<u32>,
    /// Runtime paths for spawning `unkernel` workers.
    #[serde(default, flatten)]
    pub runtime: UnkernelRuntimeConfig,
}

impl Serve9pConfig {
    /// Default bind address when `[serve_9p].listen` is omitted.
    pub const DEFAULT_LISTEN: &'static str = "127.0.0.1:0";
    /// Default concurrent client connection cap per export.
    pub const DEFAULT_MAX_CONNECTIONS: u32 = 64;

    /// Returns the configured bind address or [`Self::DEFAULT_LISTEN`].
    pub fn listen(&self) -> &str {
        self.listen.as_deref().unwrap_or(Self::DEFAULT_LISTEN)
    }

    /// Validates `[serve_9p]` when `enabled` is true.
    pub fn validate(&self) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }
        if self.listen().is_empty() {
            return Err("serve_9p.listen must be non-empty".to_owned());
        }
        if let Some(0) = self.max_connections {
            return Err("serve_9p.max_connections must be positive".to_owned());
        }
        if let Some(0) = self.runtime.memory_mib {
            return Err("serve_9p.memory_mib must be positive".to_owned());
        }
        Ok(())
    }
}

/// `[fuse]` section: every `Kind::Disk` cell of the daemon's disks as a regular file,
/// `<mountpoint>/<TENANT>/<CELL>/volume.img`, beside its `cell.json`, in one FUSE mount (Linux;
/// `cladefsd::fuse`, board 16153).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FuseConfig {
    /// The directory the daemon mounts its FUSE filesystem on, absolute: none if unset.
    #[serde(default)]
    pub mountpoint: Option<PathBuf>,
    /// What `fsync(2)` and `fdatasync(2)` of a `volume.img` wait for: the commit `local` (the
    /// default), or `uploaded`, in the bucket.
    #[serde(default)]
    pub fsync: FuseSync,
    /// The uid owning every file and directory of the mount (default: the daemon's).
    #[serde(default)]
    pub uid: Option<u32>,
    /// The gid owning every file and directory of the mount (default: the daemon's).
    #[serde(default)]
    pub gid: Option<u32>,
    /// `volume.img`'s permission bits, in octal (`"0600"`; default `"0644"`): directories have
    /// the same with execute where read is, `cell.json` its read bits alone.
    #[serde(default)]
    pub mode: Option<String>,
    /// Whether users other than the one that mounted it reach the mount (`allow_other`), each held
    /// to `uid`, `gid` and `mode` by the kernel (`default_permissions`). Off by default: the
    /// mounting user's alone, as a FUSE mount is. A daemon not root needs `user_allow_other` in
    /// `/etc/fuse.conf` for it.
    #[serde(default)]
    pub allow_other: bool,
}

/// A commit's level a FUSE disk file's `fsync(2)` waits for (`[fuse].fsync`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FuseSync {
    /// Synced to the host's disk: what a VM's flush waits for.
    #[default]
    Local,
    /// In the bucket: for a host whose disk doesn't outlive it, as a container's.
    Uploaded,
}

impl FuseConfig {
    /// `volume.img`'s permission bits when `mode` names none.
    pub const DEFAULT_MODE: u32 = 0o644;

    /// `volume.img`'s permission bits: `mode`'s, parsed as octal, or [`Self::DEFAULT_MODE`];
    /// refused unless they are permission bits alone (`0` to `0777`).
    pub fn mode(&self) -> Result<u32, String> {
        let Some(mode) = &self.mode else { return Ok(Self::DEFAULT_MODE) };
        let bad = || format!("fuse.mode must be octal permission bits, 0 to 0777, got {mode:?}");
        let digits = mode.strip_prefix("0o").unwrap_or(mode);
        if digits.is_empty() || digits.len() > 4 {
            return Err(bad());
        }
        match u32::from_str_radix(digits, 8) {
            Ok(bits) if bits <= 0o777 => Ok(bits),
            _ => Err(bad()),
        }
    }

    /// Validates `[fuse]`: its mountpoint, if any, absolute, and its mode permission bits.
    pub fn validate(&self) -> Result<(), String> {
        if let Some(mountpoint) = &self.mountpoint
            && !mountpoint.is_absolute()
        {
            return Err(format!("fuse.mountpoint must be absolute, got {}", mountpoint.display()));
        }
        self.mode().map(drop)
    }
}

/// `[wal]` section: host-shared POSIX write-ahead log (`Fsync::Wal`, board 16717).
///
/// Mount on local NVMe or an attached zonal/replicated block volume (e.g. EBS / Hyperdisk /
/// Kubernetes StatefulSet PVC / LINSTOR / Mayastor). Each WAL directory carries a persistent
/// RFC 9562 UUIDv7 in `wal.sb` recorded into `<C>head.wal` for cells with unuploaded commits.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WalConfig {
    /// Directory holding `wal.sb`, `wal.lock`, and segment files (`seg-*.wal`). When unset,
    /// `FSYNC_LEVEL_WAL` cells are refused on this daemon.
    #[serde(default)]
    pub dir: Option<PathBuf>,
    /// Pre-extended segment file size (4 KiB multiple, `64 KiB..=1 GiB`; default `64 MiB`).
    #[serde(default)]
    pub segment_bytes: Option<ByteSize>,
    /// Number of recycled/pre-allocated spare segments to keep ready (default 2, max 64).
    #[serde(default)]
    pub preallocate_segments: Option<usize>,
    /// Optional soft cap on total bytes retained in the host-shared POSIX WAL before new WAL
    /// commits pause and proactively nudge pinning cells' cold uploads to flush (`>= segment_bytes`;
    /// unset = uncapped, bounded only by the WAL filesystem).
    #[serde(default)]
    pub max_bytes: Option<ByteSize>,
}

impl WalConfig {
    /// Default WAL segment size (64 MiB).
    pub const DEFAULT_SEGMENT_BYTES: u64 = 64 * 1024 * 1024;
    /// Minimum allowed WAL segment size (64 KiB).
    pub const MIN_SEGMENT_BYTES: u64 = 64 * 1024;
    /// Maximum allowed WAL segment size (1 GiB).
    pub const MAX_SEGMENT_BYTES: u64 = 1024 * 1024 * 1024;
    /// Required WAL segment alignment (4 KiB sector).
    pub const SECTOR_BYTES: u64 = 4096;
    /// Maximum recycled/pre-allocated spare segments kept ready.
    pub const MAX_PREALLOCATE_SEGMENTS: usize = 64;

    /// Validates `[wal]` settings.
    pub fn validate(&self) -> Result<(), String> {
        if let Some(dir) = &self.dir
            && dir.as_os_str().is_empty()
        {
            return Err("wal.dir must not be empty when set".to_owned());
        }
        let effective_segment_bytes =
            self.segment_bytes.map(|size| size.bytes()).unwrap_or(Self::DEFAULT_SEGMENT_BYTES);
        if let Some(size) = self.segment_bytes {
            let bytes = size.bytes();
            if !(Self::MIN_SEGMENT_BYTES..=Self::MAX_SEGMENT_BYTES).contains(&bytes)
                || !bytes.is_multiple_of(Self::SECTOR_BYTES)
            {
                return Err(format!(
                    "wal.segment_bytes must be a 4 KiB multiple in {}..={}, got {bytes}",
                    Self::MIN_SEGMENT_BYTES,
                    Self::MAX_SEGMENT_BYTES
                ));
            }
        }
        if let Some(n) = self.preallocate_segments
            && n > Self::MAX_PREALLOCATE_SEGMENTS
        {
            return Err(format!(
                "wal.preallocate_segments must be <= {}, got {n}",
                Self::MAX_PREALLOCATE_SEGMENTS
            ));
        }
        if let Some(max) = self.max_bytes
            && max.bytes() < effective_segment_bytes
        {
            return Err(format!(
                "wal.max_bytes must be >= wal.segment_bytes ({effective_segment_bytes}), got {}",
                max.bytes()
            ));
        }
        Ok(())
    }
}

/// `[serve_nfs]` section: remote NFSv4 (`knfsd`) cell exports (`ServeNfs`, board 16074).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServeNfsConfig {
    /// Whether `ServeNfs` is enabled on this daemon.
    #[serde(default)]
    pub enabled: bool,
    /// Default TCP bind address for each export (e.g. `"127.0.0.1:0"` or `"10.0.0.5:0"`).
    #[serde(default)]
    pub listen: Option<String>,
    /// Optional directory containing mutual TLS credentials (`ca.crt`, `server.crt`/`peer.crt`,
    /// `server.key`/`peer.key`). When unset, listeners accept plain TCP on `listen`.
    #[serde(default)]
    pub tls_dir: Option<PathBuf>,
    /// Path to the static `aarch64-unknown-linux-musl` `cladefs-nfsd` guest binary.
    #[serde(default)]
    pub guest_nfsd_bin: Option<PathBuf>,
    /// Number of in-guest `knfsd` worker threads per export (1..=64, default 4).
    #[serde(default)]
    pub threads: Option<u16>,
    /// Maximum concurrent TCP client connections per export (default 64).
    #[serde(default)]
    pub max_connections: Option<u32>,
    /// Runtime paths for spawning `unkernel` workers.
    #[serde(default, flatten)]
    pub runtime: UnkernelRuntimeConfig,
}

impl ServeNfsConfig {
    /// Default bind address when `[serve_nfs].listen` is omitted.
    pub const DEFAULT_LISTEN: &'static str = "127.0.0.1:0";
    /// Default concurrent client connection cap per export.
    pub const DEFAULT_MAX_CONNECTIONS: u32 = 64;
    /// Default in-guest `knfsd` worker thread count per export.
    pub const DEFAULT_THREADS: u16 = 4;
    /// Maximum allowed in-guest `knfsd` worker thread count per export.
    pub const MAX_THREADS: u16 = 64;

    /// Returns the configured bind address or [`Self::DEFAULT_LISTEN`].
    pub fn listen(&self) -> &str {
        self.listen.as_deref().unwrap_or(Self::DEFAULT_LISTEN)
    }

    /// Returns the configured `knfsd` thread count or [`Self::DEFAULT_THREADS`].
    pub fn threads(&self) -> u16 {
        self.threads.unwrap_or(Self::DEFAULT_THREADS)
    }

    /// Validates `[serve_nfs]` when `enabled` is true.
    pub fn validate(&self) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }
        if self.listen().is_empty() {
            return Err("serve_nfs.listen must be non-empty".to_owned());
        }
        if let Some(t) = self.threads
            && (t == 0 || t > Self::MAX_THREADS)
        {
            return Err(format!(
                "serve_nfs.threads must be between 1 and {}, got {t}",
                Self::MAX_THREADS
            ));
        }
        if let Some(0) = self.max_connections {
            return Err("serve_nfs.max_connections must be positive".to_owned());
        }
        if let Some(0) = self.runtime.memory_mib {
            return Err("serve_nfs.memory_mib must be positive".to_owned());
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ByteSize(pub u64);

impl ByteSize {
    /// Raw byte count.
    pub const fn bytes(self) -> u64 {
        self.0
    }

    /// Parses a byte size string with optional binary (`KiB`/`MiB`/`GiB`/`TiB`) or decimal
    /// (`KB`/`MB`/`GB`/`TB`/`B`) suffix.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        if s.is_empty() {
            return Err("byte size must not be empty".to_owned());
        }
        if let Ok(n) = s.parse::<u64>() {
            return Ok(Self(n));
        }
        let split = s
            .find(|c: char| !c.is_ascii_digit() && c != '.' && c != '_')
            .ok_or_else(|| format!("invalid byte size {raw:?}"))?;
        let num_str = s[..split].replace('_', "");
        let unit = s[split..].trim();
        let mult: u64 = match unit.to_ascii_lowercase().as_str() {
            "b" => 1,
            "k" | "kb" => 1_000,
            "m" | "mb" => 1_000_000,
            "g" | "gb" => 1_000_000_000,
            "t" | "tb" => 1_000_000_000_000,
            "kib" | "ki" => 1 << 10,
            "mib" | "mi" => 1 << 20,
            "gib" | "gi" => 1 << 30,
            "tib" | "ti" => 1 << 40,
            _ => return Err(format!("unknown byte size unit {unit:?} in {raw:?}")),
        };
        if let Ok(int) = num_str.parse::<u64>() {
            return int
                .checked_mul(mult)
                .map(Self)
                .ok_or_else(|| format!("byte size overflow in {raw:?}"));
        }
        let val: f64 = num_str.parse().map_err(|_| format!("invalid byte size {raw:?}"))?;
        if !val.is_finite() || val < 0.0 {
            return Err(format!("invalid byte size {raw:?}"));
        }
        let scaled = val * (mult as f64);
        if scaled > (u64::MAX as f64) {
            return Err(format!("byte size overflow in {raw:?}"));
        }
        Ok(Self(scaled.round() as u64))
    }
}

impl std::str::FromStr for ByteSize {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for ByteSize {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u64(self.0)
    }
}

impl<'de> Deserialize<'de> for ByteSize {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl serde::de::Visitor<'_> for Visitor {
            type Value = ByteSize;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a non-negative byte integer or size string like \"500GiB\"")
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(ByteSize(v))
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
                u64::try_from(v)
                    .map(ByteSize)
                    .map_err(|_| E::custom("byte size must be non-negative"))
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                ByteSize::parse(v).map_err(E::custom)
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

/// Per-disk or global headroom specification in TOML (`"5%"`, `"4GiB"`, or integer bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeadroomSpec(pub DiskHeadroom);

impl HeadroomSpec {
    /// Parses a headroom string (`"5%"` or byte size like `"4GiB"`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        if let Some(pct) = s.strip_suffix('%') {
            let pct: u64 = pct.parse().map_err(|_| format!("invalid headroom percent {raw:?}"))?;
            if pct >= 100 {
                return Err(format!("headroom percent must be < 100%, got {raw:?}"));
            }
            return Ok(Self(DiskHeadroom::Percent(pct)));
        }
        ByteSize::parse(s).map(|b| Self(DiskHeadroom::Bytes(b.0)))
    }
}

impl Serialize for HeadroomSpec {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            DiskHeadroom::Bytes(b) => serializer.serialize_u64(b),
            DiskHeadroom::Percent(p) => serializer.serialize_str(&format!("{p}%")),
        }
    }
}

impl<'de> Deserialize<'de> for HeadroomSpec {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl serde::de::Visitor<'_> for Visitor {
            type Value = HeadroomSpec;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("bytes (integer or \"4GiB\") or percentage string (\"5%\")")
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(HeadroomSpec(DiskHeadroom::Bytes(v)))
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
                u64::try_from(v)
                    .map(|b| HeadroomSpec(DiskHeadroom::Bytes(b)))
                    .map_err(|_| E::custom("headroom must be non-negative"))
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                HeadroomSpec::parse(v).map_err(E::custom)
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

/// TOML spelling of [`DiskPlacement`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlacementSpec {
    /// Normal read/write placement.
    #[default]
    ReadWrite,
    /// Stop placing new cells here while existing cells keep running.
    Drain,
    /// Refuse new cells, writes, and part-cache fills.
    ReadOnly,
}

impl From<PlacementSpec> for DiskPlacement {
    fn from(spec: PlacementSpec) -> Self {
        match spec {
            PlacementSpec::ReadWrite => Self::ReadWrite,
            PlacementSpec::Drain => Self::Drain,
            PlacementSpec::ReadOnly => Self::ReadOnly,
        }
    }
}

impl DiskEntryConfig {
    /// Effective human-readable ID for this disk entry (`id` if given, else `disk-<index>`).
    pub fn effective_id(&self, index: usize) -> String {
        self.id.clone().unwrap_or_else(|| format!("disk-{index}"))
    }

    /// Converts this entry's governance fields into a [`DiskPolicy`].
    pub fn to_policy(&self, index: usize, defaults: &DiskDefaultsConfig) -> DiskPolicy {
        DiskPolicy {
            id: Some(self.effective_id(index)),
            cap: self.cap.map(ByteSize::bytes),
            headroom: self.headroom.map(|h| h.0),
            cache_cap: self.cache_cap.map(ByteSize::bytes),
            dirty_budget: self.dirty_budget.or(defaults.dirty_budget).map(ByteSize::bytes),
            placement: self.placement.into(),
        }
    }
}

impl Config {
    /// Parses and validates a [`Config`] from a TOML string.
    pub fn from_toml_str(src: &str) -> Result<Self, String> {
        let cfg: Self = toml::from_str(src).map_err(|err| format!("parsing TOML config: {err}"))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Serializes this [`Config`] to a TOML string.
    pub fn to_toml_string(&self) -> Result<String, String> {
        toml::to_string_pretty(self).map_err(|err| format!("serializing TOML config: {err}"))
    }

    /// Reads, parses, and validates a [`Config`] from `path`.
    pub fn from_toml_file(path: &Path) -> Result<Self, String> {
        let bytes = host_fs::read(path)
            .map_err(|err| format!("reading config {}: {err}", path.display()))?;
        let content = String::from_utf8(bytes)
            .map_err(|err| format!("config {} is not valid UTF-8: {err}", path.display()))?;
        Self::from_toml_str(&content).map_err(|err| format!("in config {}: {err}", path.display()))
    }

    /// Validates cross-field invariants (distinct disk IDs and paths, positive caps, non-zero
    /// placement token when specified, valid log format, valid fast WAL and GC settings, etc.).
    pub fn validate(&self) -> Result<(), String> {
        if let Some(0) = self.daemon.token {
            return Err("daemon.token must be non-zero".to_owned());
        }
        if let Some(0) = self.daemon.events_poll_ms {
            return Err("daemon.events_poll_ms must be positive".to_owned());
        }
        if let Some(0) = self.daemon.pager_threads {
            return Err("daemon.pager_threads must be positive".to_owned());
        }
        if let Some(0) = self.bucket.threads {
            return Err("bucket.threads must be positive".to_owned());
        }
        if let Some(cap) = self.disk.cap
            && cap.bytes() == 0
        {
            return Err("disk.cap must be positive".to_owned());
        }
        if let Some(cap) = self.disk.cache_cap
            && cap.bytes() == 0
        {
            return Err("disk.cache_cap must be positive".to_owned());
        }
        if let Some(budget) = self.disk.dirty_budget
            && budget.bytes() == 0
        {
            return Err("disk.dirty_budget must be positive".to_owned());
        }
        let mut seen_ids = HashSet::new();
        let mut seen_paths = HashSet::new();
        for (i, disk) in self.disks.iter().enumerate() {
            if disk.path.as_os_str().is_empty() {
                return Err(format!("disks[{i}].path must not be empty"));
            }
            let id = disk.effective_id(i);
            if id.is_empty() {
                return Err(format!("disks[{i}].id must not be empty"));
            }
            if !seen_ids.insert(id.clone()) {
                return Err(format!("duplicate disk id {id:?}"));
            }
            if !seen_paths.insert(disk.path.clone()) {
                return Err(format!("duplicate disk path {}", disk.path.display()));
            }
            if let Some(cap) = disk.cap
                && cap.bytes() == 0
            {
                return Err(format!("disks[{i}] ({id}): cap must be positive"));
            }
            if let Some(cap) = disk.cache_cap
                && cap.bytes() == 0
            {
                return Err(format!("disks[{i}] ({id}): cache_cap must be positive"));
            }
            if let Some(budget) = disk.dirty_budget
                && budget.bytes() == 0
            {
                return Err(format!("disks[{i}] ({id}): dirty_budget must be positive"));
            }
        }
        if let Some(site) = &self.peers.site {
            if site.is_empty() {
                return Err(
                    "peers.site must be non-empty when set (omit for the default unscoped site)"
                        .to_owned(),
                );
            }
            validate_site_label(site)?;
        }
        if !self.peers.peers.is_empty() && self.peers.address.is_none() {
            return Err("peers.peers is set, but peers.address is unset".to_owned());
        }
        if self.peers.insecure_disable_mtls && self.peers.tls_dir.is_some() {
            return Err("peers.insecure_disable_mtls is set, but so is peers.tls_dir: choose one"
                .to_owned());
        }
        if let Some(0) = self.peers.migration_idle_secs {
            return Err("peers.migration_idle_secs must be positive".to_owned());
        }
        if let Some(fmt) = &self.telemetry.log_format
            && !matches!(fmt.as_str(), "text" | "json")
        {
            return Err(format!("telemetry.log_format must be \"text\" or \"json\", got {fmt:?}"));
        }
        if let Some(rps) = self.gc.max_requests_per_second
            && (!rps.is_finite() || rps <= 0.0)
        {
            return Err(format!(
                "gc.max_requests_per_second must be finite and positive, got {rps:?}"
            ));
        }
        self.cas.validate()?;
        self.serve_9p.validate()?;
        self.serve_nfs.validate()?;
        self.fuse.validate()?;
        self.wal.validate()?;
        self.validate_bucket_overrides()?;
        Ok(())
    }

    /// Validates `[buckets.<N>]` overrides so raw secrets cannot be placed in TOML and
    /// misspelled/unrecognized keys fail hard instead of being silently ignored (review 424 #2645).
    fn validate_bucket_overrides(&self) -> Result<(), String> {
        const DISALLOWED_SECRETS: &[&str] = &[
            "CLADEFS_MASTER_KEY",
            "CLADEFS_KMS_OPENBAO_TOKEN",
            "CLADEFS_KMS_GCP_TOKEN",
            "CLADEFS_KMS_AZURE_TOKEN",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SESSION_TOKEN",
            "AWS_TOKEN",
            "SECRET_ACCESS_KEY",
            "SESSION_TOKEN",
            "TOKEN",
            "AWS_CONTAINER_AUTHORIZATION_TOKEN",
            "GOOGLE_SERVICE_ACCOUNT_KEY",
            "SERVICE_ACCOUNT_KEY",
            "GOOGLE_BEARER_TOKEN",
            "AZURE_STORAGE_ACCOUNT_KEY",
            "AZURE_STORAGE_ACCESS_KEY",
            "AZURE_STORAGE_MASTER_KEY",
            "ACCOUNT_KEY",
            "ACCESS_KEY",
            "MASTER_KEY",
            "AZURE_STORAGE_SAS_KEY",
            "AZURE_STORAGE_SAS_TOKEN",
            "SAS_KEY",
            "SAS_TOKEN",
            "AZURE_STORAGE_TOKEN",
            "AZURE_STORAGE_BEARER_TOKEN",
            "BEARER_TOKEN",
            "AZURE_CLIENT_SECRET",
            "AZURE_STORAGE_CLIENT_SECRET",
            "AZURE_STORAGE_CONNECTION_STRING",
            "CONNECTION_STRING",
        ];
        for (&num, ov) in &self.buckets {
            for key in ov.env.keys() {
                let upper = key.to_ascii_uppercase();
                if DISALLOWED_SECRETS.contains(&upper.as_str()) {
                    return Err(format!(
                        "[buckets.{num}].{key}: raw secrets are forbidden in TOML; inject via \
                         CLADEFSD_BUCKET_{num}_{upper} environment variable or a *_FILE path"
                    ));
                }
                if !ALLOWED_BUCKET_OVERRIDE_KEYS.contains(&upper.as_str()) {
                    return Err(format!(
                        "[buckets.{num}].{key}: unknown or unsupported per-bucket TOML override"
                    ));
                }
            }
        }
        Ok(())
    }

    /// Validates that this config has everything `cladefsd` requires to boot (at least one managed
    /// disk, home bucket URL, and non-zero placement token).
    pub fn validate_for_daemon(&self) -> Result<(), String> {
        self.validate()?;
        if self.disks.is_empty() {
            return Err("at least one [[disks]] entry is required for cladefsd".to_owned());
        }
        if self.bucket.url.as_deref().is_none_or(str::is_empty) {
            return Err("bucket.url is required for cladefsd".to_owned());
        }
        if self.daemon.token.is_none_or(|t| t == 0) {
            return Err("daemon.token (non-zero) is required for cladefsd".to_owned());
        }
        Ok(())
    }

    /// Returns the effective control socket path for `cladefsctl`.
    pub fn control_socket(&self) -> Option<&Path> {
        self.ctl.control_socket.as_deref().or(self.daemon.control_socket.as_deref())
    }

    /// Returns the structured KMS and per-bucket `[buckets.<N>]` overrides from this TOML file as
    /// `(NAME, VALUE)` pairs for layering over ambient cloud/secret environment variables inside
    /// `extent_keys::kms::Vars` and `bucket_cell::object_bucket::Registered` — never mutating the
    /// process environment.
    pub fn kms_and_bucket_vars(&self) -> Vec<(String, String)> {
        let mut vars = Vec::new();
        let mut set = |k: &str, v: &str| vars.push((k.to_owned(), v.to_owned()));
        for (num, ov) in &self.buckets {
            for (k, v) in &ov.env {
                let key = format!("CLADEFSD_BUCKET_{num}_{}", k.to_ascii_uppercase());
                set(&key, v);
            }
        }
        if let Some(url) = &self.kms.url {
            set("CLADEFS_KMS", url);
        }
        if let Some(file) = &self.kms.master_key_file {
            set("CLADEFS_MASTER_KEY_FILE", &file.to_string_lossy());
        }
        if let Some(file) = &self.kms.openbao_token_file {
            set("CLADEFS_KMS_OPENBAO_TOKEN_FILE", &file.to_string_lossy());
        }
        if !self.kms.allowed_hosts.is_empty() {
            set("CLADEFSD_KMS_HOSTS", &self.kms.allowed_hosts.join(","));
        }
        if !self.kms.allowed_gcp_projects.is_empty() {
            set("CLADEFSD_KMS_GCP_PROJECTS", &self.kms.allowed_gcp_projects.join(","));
        }
        if !self.kms.allowed_aws_accounts.is_empty() {
            set("CLADEFSD_KMS_AWS_ACCOUNTS", &self.kms.allowed_aws_accounts.join(","));
        }
        if let Some(allow_local) = self.kms.allow_local {
            set("CLADEFSD_KMS_LOCAL", if allow_local { "1" } else { "" });
        }
        vars
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_toml_with_per_disk_caps_and_kms_allowlists() {
        let raw = r#"
[daemon]
vm_socket = "/run/cladefsd/vm.sock"
control_socket = "/run/cladefsd/control.sock"
token = 42
drain_secs = 90
events_poll_ms = 5000
pager_threads = 4

[bucket]
url = "s3://prod-cladefs/v1"
upload_memory = "512MiB"
zstd_level = 3
threads = 8

[buckets.2]
aws_region = "eu-west-1"

[kms]
url = "aws-kms://us-east-1"
openbao_token_file = "/run/credentials/openbao-token"
allowed_hosts = ["vault.internal:8200"]
allowed_gcp_projects = ["my-gcp-project"]
allowed_aws_accounts = ["123456789012"]
allow_local = false

[memory]
headroom = "2GiB"
floor = "512MiB"

[disk]
cap = "2TiB"
headroom = "5%"
cache_cap = "1TiB"
dirty_budget = "128MiB"
ephemeral_journal = "/var/lib/cladefsd/ephemeral"

[[disks]]
id = "os-nvme"
path = "/mnt/nvme0/cladefsd"
cap = "500GiB"
headroom = "15%"
cache_cap = "200GiB"
dirty_budget = "64MiB"
placement = "read_write"

[[disks]]
id = "scratch-nvme"
path = "/mnt/nvme1/cladefsd"
cap = "1.5TiB"
placement = "drain"

[peers]
address = "10.0.0.1:9185"
peers = ["10.0.0.2:9185"]
tls_dir = "/etc/cladefs/peer-tls"
migration_idle_secs = 120

[telemetry]
metrics = "127.0.0.1:9184"
zpages = "off"
log_level = "info"
log_format = "json"

[gc]
report_file = "/var/lib/cladefs/gc-report.json"
max_requests_per_second = 250.5
max_refused_passes = 3

[cas]
enabled = true
prefix = "builds/cas/"
disk = "scratch-nvme"
disk_bytes = "64GiB"
pack_bytes = "16MiB"
flush_ms = 2000
"#;
        let cfg = Config::from_toml_str(raw).unwrap();
        cfg.validate_for_daemon().unwrap();
        assert_eq!(cfg.cas.prefix(), "builds/cas/");
        assert_eq!(cfg.cas.disk_bytes, Some(ByteSize(64 << 30)));
        assert_eq!(cfg.daemon.token, Some(42));
        assert_eq!(cfg.daemon.pager_threads, Some(4));
        assert_eq!(cfg.bucket.threads, Some(8));
        assert_eq!(cfg.bucket.upload_memory, Some(ByteSize(512 << 20)));
        assert_eq!(cfg.kms.allowed_gcp_projects, vec!["my-gcp-project"]);
        assert_eq!(cfg.kms.allowed_aws_accounts, vec!["123456789012"]);
        assert_eq!(
            cfg.kms.openbao_token_file.as_deref(),
            Some(Path::new("/run/credentials/openbao-token"))
        );
        assert_eq!(cfg.gc.max_requests_per_second, Some(250.5));
        assert_eq!(cfg.gc.max_refused_passes, Some(3));
        assert_eq!(cfg.disk.cap, Some(ByteSize(2 << 40)));
        assert_eq!(cfg.disk.headroom, Some(HeadroomSpec(DiskHeadroom::Percent(5))));
        assert_eq!(cfg.disks.len(), 2);
        let p0 = cfg.disks[0].to_policy(0, &cfg.disk);
        assert_eq!(p0.id.as_deref(), Some("os-nvme"));
        assert_eq!(p0.cap, Some(500 << 30));
        assert_eq!(p0.headroom, Some(DiskHeadroom::Percent(15)));
        assert_eq!(p0.cache_cap, Some(200 << 30));
        assert_eq!(p0.dirty_budget, Some(64 << 20));
        assert_eq!(p0.placement, DiskPlacement::ReadWrite);
        let p1 = cfg.disks[1].to_policy(1, &cfg.disk);
        assert_eq!(p1.cap, Some(1536 << 30));
        assert_eq!(p1.dirty_budget, Some(128 << 20));
        assert_eq!(p1.placement, DiskPlacement::Drain);
    }

    #[test]
    fn rejects_unknown_fields_inline_master_key_and_invalid_configs() {
        assert!(Config::from_toml_str("bogus_key = 1\n").is_err());
        assert!(Config::from_toml_str("[kms]\nmaster_key = \"aa\"\n").is_err());
        assert!(Config::from_toml_str("[daemon]\ntoken = 0\n").is_err());
        assert!(
            Config::from_toml_str(
                "[[disks]]\nid = \"a\"\npath = \"/d1\"\n[[disks]]\nid = \"a\"\npath = \"/d2\"\n"
            )
            .is_err()
        );
        assert!(Config::from_toml_str("[[disks]]\npath = \"/d1\"\ncap = 0\n").is_err());
        assert!(Config::from_toml_str("[disk]\nheadroom = \"100%\"\n").is_err());
        assert!(Config::from_toml_str("[gc]\nmax_requests_per_second = 0.0\n").is_err());
    }

    #[test]
    fn omitting_disk_table_keeps_part_cache_enabled_by_default() {
        let omitted = Config::from_toml_str(
            r#"
[daemon]
vm_socket = "/run/cladefsd/vm.sock"
token = 1

[bucket]
url = "file:///tmp/bucket"

[[disks]]
path = "/mnt/nvme0/cladefsd"
"#,
        )
        .unwrap();
        assert!(omitted.disk.part_cache);

        let disabled = Config::from_toml_str(
            r#"
[disk]
part_cache = false
"#,
        )
        .unwrap();
        assert!(!disabled.disk.part_cache);
    }

    #[test]
    fn bucket_overrides_reject_raw_secrets_and_unknown_keys() {
        // Non-secret routing/KMS keys are accepted.
        let ok = Config::from_toml_str(
            r#"
[buckets.2]
AWS_REGION = "eu-west-1"
AWS_ENDPOINT_URL_STS = "https://sts.eu-west-1.amazonaws.com"
GOOGLE_CLOUD_QUOTA_PROJECT = "my-quota-proj"
AZURE_AUTHORITY_HOST = "https://login.microsoftonline.com/"
CLADEFS_KMS = "aws-kms://eu-west-1?key=alias/cladefs-tenant-{tenant}"
"#,
        )
        .unwrap();
        assert_eq!(ok.buckets[&2].env["AWS_REGION"], "eu-west-1");
        assert!(
            Config::from_toml_str("[buckets.2]\nAWS_S3_ADDRESSING_STYLE = \"path\"\n").is_err()
        );

        // Raw secrets are refused with guidance pointing to CLADEFSD_BUCKET_<N>_*.
        for secret in [
            "CLADEFS_MASTER_KEY",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SESSION_TOKEN",
            "CLADEFS_KMS_OPENBAO_TOKEN",
        ] {
            let err = Config::from_toml_str(&format!("[buckets.2]\n{secret} = \"secret\"\n"))
                .unwrap_err();
            assert!(
                err.contains(&format!("CLADEFSD_BUCKET_2_{secret}")),
                "expected env-var guidance for {secret}: {err}"
            );
        }

        // Unknown / misspelled keys are refused rather than silently dropped.
        let typo = Config::from_toml_str(
            r#"
[buckets.2]
AWS_REGINO = "eu-west-1"
"#,
        )
        .unwrap_err();
        assert!(typo.contains("AWS_REGINO") && typo.contains("unknown"), "{typo}");
    }

    #[test]
    fn memory_disk_private_bytes_parses_and_roundtrips() {
        let cfg = Config::from_toml_str(
            r#"
[memory]
bytes = "8GiB"
disk_private_bytes = "4GiB"
"#,
        )
        .unwrap();
        assert_eq!(cfg.memory.bytes, Some(ByteSize(8 << 30)));
        assert_eq!(cfg.memory.disk_private_bytes, Some(ByteSize(4 << 30)));

        let eager = Config::from_toml_str(
            r#"
[memory]
disk_private_bytes = "0"
"#,
        )
        .unwrap();
        assert_eq!(eager.memory.disk_private_bytes, Some(ByteSize(0)));
    }

    /// board 15894: a CAS prefix is a relative key prefix of its own, apart from cladefs's cells
    /// and records; its sizes within what a pack and a call carry.
    #[test]
    fn cas_prefixes_and_sizes_are_checked() {
        let with = |cas: &str| Config::from_toml_str(&format!("[cas]\nenabled = true\n{cas}"));
        for refused in [
            "prefix = \"\"",
            "prefix = \"/\"",
            "prefix = \"cas\"",
            "prefix = \"/cas/\"",
            "prefix = \"a//b/\"",
            "prefix = \"../cas/\"",
            "prefix = \"cas/./x/\"",
            "prefix = \"ca s/\"",
            "prefix = \"tenants/\"",
            "prefix = \"tenants/cas/\"",
            "prefix = \"ephemeral-cas/\"",
            "prefix = \"formats/\"",
            "pack_bytes = 1048575",
            "pack_bytes = 268435457",
            "large_blob_bytes = 65535",
            "large_blob_bytes = 50331649",
            "disk_bytes = 67108863",
            "flush_ms = 0",
            "flush_ms = 86400001",
            "flush_ms = 18446744073709551615",
            "manifest_secs = 0",
            "manifest_secs = 86401",
            "manifest_secs = 18446744073709551615",
            "index_entries = 1023",
        ] {
            assert!(with(refused).and_then(|cfg| cfg.validate()).is_err(), "{refused}");
        }
        // A prefix one byte past the longest, whose packs' keys no reader would take.
        let longest = format!("{}/", "p".repeat(CasConfig::MAX_PREFIX - 1));
        let past = format!("{}/", "p".repeat(CasConfig::MAX_PREFIX));
        assert!(with(&format!("prefix = {past:?}")).and_then(|cfg| cfg.validate()).is_err());
        with(&format!("prefix = {longest:?}")).unwrap().validate().unwrap();
        for taken in [
            "",
            "prefix = \"_cas/\"",
            "prefix = \"a/b-c.d_e/\"",
            "pack_bytes = 1048576",
            "pack_bytes = 268435456",
            "large_blob_bytes = 50331648",
            "push_below_bytes = 0",
            "index_entries = 1024",
            "flush_ms = 86400000",
            "manifest_secs = 86400",
        ] {
            let cfg = with(taken).unwrap();
            cfg.validate().unwrap_or_else(|err| panic!("{taken}: {err}"));
        }
        // Not enabled, nothing of it is checked: a section kept for later.
        let off = Config::from_toml_str("[cas]\nprefix = \"tenants/\"\n").unwrap();
        off.validate().unwrap();
    }

    #[test]
    fn serve_nfs_section_parses_and_validates() {
        let cfg = Config::from_toml_str(
            r#"
[serve_nfs]
enabled = true
listen = "127.0.0.1:2049"
threads = 8
max_connections = 32
guest_nfsd_bin = "/opt/cladefs-nfsd"
node_bin = "/opt/node"
unkernel_dir = "/opt/unkernel"
kernel = "/opt/vmlinux"
initrd = "/opt/base.cpio"
worker_script = "/opt/legacy-worker.mjs"
addon_path = "/opt/legacy-addon.node"
memory_mib = 512
"#,
        )
        .unwrap();
        cfg.validate().unwrap();
        assert!(cfg.serve_nfs.enabled);
        assert_eq!(cfg.serve_nfs.listen(), "127.0.0.1:2049");
        assert_eq!(cfg.serve_nfs.threads(), 8);
        assert_eq!(cfg.serve_nfs.max_connections, Some(32));
        assert_eq!(
            cfg.serve_nfs.guest_nfsd_bin.as_deref(),
            Some(std::path::Path::new("/opt/cladefs-nfsd"))
        );
        assert_eq!(cfg.serve_nfs.runtime.memory_mib, Some(512));

        for bad in [
            "listen = \"\"",
            "threads = 0",
            "threads = 65",
            "max_connections = 0",
            "memory_mib = 0",
        ] {
            let res = Config::from_toml_str(&format!("[serve_nfs]\nenabled = true\n{bad}\n"))
                .and_then(|parsed| parsed.validate().map(|()| parsed));
            assert!(res.is_err(), "expected error for {bad}");
        }

        // Disabled section is not validated.
        let disabled = Config::from_toml_str("[serve_nfs]\nthreads = 0\n").unwrap();
        disabled.validate().unwrap();
    }

    /// `[fuse].mode` is octal permission bits alone: anything else, set-id and sticky bits among
    /// them, is refused rather than taken for something it isn't.
    #[test]
    fn fuse_mode_is_octal_permission_bits() {
        let mode = |text: &str| {
            Config::from_toml_str(&format!("[fuse]\nmode = {text:?}\n"))
                .and_then(|cfg| cfg.validate().map(|()| cfg))
                .and_then(|cfg| cfg.fuse.mode())
        };
        assert_eq!(Config::from_toml_str("").unwrap().fuse.mode(), Ok(0o644));
        assert_eq!(mode("0600"), Ok(0o600));
        assert_eq!(mode("640"), Ok(0o640));
        assert_eq!(mode("0o777"), Ok(0o777));
        assert_eq!(mode("0"), Ok(0));
        for bad in ["", "0o", "0800", "1777", "4755", "07777", "rw-r--r--", "-1", "00000"] {
            assert!(mode(bad).is_err(), "{bad:?} refused");
        }
    }

    #[test]
    fn wal_section_parses_and_validates() {
        let cfg = Config::from_toml_str(
            r#"
[wal]
dir = "/var/lib/cladefsd/wal"
segment_bytes = "64MiB"
preallocate_segments = 4
max_bytes = "512MiB"
"#,
        )
        .unwrap();
        assert_eq!(cfg.wal.dir.as_deref(), Some(Path::new("/var/lib/cladefsd/wal")));
        assert_eq!(cfg.wal.segment_bytes, Some(ByteSize(64 << 20)));
        assert_eq!(cfg.wal.preallocate_segments, Some(4));
        assert_eq!(cfg.wal.max_bytes, Some(ByteSize(512 << 20)));

        for bad in [
            "dir = \"\"",
            "segment_bytes = 4096",
            "segment_bytes = 65537",
            "segment_bytes = \"2GiB\"",
            "preallocate_segments = 65",
            "max_bytes = 0",
            "max_bytes = \"32MiB\"",
            "segment_bytes = \"128MiB\"\nmax_bytes = \"64MiB\"",
        ] {
            let res = Config::from_toml_str(&format!("[wal]\n{bad}\n"));
            assert!(res.is_err(), "expected wal config error for {bad}");
        }
    }
}
