// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Bucket URLs, provider options and object store construction.

use super::*;

/// Decodes `%XX` percent-escapes emitted by `object_store::path::Path::from` back into raw
/// `Bucket` key strings (leaving `%2F`/`%2f` intact so an encoded slash cannot split a segment;
/// board 16138).
pub(crate) fn decode_object_path(raw: &str) -> String {
    if !raw.contains('%') {
        return raw.to_owned();
    }
    let hex = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2]))
        {
            let decoded = (hi << 4) | lo;
            if decoded != b'/' {
                out.push(decoded);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out)
        .unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned())
}

/// The object store at `url`, as [`ObjectBucket::from_url`] reaches it, and the prefix the URL
/// names in it: for tests that put themselves between a backend and its objects. cladefs: a
/// degraded one, if the environment says so (`CLADEFS_BUCKET_LATENCY_MS`, `CLADEFS_BUCKET_FAULTS`:
/// [`crate::faults`]): an object store as far as a host's own may be, as the sandbox team's RustFS,
/// 25 ms away, which made Fxfs's commits wait (TASK-61, TASK-62), or one failing for a while
/// (TASK-330.3).
pub fn object_store_at(url: &str) -> Result<(Arc<dyn ObjectStore>, String), String> {
    let options = resolve_option_values(
        env_bucket_options().into_iter().filter(|(name, _)| unnumbered(name) == name.as_str()),
    )?;
    object_store_with(url, options, &Client::DEFAULT)
}

/// The object store at `url`, configured by `options` as `object_store::parse_url_opts` would
/// configure it, but for its HTTP client: `client`'s, cladefs's own (TASK-205).
pub(crate) fn object_store_with<V: AsRef<str>>(
    url: &str,
    options: impl IntoIterator<Item = (String, V)>,
    client: &Client,
) -> Result<(Arc<dyn ObjectStore>, String), String> {
    let Reached { objects, prefix, .. } = reach(url, options, client)?;
    Ok((objects, prefix))
}

/// cladefs: a backend as it lists a level of keys a page a request, if it does
/// ([`ObjectBucket::paged`]).
pub(super) type Pages = Option<Arc<dyn PaginatedListStore>>;

/// cladefs: what a bucket's URL reaches ([`reach`]).
pub(crate) struct Reached {
    pub objects: Arc<dyn ObjectStore>,
    /// Sibling cloud store with `max_retries = 0` for [`ObjectBucket::put_once`].
    pub no_retry: Option<Arc<dyn ObjectStore>>,
    /// The same backend, which lists a level of keys a page a request, if it does: S3's, GCS's and
    /// Azure's, degraded as its objects are if they are ([`crate::faults::FaultyPages`]).
    pub pages: Pages,
    /// The prefix the URL names in it.
    pub prefix: String,
    /// cladefs: how far apart its backend takes writes of one key ([`Rewrites`], TASK-690): GCS's
    /// [`GCS_REWRITE_EVERY`], or a degraded backend's that refuses them faster
    /// ([`crate::faults::Fault::rewrite_every`]).
    pub rewrite_every: std::time::Duration,
    /// cladefs: its clock, as it dates objects (board 8467): the host's, of files and memory; of a
    /// cloud's, as its responses date them.
    pub clock: Clock,
    /// Effective resolved cloud destination bound into CAS `.origin` markers (board 16098).
    pub origin_endpoint: String,
    /// Pre-board-16098 legacy endpoint string for formatted-bucket `.origin` upgrades (review 595
    /// #3761).
    pub legacy_origin_endpoint: String,
    /// Backend-specific streaming create-if-absent handler (board 15908).
    pub file_create: FileCreate,
}

/// Whether `name` (case-insensitive) is a configuration option recognized by one of the cloud
/// `object_store` builders (S3, GCS, Azure): what [`Registered`] retains from the process
/// environment (board 9684), excluding unrelated secrets (`CLADEFS_MASTER_KEY`, KMS tokens, etc.).
pub(super) fn is_bucket_option(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.parse::<object_store::aws::AmazonS3ConfigKey>().is_ok()
        || lower.parse::<object_store::gcp::GoogleConfigKey>().is_ok()
        || lower == crate::gcs::ZONAL_OPTION
        || lower.parse::<object_store::azure::AzureConfigKey>().is_ok()
}

/// Additional `object_store`-specific S3/GCS/Azure credential option names beyond
/// `extent_keys::kms::vars`'s cloud credential groups (board 9684, hotbed review 117): any
/// variable in a cloud's group set by a numbered bucket replaces the host's variables in that
/// group as a whole. Shared aliases (such as `TOKEN` and `SKIP_SIGNATURE`) appear in every cloud
/// group that accepts them so overriding any cloud drops its shared host aliases too.
pub(super) const S3_EXTRA_CREDENTIAL_VARS: &[&str] = &[
    "ACCESS_KEY_ID",
    "SECRET_ACCESS_KEY",
    "SESSION_TOKEN",
    "AWS_TOKEN",
    "TOKEN",
    "AWS_SKIP_SIGNATURE",
    "SKIP_SIGNATURE",
    "AWS_DEFAULT_PROFILE",
    "AWS_METADATA_ENDPOINT",
    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
];

pub(super) const GCS_EXTRA_CREDENTIAL_VARS: &[&str] = &[
    "SERVICE_ACCOUNT",
    "SERVICE_ACCOUNT_PATH",
    "SERVICE_ACCOUNT_KEY",
    "GOOGLE_SERVICE_ACCOUNT",
    "GOOGLE_SERVICE_ACCOUNT_PATH",
    "GOOGLE_SERVICE_ACCOUNT_KEY",
    "APPLICATION_CREDENTIALS",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "GOOGLE_BEARER_TOKEN",
    "GOOGLE_SKIP_SIGNATURE",
    "SKIP_SIGNATURE",
];

pub(super) const AZURE_EXTRA_CREDENTIAL_VARS: &[&str] = &[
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
    "TOKEN",
    "AZURE_STORAGE_CLIENT_ID",
    "AZURE_STORAGE_CLIENT_SECRET",
    "AZURE_STORAGE_TENANT_ID",
    "AZURE_STORAGE_AUTHORITY_HOST",
    "AZURE_STORAGE_CONNECTION_STRING",
    "CONNECTION_STRING",
    "AZURE_USE_AZURE_CLI",
    "AZURE_SKIP_SIGNATURE",
    "SKIP_SIGNATURE",
    "AZURE_MSI_ENDPOINT",
    "AZURE_MSI_RESOURCE_ID",
    "AZURE_OBJECT_ID",
    "AZURE_FEDERATED_TOKEN_FILE",
    "AZURE_USE_WORKLOAD_IDENTITY",
];

pub(super) const AWS_GROUP: u8 = 1 << 0;
pub(super) const GCP_GROUP: u8 = 1 << 1;
pub(super) const AZURE_GROUP: u8 = 1 << 2;

/// Bitmask of cloud credential groups (`AWS_GROUP`, `GCP_GROUP`, `AZURE_GROUP`) that recognize
/// `name` (case-insensitive). A shared alias like `TOKEN` or `SKIP_SIGNATURE` sets every cloud's
/// bit that accepts it (hotbed review 117).
pub(super) fn credential_groups(name: &str) -> u8 {
    let contains = |list: &[&str]| list.iter().any(|var| var.eq_ignore_ascii_case(name));
    let mut mask = 0;
    if contains(AWS_CREDENTIAL_VARS) || contains(S3_EXTRA_CREDENTIAL_VARS) {
        mask |= AWS_GROUP;
    }
    if contains(GCP_CREDENTIAL_VARS) || contains(GCS_EXTRA_CREDENTIAL_VARS) {
        mask |= GCP_GROUP;
    }
    if contains(AZURE_CREDENTIAL_VARS) || contains(AZURE_EXTRA_CREDENTIAL_VARS) {
        mask |= AZURE_GROUP;
    }
    mask
}

/// Whether a numbered bucket's own variable `ours` replaces the host's `theirs`: same name
/// (case-insensitive) or overlapping cloud credential group (board 9684, hotbed review 117).
pub(super) fn replaces_host_option(ours: &str, theirs: &str) -> bool {
    ours.eq_ignore_ascii_case(theirs) || (credential_groups(ours) & credential_groups(theirs)) != 0
}

/// A retained bucket-option value: valid UTF-8 wrapped in [`Zeroizing`], or `Invalid(env_name)`
/// recording that a recognized variable held non-UTF-8 bytes so opening a bucket selecting it
/// fails explicitly instead of silently falling back to host credentials (hotbed review 117).
#[derive(Clone)]
pub(super) enum OptionValue {
    Valid(Zeroizing<String>),
    Invalid(String),
}

/// Filters `(OsString, OsString)` environment pairs down to recognized bucket-option variables
/// (host and `CLADEFSD_BUCKET_<N>_*`), zeroizing secret bytes and marking non-UTF-8 values as
/// [`OptionValue::Invalid`] so they are refused rather than silently dropped (board 9684,
/// hotbed review 117).
pub(super) fn filter_os_bucket_options(
    vars: impl IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
) -> Vec<(String, OptionValue)> {
    let mut kept = Vec::new();
    for (name, value) in vars {
        let Some(name) = name.to_str().filter(|name| is_bucket_option(unnumbered(name))) else {
            continue;
        };
        match value.into_string() {
            Ok(text) => kept.push((name.to_owned(), OptionValue::Valid(Zeroizing::new(text)))),
            Err(non_utf8) => {
                // Scrub raw secret bytes, then retain a sentinel so opening a bucket that selects
                // this variable refuses it instead of falling back to host credentials.
                drop(Zeroizing::new(non_utf8.into_encoded_bytes()));
                kept.push((name.to_owned(), OptionValue::Invalid(name.to_owned())));
            }
        }
    }
    kept
}

/// Reads only bucket-option variables (host and `CLADEFSD_BUCKET_<N>_*`) from the process
/// environment, wrapping values in [`Zeroizing`] so secrets are scrubbed on drop (board 9684).
pub(super) fn env_bucket_options() -> Vec<(String, OptionValue)> {
    filter_os_bucket_options(node_local::env::vars_os())
}

/// Resolves selected [`OptionValue`] entries to UTF-8 strings, failing if any selected option
/// carried non-UTF-8 bytes (hotbed review 117).
pub(super) fn resolve_option_values(
    vars: impl IntoIterator<Item = (String, OptionValue)>,
) -> Result<Vec<(String, Zeroizing<String>)>, String> {
    let mut resolved = Vec::new();
    for (name, value) in vars {
        match value {
            OptionValue::Valid(text) => resolved.push((name, text)),
            OptionValue::Invalid(env_name) => {
                return Err(format!("{env_name}: value is not valid UTF-8"));
            }
        }
    }
    Ok(resolved)
}

/// cladefs: opens other buckets by the registry of buckets (TASK-633.3, TASK-633.4): the bucket
/// numbered `number`, as the registry copy in the home bucket's root records it, or, for one that
/// copy lacks, the root bucket's registry, the authority; at its URL, with the options `vars` give
/// it ([`numbered_options`]), refused unless its identity is the one recorded
/// ([`crate::Error::Mismatched`]); `NoBucket` for a number no registry records.
///
/// Retains only bucket-option variables in a shared zeroized snapshot (`Arc`), never unrelated
/// process secrets (board 9684).
#[derive(Clone)]
pub struct Registered {
    pub(super) vars: Arc<[(String, OptionValue)]>,
    #[cfg(test)]
    pub(super) test_stores: Arc<std::collections::HashMap<String, Arc<dyn ObjectStore>>>,
}

impl std::fmt::Debug for Registered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.vars.iter().map(|(name, _)| name)).finish()
    }
}

impl Registered {
    /// Buckets opened with `vars`' options: the environment's, for a host
    /// ([`Registered::from_env`]). Retains only variables bucket options read, zeroized on drop.
    pub fn new(vars: impl IntoIterator<Item = (String, String)>) -> Self {
        let filtered: Vec<(String, OptionValue)> = vars
            .into_iter()
            .filter_map(|(name, value)| {
                let value = Zeroizing::new(value);
                is_bucket_option(unnumbered(&name)).then_some((name, OptionValue::Valid(value)))
            })
            .collect();
        Self {
            vars: filtered.into(),
            #[cfg(test)]
            test_stores: Arc::default(),
        }
    }

    pub fn from_env() -> Self {
        Self {
            vars: env_bucket_options().into(),
            #[cfg(test)]
            test_stores: Arc::default(),
        }
    }

    /// Combines ambient cloud bucket-option environment variables (`AWS_*`, `GOOGLE_*`, `AZURE_*`,
    /// `CLADEFSD_BUCKET_<N>_*`) with structured per-bucket `[buckets.<N>]` overrides from
    /// [`cladefs_config::Config`], without mutating the process environment.
    pub fn from_config_and_env(cfg: &cladefs_config::Config) -> Self {
        Self::from_config_and_vars(cfg, [])
    }

    /// Combines ambient cloud bucket-option environment variables with caller-supplied extra
    /// `(NAME, VALUE)` credential/option pairs (e.g. from a per-mount `cladefsd.env`) and
    /// structured `[buckets.<N>]` overrides from [`cladefs_config::Config`], without mutating the
    /// process environment.
    pub fn from_config_and_vars(
        cfg: &cladefs_config::Config,
        extra: impl IntoIterator<Item = (String, String)>,
    ) -> Self {
        let mut vars = env_bucket_options();
        for (name, value) in extra.into_iter().chain(cfg.kms_and_bucket_vars()) {
            let value = Zeroizing::new(value);
            if is_bucket_option(unnumbered(&name)) {
                vars.push((name, OptionValue::Valid(value)));
            }
        }
        Self {
            vars: vars.into(),
            #[cfg(test)]
            test_stores: Arc::default(),
        }
    }

    #[cfg(test)]
    pub(super) fn from_os_vars(
        vars: impl IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
    ) -> Self {
        Self { vars: filter_os_bucket_options(vars).into(), test_stores: Arc::default() }
    }

    /// Opens the bucket at `url` using the host's unnumbered options in this shared snapshot.
    pub fn open_url(&self, url: &str) -> Result<ObjectBucket, String> {
        let options = resolve_option_values(
            self.vars
                .iter()
                .filter(|(name, _)| unnumbered(name) == name.as_str())
                .map(|(name, value)| (name.clone(), value.clone())),
        )?;
        Ok(ObjectBucket::reached(reach(url, options, &Client::DEFAULT)?))
    }

    /// Opens the bucket numbered `number` at `url` using this shared snapshot.
    pub fn open_url_numbered(&self, url: &str, number: u16) -> Result<ObjectBucket, String> {
        let options =
            resolve_option_values(numbered_option_values(self.vars.iter().cloned(), number))?;
        Ok(ObjectBucket::reached(reach(url, options, &Client::DEFAULT)?))
    }

    /// The bucket `entry` records, checked to be it.
    pub(crate) async fn reach(
        &self,
        entry: &crate::identity::Entry,
    ) -> Result<ObjectBucket, crate::Error> {
        let number = entry.number;
        let url = entry.details.url.as_deref().ok_or(crate::Error::NoBucket(number))?;
        #[cfg(test)]
        let test_store = self.test_stores.get(url).cloned();
        #[cfg(not(test))]
        let test_store: Option<Arc<dyn ObjectStore>> = None;
        let bucket = match test_store {
            Some(store) => ObjectBucket::new(store, ""),
            None => self
                .open_url_numbered(url, number)
                .map_err(|err| crate::Error::Read(format!("bucket {number} at {url}: {err}")))?,
        };
        crate::identity::verified(entry, crate::identity::get_once(&bucket).await?)?;
        // Load and validate the member bucket's storage format gate (board 15151): rejects
        // future-ratcheted member buckets with `Error::Gates` and pins storage-1 / pre-ratchet
        // member buckets so `member.ratchet()` never silently defaults to v36.
        crate::gates::load_once_for_host(&bucket, bucket.ratchet()).await?;
        Ok(bucket)
    }

    /// What the registry records of the bucket numbered `number`, as `home` reaches it: its copy
    /// in `home`'s root, or, for a number that copy lacks, the root bucket's registry, the
    /// authority. `NoBucket` for a number neither records. cladefs: each read asked once, a bucket
    /// out of reach failing it, as it fails the request it is for, which goes on without it or
    /// tries again (board 5528); never waiting for that bucket.
    pub async fn entry(
        &self,
        home: &impl Bucket,
        number: u16,
    ) -> Result<crate::identity::Entry, crate::Error> {
        use crate::identity::{self, ROOT};
        let copy = identity::registry_once(home).await?;
        if let Some(entry) = copy.as_ref().and_then(|copy| copy.bucket(number)) {
            return Ok(entry.clone());
        }
        let ours = identity::get_once(home).await?.ok_or(crate::Error::NoBucket(number))?;
        let root = copy.as_ref().and_then(|copy| copy.bucket(ROOT));
        let root = match (ours.number, root) {
            (ROOT, _) | (_, None) => return Err(crate::Error::NoBucket(number)),
            (_, Some(root)) => self.reach(root).await?,
        };
        let registry = identity::registry_once(&root).await?;
        let entry = registry.as_ref().and_then(|registry| registry.bucket(number));
        entry.cloned().ok_or(crate::Error::NoBucket(number))
    }
}

/// cladefs: the options of the bucket numbered `number`, from the variables `vars` (TASK-633.3):
/// each `CLADEFSD_BUCKET_<number>_<NAME>` as `NAME`, over the variable `NAME` itself, so that a
/// host reaches buckets of other clouds, regions or accounts than its own's, each with its own
/// credentials (`CLADEFSD_BUCKET_2_AWS_REGION`, `CLADEFSD_BUCKET_3_GOOGLE_SERVICE_ACCOUNT`).
///
/// Replaces cloud credential groups as a whole (board 9684): a bucket supplying any credential
/// variable of a cloud inherits none of the host's credentials for that cloud, and never sees
/// another bucket's `CLADEFSD_BUCKET_<M>_*` variables.
pub fn numbered_options(
    vars: impl IntoIterator<Item = (String, String)>,
    number: u16,
) -> Vec<(String, String)> {
    numbered_generic_options(vars, number)
}

pub(super) fn numbered_option_values(
    vars: impl IntoIterator<Item = (String, OptionValue)>,
    number: u16,
) -> Vec<(String, OptionValue)> {
    numbered_generic_options(vars, number)
}

pub(super) fn numbered_generic_options<V: Clone>(
    vars: impl IntoIterator<Item = (String, V)>,
    number: u16,
) -> Vec<(String, V)> {
    let prefix = format!("CLADEFSD_BUCKET_{number}_");
    let mut own = Vec::new();
    let mut host = Vec::new();
    for (name, value) in vars {
        if let Some(rest) = name.strip_prefix(&prefix) {
            own.push((rest.to_owned(), value));
        } else if unnumbered(&name) == name.as_str() {
            host.push((name, value));
        }
    }
    let replaced = |name: &str| own.iter().any(|(theirs, _)| replaces_host_option(theirs, name));
    let mut result: Vec<(String, V)> =
        host.into_iter().filter(|(name, _)| !replaced(name)).collect();
    result.extend(own);
    result
}

/// cladefs: the provider of the bucket at `url`, as the registry of buckets records it
/// ([`crate::identity::Details::provider`]): `file`, `memory`, `s3`, `gcs` or `azure`.
pub fn provider_of(url: &str) -> Result<&'static str, String> {
    use object_store::ObjectStoreScheme as Scheme;
    let parsed = url::Url::parse(url).map_err(|error| format!("{url}: {error}"))?;
    if parsed.scheme() == "file" {
        return Ok("file");
    }
    match Scheme::parse(&parsed).map_err(|error| format!("{url}: {error}"))?.0 {
        Scheme::Memory => Ok("memory"),
        Scheme::AmazonS3 => Ok("s3"),
        Scheme::GoogleCloudStorage => Ok("gcs"),
        Scheme::MicrosoftAzure => Ok("azure"),
        other => Err(format!("{url}: no buckets of {other:?}")),
    }
}

/// cladefs: the object store at `url`, as [`object_store_with`] reaches it, and how it lists a
/// level of keys a page at a time, if it does (TASK-395.5).
pub(crate) fn reach<V: AsRef<str>>(
    url: &str,
    options: impl IntoIterator<Item = (String, V)>,
    client: &Client,
) -> Result<Reached, String> {
    let url = url::Url::parse(url).map_err(|error| format!("{url}: {error}"))?;
    let (
        backend,
        no_retry,
        pages,
        path,
        clock,
        file_create,
        origin_endpoint,
        legacy_origin_endpoint,
    ): (
        Arc<dyn ObjectStore>,
        Option<Arc<dyn ObjectStore>>,
        _,
        Path,
        _,
        FileCreate,
        String,
        String,
    ) = match url.scheme() {
        // cladefs: `object_store`'s own refuses conditional updates (TASK-165.1).
        "file" => {
            let dir = url.to_file_path().map_err(|()| format!("{url}: no directory"))?;
            let local =
                crate::local::Local::new(&dir).map_err(|error| format!("{url}: {error}"))?;
            let file_create = FileCreate::Local(local.clone());
            let (backend, pages) = {
                let local = Arc::new(local);
                (local.clone() as Arc<dyn ObjectStore>, Some(local as Arc<dyn PaginatedListStore>))
            };
            (
                backend,
                None,
                pages,
                Path::default(),
                Clock::Host,
                file_create,
                String::new(),
                String::new(),
            )
        }
        _ => cloud(&url, options, client).map_err(|error| format!("{url}: {error}"))?,
    };
    let mut rewrite_every = rewrite_every_of(provider_of(url.as_str())?)?;
    // cladefs: degraded as the environment says, its pages too (board 5740).
    let (objects, no_retry, pages, file_create): (
        Arc<dyn ObjectStore>,
        Option<Arc<dyn ObjectStore>>,
        _,
        FileCreate,
    ) = match crate::faults::Faults::from_env()? {
        Some(faults) => {
            rewrite_every = rewrite_every.max(faults.now().rewrite_every);
            let pages = pages.map(|pages| -> Arc<dyn PaginatedListStore> {
                Arc::new(crate::faults::FaultyPages::new(pages, faults.clone()))
            });
            let no_retry = no_retry.map(|store| -> Arc<dyn ObjectStore> {
                Arc::new(crate::faults::Faulty::new(store, faults.clone()))
            });
            let file_create = match file_create {
                FileCreate::Gcs { gcs, faults: _ } => {
                    FileCreate::Gcs { gcs, faults: Some(faults.clone()) }
                }
                FileCreate::HttpS3 {
                    s3,
                    client,
                    region,
                    s3_express,
                    skip_signature,
                    multipart,
                    faults: _,
                } => FileCreate::HttpS3 {
                    s3,
                    client,
                    region,
                    s3_express,
                    skip_signature,
                    multipart,
                    faults: Some(faults.clone()),
                },
                other => other,
            };
            (Arc::new(crate::faults::Faulty::new(backend, faults)), no_retry, pages, file_create)
        }
        None => (backend, no_retry, pages, file_create),
    };
    let prefix = path.to_string();
    Ok(Reached {
        objects,
        no_retry,
        pages,
        prefix,
        rewrite_every,
        clock,
        origin_endpoint,
        legacy_origin_endpoint,
        file_create,
    })
}

/// cladefs: what [`cloud`] reaches.
pub(super) type Cloud = (
    Arc<dyn ObjectStore>,
    Option<Arc<dyn ObjectStore>>,
    Pages,
    Path,
    Clock,
    FileCreate,
    String,
    String,
);

/// The backend of a URL of a cloud's, or of memory, the same backend as it lists a level of keys a
/// page a request, if it does, the path it names in it, as `object_store::parse_url_opts` makes
/// them, but with `client`; and its clock: a cloud's, as its responses date them, memory's the
/// host's.
pub(super) fn cloud<V: AsRef<str>>(
    url: &url::Url,
    options: impl IntoIterator<Item = (String, V)>,
    client: &Client,
) -> object_store::Result<Cloud> {
    use object_store::ObjectStoreScheme as Scheme;
    let options: Vec<(String, V)> = options.into_iter().collect();
    let (scheme, path) = Scheme::parse(url)?;
    let path = Path::parse(path)?;
    let served = Arc::new(crate::clock::Served::default());
    // cladefs: what the bucket's own requests name, which its clock hears the dates of (board
    // 8467's review): `s3://bucket`'s, `gs://bucket`'s, `az://container`'s host. A URL of another
    // form (`https://...`) names it in ways of its backend's own, refused.
    let bucket = || match url.scheme() {
        "s3" | "s3a" | "gs" | "az" => url.host_str().map(str::to_owned),
        _ => None,
    };
    let bucket = || {
        bucket().ok_or_else(|| object_store::Error::Generic {
            store: "cladefs",
            source: "a bucket is named by its URL's host: s3://BUCKET, gs://BUCKET, az://CONTAINER"
                .into(),
        })
    };
    // The client's options first, which the environment's add to.
    macro_rules! configured {
        ($builder:ty) => {{
            let builder = (<$builder>::new().with_url(url.as_str()))
                .with_client_options(client.options())
                .with_http_connector(crate::client::Connector {
                    client: *client,
                    clock: served.clone(),
                    bucket: bucket()?,
                });
            options.iter().fold(builder, |builder, (key, value)| {
                match key.to_ascii_lowercase().parse() {
                    Ok(key) => builder.with_config(key, value.as_ref()),
                    // Not one of this backend's: the environment holds every cloud's, each builder
                    // taking its own.
                    Err(_) => builder,
                }
            })
        }};
    }
    // A backend built, as it lists a page a request.
    fn paged<S: ObjectStore + PaginatedListStore + 'static>(
        built: S,
    ) -> (Arc<dyn ObjectStore>, Pages) {
        let built = Arc::new(built);
        (built.clone() as Arc<dyn ObjectStore>, Some(built as Arc<dyn PaginatedListStore>))
    }
    let no_retry_cfg = || object_store::RetryConfig { max_retries: 0, ..Default::default() };
    let (backend, no_retry, pages, clock, file_create, origin_endpoint, legacy_origin_endpoint) =
        match scheme {
            Scheme::Memory => {
                // cladefs: the simulation's cloud at this URL, if it serves one, which every host of
                // the simulation reaches by it (`crate::clouds`, board 14521); else a store of this
                // opening's own.
                #[cfg(madsim)]
                let served = crate::clouds::at(url);
                #[cfg(not(madsim))]
                let served: Option<Arc<dyn ObjectStore>> = None;
                let memory =
                    served.unwrap_or_else(|| Arc::new(object_store::memory::InMemory::new()));
                (
                    memory,
                    None,
                    None,
                    Clock::Host,
                    FileCreate::InProcess,
                    String::new(),
                    String::new(),
                )
            }
            Scheme::AmazonS3 => {
                let allow_http = options.iter().any(|(k, v)| {
                    (k.eq_ignore_ascii_case("aws_allow_http")
                        || k.eq_ignore_ascii_case("allow_http"))
                        && matches!(
                            v.as_ref().to_ascii_lowercase().as_str(),
                            "1" | "true" | "on" | "yes" | "y"
                        )
                });
                let bucket_name = url.host_str().unwrap_or("");
                let explicit_express = options.iter().rev().find_map(|(k, v)| {
                    if k.eq_ignore_ascii_case("aws_s3_express")
                        || k.eq_ignore_ascii_case("s3_express")
                    {
                        Some(matches!(
                            v.as_ref().to_ascii_lowercase().as_str(),
                            "1" | "true" | "on" | "yes" | "y"
                        ))
                    } else {
                        None
                    }
                });
                let has_custom_endpoint = options.iter().any(|(k, _)| {
                    k.eq_ignore_ascii_case("aws_endpoint") || k.eq_ignore_ascii_case("endpoint")
                });
                let s3_express =
                    explicit_express.unwrap_or_else(|| bucket_name.ends_with("--x-s3"));
                let make_s3_builder =
                    || -> object_store::Result<object_store::aws::AmazonS3Builder> {
                        // Over HTTPS, cladefs objects are already AEAD-authenticated and TLS-protected;
                        // avoid hashing multi-megabyte PUT bodies synchronously with SHA-256 on Tokio
                        // workers before sending bytes (explicit AWS_UNSIGNED_PAYLOAD=false still
                        // overrides this).
                        let mut builder = object_store::aws::AmazonS3Builder::new()
                            .with_url(url.as_str())
                            .with_client_options(client.options())
                            .with_http_connector(crate::client::Connector {
                                client: *client,
                                clock: served.clone(),
                                bucket: bucket()?,
                            });
                        if !allow_http {
                            builder = builder.with_unsigned_payload(true);
                        }
                        let mut builder = options.iter().fold(builder, |builder, (key, value)| {
                            match key.to_ascii_lowercase().parse() {
                                Ok(key) => builder.with_config(key, value.as_ref()),
                                // Not one of this backend's: the environment holds every cloud's, each
                                // builder taking its own.
                                Err(_) => builder,
                            }
                        });
                        if s3_express && explicit_express.is_none() && !has_custom_endpoint {
                            builder = builder.with_s3_express(true);
                        }
                        Ok(builder)
                    };
                let builder = make_s3_builder()?;
                let region = builder
                    .get_config_value(&object_store::aws::AmazonS3ConfigKey::Region)
                    .unwrap_or_else(|| "us-east-1".to_owned());
                let legacy_origin_endpoint = builder
                    .get_config_value(&object_store::aws::AmazonS3ConfigKey::Endpoint)
                    .unwrap_or_default();
                let s3_endpoint = builder
                    .get_config_value(&object_store::aws::AmazonS3ConfigKey::S3Endpoint)
                    .or_else(|| {
                        builder.get_config_value(&object_store::aws::AmazonS3ConfigKey::Endpoint)
                    });
                let virtual_hosted = is_truthy_config(
                    builder
                        .get_config_value(
                            &object_store::aws::AmazonS3ConfigKey::VirtualHostedStyleRequest,
                        )
                        .as_deref(),
                );
                let skip_signature = is_truthy_config(
                    builder
                        .get_config_value(&object_store::aws::AmazonS3ConfigKey::SkipSignature)
                        .as_deref(),
                );
                let unsigned_payload = is_truthy_config(
                    builder
                        .get_config_value(&object_store::aws::AmazonS3ConfigKey::UnsignedPayload)
                        .as_deref(),
                );
                let request_payer = builder
                    .get_config_value(&object_store::aws::AmazonS3ConfigKey::RequestPayer)
                    .is_some_and(|v| {
                        v.eq_ignore_ascii_case("requester") || is_truthy_config(Some(&v))
                    });
                let sse_type = builder.get_config_value(
                    &"aws_server_side_encryption"
                        .parse::<object_store::aws::AmazonS3ConfigKey>()?,
                );
                let sse_kms_key_id = builder.get_config_value(
                    &"aws_sse_kms_key_id".parse::<object_store::aws::AmazonS3ConfigKey>()?,
                );
                let sse_bucket_key = builder.get_config_value(
                    &"aws_sse_bucket_key_enabled"
                        .parse::<object_store::aws::AmazonS3ConfigKey>()?,
                );
                let mut encryption_headers = Vec::new();
                let mut ssec_configured = false;
                if let Some(enc) = sse_type.as_deref() {
                    if enc == "sse-c" {
                        ssec_configured = true;
                    } else {
                        encryption_headers
                            .push(("x-amz-server-side-encryption".to_owned(), enc.to_owned()));
                        if let Some(key_id) = sse_kms_key_id {
                            encryption_headers.push((
                                "x-amz-server-side-encryption-aws-kms-key-id".to_owned(),
                                key_id,
                            ));
                        }
                        if let Some(bk) = sse_bucket_key {
                            encryption_headers.push((
                                "x-amz-server-side-encryption-bucket-key-enabled".to_owned(),
                                if is_truthy_config(Some(&bk)) { "true" } else { "false" }
                                    .to_owned(),
                            ));
                        }
                    }
                }
                let s3 = Arc::new(builder.build()?);
                let s3_display = s3.to_string();
                let resolved_bucket = s3_display
                    .strip_prefix("AmazonS3(")
                    .and_then(|s| s.strip_suffix(')'))
                    .unwrap_or(bucket_name);
                // Match `object_store::aws::AmazonS3Builder::build`'s resolved destination (including
                // S3 Express AZ zone and verbatim virtual-host endpoints; board 16098, review 595
                // #3762/#3764, review 605 #3828) so changing endpoint, trailing slash, region, or
                // virtual-host mode binds CAS `.origin` markers to the exact target store.
                let origin_endpoint = match (s3_endpoint, s3_express, virtual_hosted) {
                    (Some(ep), _, true) => ep,
                    (Some(ep), _, false) => {
                        format!("{}/{resolved_bucket}", ep.trim_end_matches('/'))
                    }
                    (None, true, _) => match parse_s3_express_zone(resolved_bucket) {
                        Some(zone) => {
                            format!(
                                "https://{resolved_bucket}.s3express-{zone}.{region}.amazonaws.com"
                            )
                        }
                        None => {
                            format!("https://{resolved_bucket}.s3express.{region}.amazonaws.com")
                        }
                    },
                    (None, false, true) => {
                        format!("https://{resolved_bucket}.s3.{region}.amazonaws.com")
                    }
                    (None, false, false) => {
                        format!("https://s3.{region}.amazonaws.com/{resolved_bucket}")
                    }
                };
                let s3_no_retry: Arc<dyn ObjectStore> =
                    Arc::new(make_s3_builder()?.with_retry(no_retry_cfg()).build()?);
                let backend: Arc<dyn ObjectStore> = s3.clone();
                let pages: Pages = Some(s3.clone() as Arc<dyn PaginatedListStore>);
                let mut client_opts = client.options();
                for (key, value) in &options {
                    let lower = key.to_ascii_lowercase();
                    let trimmed = lower.strip_prefix("aws_").unwrap_or(&lower);
                    if let Ok(key) = trimmed.parse::<object_store::ClientConfigKey>() {
                        client_opts = client_opts.with_config(key, value.as_ref());
                    }
                }
                let http_client = crate::client::reqwest_client(&client_opts)?;
                let file_create = FileCreate::HttpS3 {
                    s3,
                    client: http_client,
                    region,
                    s3_express,
                    skip_signature,
                    multipart: S3MultipartConfig {
                        bucket_name: bucket()?,
                        bucket_endpoint: origin_endpoint.clone(),
                        unsigned_payload,
                        request_payer,
                        encryption_headers,
                        ssec_configured,
                        stall: client.stall,
                        clock: served.clone(),
                        part_permits: Arc::new(tokio::sync::Semaphore::new(
                            S3_MULTIPART_MAX_PARTS_IN_FLIGHT,
                        )),
                    },
                    faults: None,
                };
                (
                    backend,
                    Some(s3_no_retry),
                    pages,
                    Clock::Served(served),
                    file_create,
                    origin_endpoint,
                    legacy_origin_endpoint,
                )
            }
            Scheme::GoogleCloudStorage => {
                let legacy_origin_endpoint = options
                    .iter()
                    .rev()
                    .find(|(k, _)| {
                        k.eq_ignore_ascii_case("google_endpoint")
                            || k.eq_ignore_ascii_case("endpoint")
                    })
                    .map(|(_, v)| v.as_ref().to_owned())
                    .unwrap_or_default();
                let probe = configured!(object_store::gcp::GoogleCloudStorageBuilder);
                let gcs_base_url =
                    probe.get_config_value(&object_store::gcp::GoogleConfigKey::BaseUrl);
                let service_account_key =
                    probe.get_config_value(&object_store::gcp::GoogleConfigKey::ServiceAccountKey);
                let service_account_path =
                    probe.get_config_value(&object_store::gcp::GoogleConfigKey::ServiceAccount);
                // Read any service-account JSON file ONCE and pass the exact immutable snapshot to
                // the credentials and `origin_endpoint` resolution so a concurrent credential
                // rotation cannot split them (review 595 #3763).
                let loaded_sa_json = match (&service_account_key, &service_account_path) {
                    (None, Some(path)) => {
                        // Host credential file read outside the simulation, matching
                        // `object_store::gcp::ServiceAccountCredentials::from_file`.
                        Some(std::fs::read_to_string(path).map_err(|err| {
                            object_store::Error::Generic {
                                store: "cladefs",
                                source: format!("reading GCS service account {path}: {err}").into(),
                            }
                        })?)
                    }
                    _ => None,
                };
                let make_gcs_builder =
                    || -> object_store::Result<object_store::gcp::GoogleCloudStorageBuilder> {
                        let builder = object_store::gcp::GoogleCloudStorageBuilder::new()
                            .with_url(url.as_str())
                            .with_client_options(client.options())
                            .with_http_connector(crate::client::Connector {
                                client: *client,
                                clock: served.clone(),
                                bucket: bucket()?,
                            });
                        let mut builder = options.iter().fold(builder, |builder, (key, value)| {
                            match key
                                .to_ascii_lowercase()
                                .parse::<object_store::gcp::GoogleConfigKey>()
                            {
                                Ok(object_store::gcp::GoogleConfigKey::ServiceAccount)
                                    if loaded_sa_json.is_some() =>
                                {
                                    builder
                                }
                                Ok(key) => builder.with_config(key, value.as_ref()),
                                // Not one of this backend's: the environment holds every cloud's,
                                // each builder taking its own.
                                Err(_) => builder,
                            }
                        });
                        if let Some(raw) = &loaded_sa_json {
                            builder = builder.with_service_account_key(raw);
                        }
                        Ok(builder)
                    };
                // The bucket's name: the URL's host, as `object_store`'s client resolved it,
                // whatever `google_bucket` says, which its build's `parse_url` overrode (review
                // 784 #4674).
                let resolved_bucket = bucket()?;
                // Match `object_store::gcp::GoogleCloudStorageBuilder::build`'s effective base URL
                // precedence verbatim (preserving trailing slashes; board 16098, review 605 #3828):
                // `BaseUrl` (`google_base_url`/`base_url`) > service-account JSON `gcs_base_url` >
                // default `https://storage.googleapis.com`.
                let effective_sa_json =
                    service_account_key.as_deref().or(loaded_sa_json.as_deref());
                let base_url = gcs_origin_base_url(gcs_base_url, effective_sa_json)?;
                let origin_endpoint = format!("{base_url}/{resolved_bucket}");
                // cladefs: its calls over gRPC (doc-34), to where the JSON API was: the base URL
                // names the endpoint, as a bucket's `.origin` does (board 16098).
                let skip_signature = probe
                    .get_config_value(&object_store::gcp::GoogleConfigKey::SkipSignature)
                    .is_some_and(|skip| {
                        matches!(
                            skip.to_ascii_lowercase().as_str(),
                            "1" | "true" | "on" | "yes" | "y"
                        )
                    });
                // Its credentials as `object_store`'s client of it finds them, built for them
                // alone (its own requests, to OAuth and the metadata server, through
                // `crate::client::Connector`): none unsigned, which builds no client.
                let credentials = match skip_signature {
                    true => None,
                    false => Some(make_gcs_builder()?.build()?.credentials().clone()),
                };
                let layout = crate::gcs::layout_option(&options)?;
                let allow_http = probe
                    .get_config_value(&object_store::gcp::GoogleConfigKey::Client(
                        object_store::ClientConfigKey::AllowHttp,
                    ))
                    .is_some_and(|allow| {
                        matches!(
                            allow.to_ascii_lowercase().as_str(),
                            "1" | "true" | "on" | "yes" | "y"
                        )
                    });
                let gcs = Arc::new(crate::gcs::Gcs::new(crate::gcs::Config {
                    name: resolved_bucket.clone(),
                    endpoint: base_url.trim_end_matches('/').to_owned(),
                    credentials,
                    layout,
                    allow_http,
                    client: *client,
                    clock: served.clone(),
                })?);
                let backend: Arc<dyn ObjectStore> = gcs.clone();
                let pages: Pages = Some(gcs.clone() as Arc<dyn PaginatedListStore>);
                // It retries nothing itself: its no-retry store is itself.
                let no_retry = backend.clone();
                (
                    backend,
                    Some(no_retry),
                    pages,
                    Clock::Served(served),
                    FileCreate::Gcs { gcs, faults: None },
                    origin_endpoint,
                    legacy_origin_endpoint,
                )
            }
            Scheme::MicrosoftAzure => {
                let builder = configured!(object_store::azure::MicrosoftAzureBuilder);
                let use_emulator = is_truthy_config(
                    builder
                        .get_config_value(&object_store::azure::AzureConfigKey::UseEmulator)
                        .as_deref(),
                );
                let use_fabric = is_truthy_config(
                    builder
                        .get_config_value(&object_store::azure::AzureConfigKey::UseFabricEndpoint)
                        .as_deref(),
                );
                let explicit_endpoint =
                    builder.get_config_value(&object_store::azure::AzureConfigKey::Endpoint);
                let legacy_origin_endpoint = explicit_endpoint.clone().unwrap_or_default();
                let account_cfg =
                    builder.get_config_value(&object_store::azure::AzureConfigKey::AccountName);
                let (url_endpoint, url_fabric) = azure_url_overrides(&url);
                let use_fabric = use_fabric || url_fabric;
                let effective_endpoint = url_endpoint.or(explicit_endpoint);
                let azure = builder.build()?;
                let (account, container) = parse_azure_display(&azure.to_string(), account_cfg);
                // Match `object_store::azure::MicrosoftAzureBuilder::build`'s resolved destination:
                // emulator URL + account + container, or URL-derived/explicit endpoint / default
                // `https://<account>.blob.{core.windows.net|fabric.microsoft.com}` + account +
                // container (board 16098, review 595 #3762, review 605 #3829).
                let origin_endpoint = if use_emulator {
                    let storage_url = match std::env::var("AZURITE_BLOB_STORAGE_URL") {
                        Ok(v) => v,
                        Err(std::env::VarError::NotPresent) => "http://127.0.0.1:10000".to_owned(),
                        Err(err) => {
                            return Err(object_store::Error::Generic {
                                store: "cladefs",
                                source: format!("AZURITE_BLOB_STORAGE_URL: {err}").into(),
                            });
                        }
                    };
                    let parsed =
                        url::Url::parse(&storage_url).map_or(storage_url, |u| u.to_string());
                    format!("emulator:{parsed}|account={account}|container={container}")
                } else {
                    let storage_url = match effective_endpoint {
                        Some(ep) => ep,
                        None if use_fabric => {
                            format!("https://{account}.blob.fabric.microsoft.com")
                        }
                        None => format!("https://{account}.blob.core.windows.net"),
                    };
                    let parsed =
                        url::Url::parse(&storage_url).map_or(storage_url, |u| u.to_string());
                    format!("{parsed}|account={account}|container={container}")
                };
                let (backend, pages) = paged(azure);
                let no_retry: Arc<dyn ObjectStore> = Arc::new(
                    configured!(object_store::azure::MicrosoftAzureBuilder)
                        .with_retry(no_retry_cfg())
                        .build()?,
                );
                (
                    backend,
                    Some(no_retry),
                    pages,
                    Clock::Served(served),
                    FileCreate::Staged,
                    origin_endpoint,
                    legacy_origin_endpoint,
                )
            }
            other => {
                let source = format!("no buckets of {other:?}").into();
                return Err(object_store::Error::Generic { store: "cladefs", source });
            }
        };
    Ok((
        backend,
        no_retry,
        pages,
        path,
        clock,
        file_create,
        origin_endpoint,
        legacy_origin_endpoint,
    ))
}

/// Matches `object_store::config::Parse for bool` (case-insensitive `1`, `true`, `on`, `yes`, `y`)
/// so deferred boolean config values agree with the built client (review 595 #3762).
pub(super) fn is_truthy_config(val: Option<&str>) -> bool {
    val.is_some_and(|v| {
        matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "on" | "yes" | "y")
    })
}

/// Extracts the S3 Express availability zone from `<name>--<zone>--x-s3` or
/// `<name>--<zone>--xa-s3`, matching `object_store::aws::builder::parse_bucket_az` (review 595
/// #3764).
pub(super) fn parse_s3_express_zone(bucket: &str) -> Option<&str> {
    let base = bucket.strip_suffix("--x-s3").or_else(|| bucket.strip_suffix("--xa-s3"))?;
    Some(base.rsplit_once("--")?.1)
}

/// Resolves the effective GCS base URL matching `object_store::gcp::GoogleCloudStorageBuilder`:
/// explicit `BaseUrl` (`google_base_url` / `base_url`) > `gcs_base_url` inside the single loaded
/// service-account JSON snapshot > `https://storage.googleapis.com` (board 16098, review 595
/// #3763).
pub(super) fn gcs_origin_base_url(
    explicit: Option<String>,
    service_account_json: Option<&str>,
) -> object_store::Result<String> {
    if let Some(base) = explicit {
        return Ok(base);
    }
    if let Some(raw) = service_account_json {
        let value: serde_json::Value =
            serde_json::from_str(raw).map_err(|err| object_store::Error::Generic {
                store: "cladefs",
                source: format!("parsing GCS service account JSON for origin endpoint: {err}")
                    .into(),
            })?;
        if let Some(base) = value.get("gcs_base_url").and_then(serde_json::Value::as_str) {
            return Ok(base.to_owned());
        }
    }
    Ok(crate::gcs::ENDPOINT.to_owned())
}

/// Extracts URL-driven `(endpoint_override, use_fabric)` implied by `MicrosoftAzureBuilder::parse_url`
/// during `build()`, which overrides earlier config values for Fabric and Workspace Private Link
/// URLs (review 605 #3829).
pub(super) fn azure_url_overrides(url: &url::Url) -> (Option<String>, bool) {
    let Some(host) = url.host_str() else {
        return (None, false);
    };
    let applies = match url.scheme() {
        "az" | "abfs" | "abfss" => !url.username().is_empty(),
        "https" => true,
        _ => false,
    };
    if !applies {
        return (None, false);
    }
    match host.split_once('.') {
        Some((_, rest)) if rest.starts_with('z') && rest.ends_with("fabric.microsoft.com") => {
            (Some(format!("https://{host}")), true)
        }
        Some((_, "dfs.fabric.microsoft.com" | "blob.fabric.microsoft.com")) => (None, true),
        _ => (None, false),
    }
}

/// Extracts `(account, container)` from `MicrosoftAzure`'s `Display` representation
/// (`MicrosoftAzure { account: <account>, container: <container> }`), falling back to the
/// configured account name if needed (board 16098).
pub(super) fn parse_azure_display(display: &str, account_cfg: Option<String>) -> (String, String) {
    if let Some(inner) =
        display.strip_prefix("MicrosoftAzure { account: ").and_then(|s| s.strip_suffix(" }"))
        && let Some((account, container)) = inner.split_once(", container: ")
    {
        return (account.to_owned(), container.to_owned());
    }
    (account_cfg.unwrap_or_default(), String::new())
}
