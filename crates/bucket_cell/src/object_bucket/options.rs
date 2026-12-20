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
    let options = resolve_option_values(env_bucket_options())?;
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
    /// The same backend, which lists a level of keys a page a request, if it does: S3's, GCS's and
    /// Azure's, degraded as its objects are if they are ([`crate::faults::FaultyPages`]).
    pub pages: Pages,
    /// The prefix the URL names in it.
    pub prefix: String,
    /// cladefs: reactive cooldown duration applied after the backend returns a rate-limit error
    /// (HTTP 429 or gRPC `ResourceExhausted`, [`Rewrites`], TASK-690): zero defaults to
    /// [`GCS_REWRITE_EVERY`], or matches [`crate::faults::Fault::rewrite_every`] when degraded.
    pub rewrite_every: std::time::Duration,
    /// cladefs: its clock, as it dates objects (board 8467): the host's, of files and memory; of a
    /// cloud's, as its responses date them.
    pub clock: Clock,
    /// Backend-specific S3 multipart create handler for large objects (board 17253).
    pub file_create: FileCreate,
}

/// Whether `name` (case-insensitive) is a configuration option recognized by one of the cloud
/// `object_store` builders (S3, GCS, Azure): what [`BucketOptions`] retains from the process
/// environment (board 9684), excluding unrelated secrets (`CLADEFS_MASTER_KEY`, KMS tokens, etc.).
pub(super) fn is_bucket_option(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.parse::<object_store::aws::AmazonS3ConfigKey>().is_ok()
        || lower.parse::<object_store::gcp::GoogleConfigKey>().is_ok()
        || lower == crate::gcs::ZONAL_OPTION
        || lower.parse::<object_store::azure::AzureConfigKey>().is_ok()
}

/// A retained bucket-option value: valid UTF-8 wrapped in [`Zeroizing`], or `Invalid(env_name)`
/// recording that a recognized variable held non-UTF-8 bytes so opening a bucket fails explicitly
/// instead of silently dropping the variable (hotbed review 117).
#[derive(Clone)]
pub(super) enum OptionValue {
    Valid(Zeroizing<String>),
    Invalid(String),
}

/// Filters `(OsString, OsString)` environment pairs down to recognized bucket-option variables,
/// zeroizing secret bytes and marking non-UTF-8 values as [`OptionValue::Invalid`] so they are
/// refused rather than silently dropped (board 9684, hotbed review 117).
pub(super) fn filter_os_bucket_options(
    vars: impl IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
) -> Vec<(String, OptionValue)> {
    let mut kept = Vec::new();
    for (name, value) in vars {
        let Some(name) = name.to_str().filter(|name| is_bucket_option(name)) else {
            continue;
        };
        match value.into_string() {
            Ok(text) => kept.push((name.to_owned(), OptionValue::Valid(Zeroizing::new(text)))),
            Err(non_utf8) => {
                // Scrub raw secret bytes, then retain a sentinel so opening a bucket refuses it
                // instead of silently dropping the option.
                drop(Zeroizing::new(non_utf8.into_encoded_bytes()));
                kept.push((name.to_owned(), OptionValue::Invalid(name.to_owned())));
            }
        }
    }
    kept
}

/// Reads only bucket-option variables from the process environment, wrapping values in
/// [`Zeroizing`] so secrets are scrubbed on drop (board 9684).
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

/// cladefs: filtered, zeroized snapshot of cloud bucket-option variables (`AWS_*`, `GOOGLE_*`,
/// `AZURE_*`), retaining only variables recognized by `object_store` builders and never unrelated
/// process secrets (board 9684).
#[derive(Clone)]
pub struct BucketOptions {
    pub(super) vars: Arc<[(String, OptionValue)]>,
}

impl std::fmt::Debug for BucketOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.vars.iter().map(|(name, _)| name)).finish()
    }
}

impl BucketOptions {
    /// Bucket options from explicit `(NAME, VALUE)` pairs. Retains only variables bucket options
    /// read, zeroized on drop.
    pub fn new(vars: impl IntoIterator<Item = (String, String)>) -> Self {
        let filtered: Vec<(String, OptionValue)> = vars
            .into_iter()
            .filter_map(|(name, value)| {
                let value = Zeroizing::new(value);
                is_bucket_option(&name).then_some((name, OptionValue::Valid(value)))
            })
            .collect();
        Self { vars: filtered.into() }
    }

    pub fn from_env() -> Self {
        Self { vars: env_bucket_options().into() }
    }

    /// Combines ambient cloud bucket-option environment variables (`AWS_*`, `GOOGLE_*`, `AZURE_*`)
    /// with options from [`cladefs_config::Config`], without mutating the process environment.
    pub fn from_config_and_env(cfg: &cladefs_config::Config) -> Self {
        Self::from_config_and_vars(cfg, [])
    }

    /// Combines ambient cloud bucket-option environment variables with caller-supplied extra
    /// `(NAME, VALUE)` credential/option pairs (e.g. from a per-mount `cladefsd.env`) and options
    /// from [`cladefs_config::Config`], without mutating the process environment.
    pub fn from_config_and_vars(
        cfg: &cladefs_config::Config,
        extra: impl IntoIterator<Item = (String, String)>,
    ) -> Self {
        let mut vars = env_bucket_options();
        for (name, value) in extra.into_iter().chain(cfg.kms_and_bucket_vars()) {
            let value = Zeroizing::new(value);
            if is_bucket_option(&name) {
                vars.push((name, OptionValue::Valid(value)));
            }
        }
        Self { vars: vars.into() }
    }

    /// Opens the bucket at `url` using the options in this shared snapshot.
    pub fn open_url(&self, url: &str) -> Result<ObjectBucket, String> {
        let options = resolve_option_values(self.vars.iter().cloned())?;
        Ok(ObjectBucket::reached(reach(url, options, &Client::DEFAULT)?))
    }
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
    let (backend, pages, path, clock, file_create): (Arc<dyn ObjectStore>, _, Path, _, FileCreate) =
        match url.scheme() {
            // cladefs: `object_store`'s own refuses conditional updates (TASK-165.1).
            "file" => {
                let dir = url.to_file_path().map_err(|()| format!("{url}: no directory"))?;
                let local =
                    crate::local::Local::new(&dir).map_err(|error| format!("{url}: {error}"))?;
                let (backend, pages) = {
                    let local = Arc::new(local);
                    (
                        local.clone() as Arc<dyn ObjectStore>,
                        Some(local as Arc<dyn PaginatedListStore>),
                    )
                };
                (backend, pages, Path::default(), Clock::Host, FileCreate::Standard)
            }
            _ => cloud(&url, options, client).map_err(|error| format!("{url}: {error}"))?,
        };
    let mut rewrite_every = std::time::Duration::ZERO;
    // cladefs: degraded as the environment says, its pages too (board 5740).
    let (objects, pages, file_create): (Arc<dyn ObjectStore>, _, FileCreate) =
        match crate::faults::Faults::from_env()? {
            Some(faults) => {
                rewrite_every = faults.now().rewrite_every;
                let pages = pages.map(|pages| -> Arc<dyn PaginatedListStore> {
                    Arc::new(crate::faults::FaultyPages::new(pages, faults.clone()))
                });
                let file_create = match file_create {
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
                    FileCreate::Standard => FileCreate::Standard,
                };
                (Arc::new(crate::faults::Faulty::new(backend, faults)), pages, file_create)
            }
            None => (backend, pages, file_create),
        };
    let prefix = path.to_string();
    Ok(Reached { objects, pages, prefix, rewrite_every, clock, file_create })
}

/// cladefs: what [`cloud`] reaches.
pub(super) type Cloud = (Arc<dyn ObjectStore>, Pages, Path, Clock, FileCreate);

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
    let (backend, pages, clock, file_create) = match scheme {
        Scheme::Memory => {
            // cladefs: the simulation's cloud at this URL, if it serves one, which every host of
            // the simulation reaches by it (`crate::clouds`, board 14521); else a store of this
            // opening's own.
            #[cfg(madsim)]
            let served = crate::clouds::at(url);
            #[cfg(not(madsim))]
            let served: Option<Arc<dyn ObjectStore>> = None;
            let memory = served.unwrap_or_else(|| Arc::new(object_store::memory::InMemory::new()));
            (memory, None, Clock::Host, FileCreate::Standard)
        }
        Scheme::AmazonS3 => {
            let allow_http = options.iter().any(|(k, v)| {
                (k.eq_ignore_ascii_case("aws_allow_http") || k.eq_ignore_ascii_case("allow_http"))
                    && matches!(
                        v.as_ref().to_ascii_lowercase().as_str(),
                        "1" | "true" | "on" | "yes" | "y"
                    )
            });
            let bucket_name = url.host_str().unwrap_or("");
            let explicit_express = options.iter().rev().find_map(|(k, v)| {
                if k.eq_ignore_ascii_case("aws_s3_express") || k.eq_ignore_ascii_case("s3_express")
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
            let s3_express = explicit_express.unwrap_or_else(|| bucket_name.ends_with("--x-s3"));
            let make_s3_builder = || -> object_store::Result<object_store::aws::AmazonS3Builder> {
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
                .is_some_and(|v| v.eq_ignore_ascii_case("requester") || is_truthy_config(Some(&v)));
            let sse_type = builder.get_config_value(
                &"aws_server_side_encryption".parse::<object_store::aws::AmazonS3ConfigKey>()?,
            );
            let sse_kms_key_id = builder.get_config_value(
                &"aws_sse_kms_key_id".parse::<object_store::aws::AmazonS3ConfigKey>()?,
            );
            let sse_bucket_key = builder.get_config_value(
                &"aws_sse_bucket_key_enabled".parse::<object_store::aws::AmazonS3ConfigKey>()?,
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
                            if is_truthy_config(Some(&bk)) { "true" } else { "false" }.to_owned(),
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
            // Match `object_store::aws::AmazonS3Builder::build`'s resolved destination
            // (including S3 Express AZ zone and virtual-host endpoints) for S3 multipart
            // uploads.
            let bucket_endpoint = match (s3_endpoint, s3_express, virtual_hosted) {
                (Some(ep), _, true) => ep,
                (Some(ep), _, false) => {
                    format!("{}/{resolved_bucket}", ep.trim_end_matches('/'))
                }
                (None, true, _) => match parse_s3_express_zone(resolved_bucket) {
                    Some(zone) => {
                        format!("https://{resolved_bucket}.s3express-{zone}.{region}.amazonaws.com")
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
                    bucket_endpoint,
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
            (backend, pages, Clock::Served(served), file_create)
        }
        Scheme::GoogleCloudStorage => {
            let probe = configured!(object_store::gcp::GoogleCloudStorageBuilder);
            let gcs_base_url = probe.get_config_value(&object_store::gcp::GoogleConfigKey::BaseUrl);
            let service_account_key =
                probe.get_config_value(&object_store::gcp::GoogleConfigKey::ServiceAccountKey);
            let service_account_path =
                probe.get_config_value(&object_store::gcp::GoogleConfigKey::ServiceAccount);
            // Read any service-account JSON file ONCE and pass the exact immutable snapshot to
            // both credentials and endpoint resolution so a concurrent credential rotation
            // cannot split them.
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
                        match key.to_ascii_lowercase().parse::<object_store::gcp::GoogleConfigKey>()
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
            // precedence (`BaseUrl` > service-account JSON `gcs_base_url` > default
            // `https://storage.googleapis.com`).
            let effective_sa_json = service_account_key.as_deref().or(loaded_sa_json.as_deref());
            let base_url = gcs_origin_base_url(gcs_base_url, effective_sa_json)?;
            let skip_signature = probe
                .get_config_value(&object_store::gcp::GoogleConfigKey::SkipSignature)
                .is_some_and(|skip| {
                    matches!(skip.to_ascii_lowercase().as_str(), "1" | "true" | "on" | "yes" | "y")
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
                    matches!(allow.to_ascii_lowercase().as_str(), "1" | "true" | "on" | "yes" | "y")
                });
            let gcs = Arc::new(crate::gcs::Gcs::new(crate::gcs::Config {
                name: resolved_bucket,
                endpoint: base_url.trim_end_matches('/').to_owned(),
                credentials,
                layout,
                allow_http,
                client: *client,
                clock: served.clone(),
            })?);
            let backend: Arc<dyn ObjectStore> = gcs.clone();
            let pages: Pages = Some(gcs as Arc<dyn PaginatedListStore>);
            (backend, pages, Clock::Served(served), FileCreate::Standard)
        }
        Scheme::MicrosoftAzure => {
            let builder = configured!(object_store::azure::MicrosoftAzureBuilder);
            let use_emulator = is_truthy_config(
                builder
                    .get_config_value(&object_store::azure::AzureConfigKey::UseEmulator)
                    .as_deref(),
            );
            // `object_store` takes an unreadable value for an absent one.
            if use_emulator
                && let Err(err @ std::env::VarError::NotUnicode(_)) =
                    std::env::var("AZURITE_BLOB_STORAGE_URL")
            {
                return Err(object_store::Error::Generic {
                    store: "cladefs",
                    source: format!("AZURITE_BLOB_STORAGE_URL: {err}").into(),
                });
            }
            let azure = builder.build()?;
            let (backend, pages) = paged(azure);
            (backend, pages, Clock::Served(served), FileCreate::Standard)
        }
        other => {
            let source = format!("no buckets of {other:?}").into();
            return Err(object_store::Error::Generic { store: "cladefs", source });
        }
    };
    Ok((backend, pages, path, clock, file_create))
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
/// service-account JSON snapshot > `https://storage.googleapis.com`.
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
                source: format!("parsing GCS service account JSON for base URL: {err}").into(),
            })?;
        if let Some(base) = value.get("gcs_base_url").and_then(serde_json::Value::as_str) {
            return Ok(base.to_owned());
        }
    }
    Ok(crate::gcs::ENDPOINT.to_owned())
}
