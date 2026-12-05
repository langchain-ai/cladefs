// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs's own: what cladefs needs of a KMS, where each tenant's KEK is kept and never leaves
//! (backlog doc-16, Goals): to wrap a key under a tenant's KEK, and to unwrap what it wrapped.
//! Nothing else: creating, rotating, revoking and destroying a KEK are the tenant's, done out of
//! band in its KMS, so they are not in [`Kms`]. Backends, each a module of its own, named by
//! [`from_url`]'s scheme: [`LocalKms`] (`local`), a fake for tests and development, its KEKs files
//! in a directory; OpenBao's Transit engine (`openbao`, TASK-411.16), AWS KMS (`aws-kms`,
//! TASK-411.17) and Google Cloud KMS (`gcp-kms`, TASK-411.18), the real ones (the user's choice of
//! 2026-11-14), each naming a tenant's KEK as [`KeyNames`] says. The bucket KMS (TASK-411.27), its
//! tenants' KEKs kept in the bucket wrapped by a master key, has its keys and formats here
//! ([`bucket`], [`master`]) and its objects in `bucket_cell::bucket_kms`, where buckets are known:
//! it is named by no URL, but chosen where `CLADEFS_KMS` names none and a master key is given.

use crate::Unauthentic;
#[cfg(feature = "crypto")]
use crate::{Secret, Wrapped};
#[cfg(feature = "crypto")]
use std::future::Future;
use std::io;

/// Implements [`Kms`] for a backend that runs `inner.wrap_now` / `inner.unwrap_now` on
/// `self.runtime` and exposes `&self.inner.names`.
#[cfg(feature = "crypto")]
macro_rules! impl_runtime_kms {
    ($ty:ty) => {
        impl super::Kms for $ty {
            fn wrap(
                &self,
                tenant: u64,
                key: &crate::Secret,
            ) -> impl std::future::Future<Output = Result<crate::Wrapped, super::Error>> + Send
            {
                let (inner, key) = (self.inner.clone(), crate::Secret::from_bytes(key.expose()));
                self.runtime.run(tenant, async move { inner.wrap_now(tenant, &key).await })
            }

            fn unwrap(
                &self,
                tenant: u64,
                wrapped: &crate::Wrapped,
            ) -> impl std::future::Future<Output = Result<crate::Secret, super::Error>> + Send {
                let (inner, wrapped) = (self.inner.clone(), wrapped.clone());
                self.runtime.run(tenant, async move { inner.unwrap_now(tenant, &wrapped).await })
            }

            fn names(&self) -> Option<&super::KeyNames> {
                Some(&self.inner.names)
            }
        }
    };
}

#[cfg(feature = "crypto")]
mod aws;
#[cfg(feature = "crypto")]
mod azure;
#[cfg(feature = "crypto")]
mod background;
pub mod bucket;
#[cfg(all(test, feature = "crypto"))]
mod fake_http;
#[cfg(feature = "crypto")]
mod gcp;
#[cfg(feature = "crypto")]
mod http;
#[cfg(feature = "crypto")]
mod local;
pub mod master;
#[cfg(feature = "crypto")]
mod names;
#[cfg(feature = "crypto")]
pub mod openbao;
#[cfg(feature = "crypto")]
mod real;
#[cfg(feature = "crypto")]
mod retry;
#[cfg(feature = "crypto")]
pub mod trust;
#[cfg(feature = "crypto")]
pub mod vars;

#[cfg(feature = "crypto")]
pub use azure::TOKEN_VAR as AZURE_TOKEN_VAR;
#[cfg(feature = "crypto")]
pub use gcp::TOKEN_VAR as GCP_TOKEN_VAR;
#[cfg(feature = "crypto")]
pub use local::{KekVersion, LOCAL_WRAPPED_LEN, LocalKms};
#[cfg(feature = "crypto")]
pub use names::{KeyNames, OverrideFiles, Staged};
#[cfg(feature = "crypto")]
pub use trust::{Origin, Trust};
#[cfg(feature = "crypto")]
pub use vars::{KMS_VAR, Vars};

/// A KMS, holding tenants' KEKs, each named by its tenant's ID.
#[cfg(feature = "crypto")]
pub trait Kms: Send + Sync + 'static {
    /// `key`, wrapped under `tenant`'s KEK: its newest version, if the KMS keeps several.
    fn wrap(
        &self,
        tenant: u64,
        key: &Secret,
    ) -> impl Future<Output = Result<Wrapped, Error>> + Send;

    /// The key `wrapped` holds, if `tenant`'s KEK wrapped it, under any version of it still kept.
    fn unwrap(
        &self,
        tenant: u64,
        wrapped: &Wrapped,
    ) -> impl Future<Output = Result<Secret, Error>> + Send;

    /// cladefs: drops what it keeps of `tenant`'s KEK, if it keeps any: the bucket KMS's unwrapped
    /// KEKs (TASK-411.27), as a host told the tenant's keys are revoked or destroyed forgets them.
    /// A KMS keeping none does nothing, as here.
    fn forget(&self, tenant: u64) {
        let _ = tenant;
    }

    /// Whether wrapping a cell KEK ahead of time can save a KMS request on its creation path.
    fn prewrap(&self) -> bool {
        true
    }

    /// cladefs: how it names tenants' KEKs, if by [`KeyNames`]: what a reload of its `keys` file
    /// changes (board 8487). A KMS naming them otherwise has none, as here.
    fn names(&self) -> Option<&KeyNames> {
        None
    }
}

/// cladefs: a KMS a host holds whatever it is, as a trait object ([`Shared`], TASK-411.3): every
/// [`Kms`] is one.
#[cfg(feature = "crypto")]
pub trait Dyn: Send + Sync + 'static {
    /// [`Kms::wrap`].
    fn wrap_dyn<'a>(&'a self, tenant: u64, key: &'a Secret) -> Boxed<'a, Wrapped>;

    /// [`Kms::unwrap`].
    fn unwrap_dyn<'a>(&'a self, tenant: u64, wrapped: &'a Wrapped) -> Boxed<'a, Secret>;

    /// [`Kms::forget`].
    fn forget_dyn(&self, tenant: u64);

    /// [`Kms::prewrap`].
    fn prewrap_dyn(&self) -> bool;

    /// [`Kms::names`].
    fn names_dyn(&self) -> Option<&KeyNames>;
}

/// What a [`Dyn`] KMS's calls return.
#[cfg(feature = "crypto")]
pub type Boxed<'a, T> = std::pin::Pin<Box<dyn Future<Output = Result<T, Error>> + Send + 'a>>;

#[cfg(feature = "crypto")]
impl<K: Kms> Dyn for K {
    fn wrap_dyn<'a>(&'a self, tenant: u64, key: &'a Secret) -> Boxed<'a, Wrapped> {
        Box::pin(self.wrap(tenant, key))
    }

    fn unwrap_dyn<'a>(&'a self, tenant: u64, wrapped: &'a Wrapped) -> Boxed<'a, Secret> {
        Box::pin(self.unwrap(tenant, wrapped))
    }

    fn forget_dyn(&self, tenant: u64) {
        self.forget(tenant)
    }

    fn prewrap_dyn(&self) -> bool {
        self.prewrap()
    }

    fn names_dyn(&self) -> Option<&KeyNames> {
        self.names()
    }
}

/// cladefs: the KMS a host's processes are configured with, shared (TASK-411.3).
#[cfg(feature = "crypto")]
pub type Shared = std::sync::Arc<dyn Dyn>;

/// cladefs: the KMS `url` names (TASK-411.3), by its scheme:
///
/// - `local:///DIR`: a [`LocalKms`] keeping its tenants' KEKs under the directory `DIR`;
/// - `openbao://HOST[:PORT]/MOUNT?key=TEMPLATE[&keys=FILE]` (`openbaos://` over TLS): OpenBao's
///   Transit engine mounted at `MOUNT` (TASK-411.16);
/// - `aws-kms://REGION?key=TEMPLATE[&keys=FILE][&endpoint=URL]`: AWS KMS in `REGION`, at
///   `endpoint` if given (a VPC endpoint, an emulator) (TASK-411.17);
/// - `gcp-kms://projects/P/locations/L/keyRings/R?key=TEMPLATE[&keys=FILE]`: Google Cloud KMS
///   (TASK-411.18);
/// - `azure-kv://VAULT_HOST?key=TEMPLATE[&keys=FILE][&alg=ALG][&endpoint=URL]`: Azure Key Vault
///   (TASK-633.6).
///
/// cladefs: each over HTTP reads a reply of 16 KiB at most, a token's or OpenBao's of 64 KiB
/// (`reply`), refusing a longer one, and follows no redirect (board 8527): a hostile
/// endpoint sends a host no more than that, and takes no request elsewhere.
///
/// A real KMS names each tenant's KEK as [`KeyNames`] says, from `key` and `keys`. Any other URL is
/// refused, naming it. Its credentials are the process's environment's ([`Vars::from_env`]), the
/// URL the host's own ([`Origin::Host`]).
#[cfg(feature = "crypto")]
pub fn from_url(url: &str) -> Result<Shared, String> {
    from_url_with(url, &Vars::from_env()?, Origin::Host)
}

/// cladefs: the same, its credentials those `vars` give, never the process's environment behind
/// them (board 8485): a bucket's own over the host's ([`Vars::numbered`]); and the URL of
/// `origin`, which, one the registry of buckets records, reaches what the host allows alone
/// (board 8525, [`trust`]), refused before any file or connection is opened.
#[cfg(feature = "crypto")]
pub fn from_url_with(url: &str, vars: &Vars, origin: Origin) -> Result<Shared, String> {
    from_url_with_files(url, vars, origin, None)
}

/// cladefs: like [`from_url_with`], sharing `keys=FILE` override cells in `files` across KMS
/// instances of the same host (board 10466).
#[cfg(feature = "crypto")]
pub fn from_url_with_files(
    url: &str,
    vars: &Vars,
    origin: Origin,
    files: Option<&OverrideFiles>,
) -> Result<Shared, String> {
    match url.split_once("://").map(|(scheme, _)| scheme) {
        Some("local") => local::from_url(url, origin),
        Some("openbao" | "openbaos") => openbao::from_url(url, vars, origin, files),
        Some("aws-kms") => aws::from_url(url, vars, origin, files),
        Some("gcp-kms") => gcp::from_url(url, vars, origin, files),
        Some("azure-kv") => azure::from_url(url, vars, origin, files),
        _ => Err(format!(
            "{url:?} names no KMS: local:///DIR, openbao://, aws-kms://, gcp-kms:// or azure-kv:// \
             (doc-16)"
        )),
    }
}

/// Decoded query key for a single raw `key=value` segment of a URL query string.
#[cfg(feature = "crypto")]
fn decoded_query_key(pair: &str) -> Option<std::borrow::Cow<'_, str>> {
    url::form_urlencoded::parse(pair.as_bytes()).next().map(|(k, _)| k)
}

/// Returns whether `url` carries host-local file query options (`ca=` or `keys=`) that
/// [`Origin::Recorded`] rejects when read from a shared bucket registry (review 424 #2639,
/// review 427 #2660/#2661). `local://` treats everything after `local://` as a literal
/// filesystem path and has no query options.
#[cfg(feature = "crypto")]
pub fn has_host_local_options(url: &str) -> bool {
    if url.starts_with("local://") {
        return false;
    }
    let Some((_, query)) = url.split_once('?') else { return false };
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .any(|pair| matches!(decoded_query_key(pair).as_deref(), Some("ca" | "keys")))
}

/// Strips host-local file query options (`ca=` and `keys=`) from a non-`local://` KMS URL so the
/// remaining portable URL can be pinned in a shared bucket registry and matched against each
/// host's local `[kms].url` (which may supply its own host-local `ca=`/`keys=` paths; review 424
/// #2639, review 427 #2660/#2661). Uses the same percent-decoding as the KMS URL parsers while
/// preserving non-local query pairs (such as `{tenant}` templates) verbatim.
#[cfg(feature = "crypto")]
pub fn portable_url(url: &str) -> String {
    if url.starts_with("local://") {
        return url.to_owned();
    }
    let Some((base, query)) = url.split_once('?') else { return url.to_owned() };
    let kept: Vec<&str> = query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .filter(|pair| !matches!(decoded_query_key(pair).as_deref(), Some("ca" | "keys")))
        .collect();
    if kept.is_empty() { base.to_owned() } else { format!("{base}?{}", kept.join("&")) }
}

/// Validates that `url` is a syntactically valid, portable KMS pin suitable for recording in a
/// bucket registry — rejecting host-local file options (`ca=`/`keys=`, including percent-encoded
/// spellings) and backend syntax errors (such as missing `?key=` templates) without contacting
/// the remote KMS (review 427 #2661/#2662).
#[cfg(feature = "crypto")]
pub fn validate_pin_url(url: &str) -> Result<(), String> {
    if has_host_local_options(url) {
        return Err(format!(
            "KMS URL {url:?} contains host-local file options (ca=/keys=), which cannot be \
             recorded in the shared bucket registry; omit them from --kms and configure them per \
             host in [kms].url"
        ));
    }
    match url.split_once("://").map(|(scheme, _)| scheme) {
        Some("local") => {
            let dir = url.strip_prefix("local://").expect("a local:// URL");
            if !dir.starts_with('/') {
                return Err(format!(
                    "{url:?} names no KMS: local:///DIR names an absolute directory"
                ));
            }
            Ok(())
        }
        Some("openbao" | "openbaos") => openbao::check_url(url, Origin::Host),
        Some("aws-kms") => aws::check_url(url, Origin::Host),
        Some("gcp-kms") => gcp::check_url(url, Origin::Host),
        Some("azure-kv") => azure::check_url(url, Origin::Host),
        _ => Err(format!(
            "{url:?} names no KMS: local:///DIR, openbao://, openbaos://, aws-kms://, gcp-kms:// \
             or azure-kv:// (doc-16)"
        )),
    }
}

/// Checks whether a registry entry may reuse an already-open KMS of the same URL and credentials.
/// The same URL parsers enforce the recorded origin on both a new instance and a reused one.
#[cfg(feature = "crypto")]
pub fn check_recorded_url(url: &str, trust: &Trust) -> Result<(), String> {
    let origin = Origin::Recorded(trust);
    match url.split_once("://").map(|(scheme, _)| scheme) {
        Some("local") => origin.local().map_err(|why| format!("{url:?}: {why}")),
        Some("openbao" | "openbaos") => openbao::check_url(url, origin),
        Some("aws-kms") => aws::check_url(url, origin),
        Some("gcp-kms") => gcp::check_url(url, origin),
        Some("azure-kv") => azure::check_url(url, origin),
        _ => Err(format!("{url:?} names no KMS")),
    }
}

/// Why a KMS refused, each naming the tenant whose KEK was asked for, so that a cell that cannot
/// open says whose key it lacks.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("tenant {tenant}: no KEK in the KMS")]
    NoSuchTenant { tenant: u64 },
    /// [`LocalKms::create`] of a tenant that has a KEK, or had one.
    #[error("tenant {tenant}: a KEK exists already")]
    Exists { tenant: u64 },
    /// The tenant took cladefs's rights to its KEK away, for now: it may give them back.
    #[error("tenant {tenant}: its KEK is revoked")]
    Revoked { tenant: u64 },
    /// The tenant's KEK is gone for good, and with it everything wrapped under it: the tenant is
    /// shredded (doc-16, Shredding).
    #[error("tenant {tenant}: its KEK is destroyed")]
    Destroyed { tenant: u64 },
    /// cladefs: the version of the tenant's KEK that wrapped this key is destroyed (Cloud KMS's
    /// `DESTROYED`, `DESTROY_SCHEDULED`) or trimmed (OpenBao's `min_available_version`): this key is
    /// gone for good, and the cell it is of with it; the tenant's KEK and its other versions live, its
    /// other cells unharmed (board 8479). Never a refusal of the tenant: the KMS said nothing of its
    /// KEK. Only an unwrap's: a wrap is under the KEK's newest version, whose loss is
    /// [`Error::Destroyed`].
    #[error("tenant {tenant}: version {version} of its KEK, which wrapped this key, is destroyed")]
    VersionGone { tenant: u64, version: String },
    /// cladefs: the version of the tenant's KEK that wrapped this key is disabled (Cloud KMS's
    /// `DISABLED`) or below what the key decrypts (OpenBao's `min_decryption_version`), for now: as
    /// [`Error::VersionGone`], that version's alone, never the tenant's (board 8479, hotbed question
    /// 457).
    #[error("tenant {tenant}: version {version} of its KEK, which wrapped this key, is disabled")]
    VersionDisabled { tenant: u64, version: String },
    /// A wrapped key not wrapped by this tenant's KEK: another tenant's, a version it never had,
    /// tampered with or corrupt.
    #[error("tenant {tenant}: {source}")]
    Unauthentic { tenant: u64, source: Unauthentic },
    /// cladefs: the bucket KMS's (TASK-411.27): the tenant's KEK object is wrapped by a master key,
    /// of ID `id`, that is none of this host's (`held`, their IDs): a host given the wrong keys, or
    /// a rotation's newest before this host has it. Never taken for a tenant with no KEK.
    #[error(
        "tenant {tenant}: its KEK is wrapped by master key {id}, which this host has not (it has \
         {held}): CLADEFS_MASTER_KEY"
    )]
    UnknownMasterKey { tenant: u64, id: String, held: String },
    /// cladefs: the bucket KMS's (TASK-633.6): a key wrapped under the tenant's KEK in another
    /// bucket, of identity `bucket`, than this KMS's: asked of the wrong bucket's KMS, which says
    /// nothing of the tenant's KEK. Never a revocation.
    #[error("tenant {tenant}: a key wrapped in the bucket KMS of another bucket ({bucket:016x})")]
    Elsewhere { tenant: u64, bucket: u64 },
    /// The KMS failed. What was asked may or may not have taken effect.
    #[error("tenant {tenant}: the KMS failed: {source}")]
    Io { tenant: u64, source: io::Error },
}

#[cfg(all(test, feature = "crypto"))]
mod portable_tests {
    use super::{has_host_local_options, portable_url, validate_pin_url};

    #[test]
    fn portable_url_strips_host_local_options_and_detects_them() {
        assert!(!has_host_local_options("aws-kms://us-east-1?key=alias/t-{tenant}"));
        assert!(!has_host_local_options("openbao://vault:8200/transit?mount=cladefs"));
        assert!(has_host_local_options("openbaos://vault:8200/transit?ca=/etc/cladefs/ca.pem"));
        assert!(has_host_local_options("aws-kms://us-east-1?keys=/etc/cladefs/keys.toml"));
        // Percent-encoded option names are decoded before checking (review 427 #2661).
        assert!(has_host_local_options("openbaos://vault:8200/transit?%63a=/etc/cladefs/ca.pem"));
        assert!(has_host_local_options("aws-kms://us-east-1?%6beys=/etc/cladefs/keys.toml"));
        // `local://` treats everything after `local://` as a literal filesystem path (#2660).
        assert!(!has_host_local_options("local:///tmp/kms?keys=/etc/k"));
        assert_eq!(portable_url("local:///tmp/kms?keys=/etc/k"), "local:///tmp/kms?keys=/etc/k");
        assert_eq!(
            portable_url("openbaos://vault:8200/transit?%63a=/etc/cladefs/ca.pem"),
            "openbaos://vault:8200/transit"
        );
        assert_eq!(
            portable_url(
                "openbaos://vault:8200/transit?namespace=ns&ca=/etc/ca.pem&%6beys=/etc/k.toml&key=t-{tenant}"
            ),
            "openbaos://vault:8200/transit?namespace=ns&key=t-{tenant}"
        );
        // Syntax validation rejects unusable pins without remote access (#2662).
        assert!(validate_pin_url("aws-kms://us-east-1?key=alias/cladefs-tenant-{tenant}").is_ok());
        assert!(validate_pin_url("aws-kms://us-east-1").is_err());
        assert!(validate_pin_url("local:///var/lib/cladefs/kms").is_ok());
        assert!(validate_pin_url("local://relative/path").is_err());
        assert!(
            validate_pin_url("openbaos://vault:8200/transit?key=t-{tenant}&%63a=/etc/ca.pem")
                .is_err()
        );
        assert!(validate_pin_url("unknown://foo").is_err());
    }
}
