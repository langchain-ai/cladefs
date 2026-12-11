// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs's own: Google Cloud KMS as a [`Kms`] (TASK-411.18), over its REST API: a tenant's KEK is
//! a symmetric `cryptoKey` (purpose `ENCRYPT_DECRYPT`) the tenant grants cladefs's service account
//! `roles/cloudkms.cryptoKeyEncrypterDecrypter` on; a wrap is its `:encrypt` of the key's 32
//! bytes, an unwrap its `:decrypt`, under whichever of the key's versions encrypted them while
//! the KMS keeps it.
//!
//! Its URL is `gcp-kms://projects/P/locations/L/keyRings/R?key=TEMPLATE[&keys=FILE]`
//! ([`KeyNames`]): a tenant's key is named by the template, a `cryptoKey` id in ring `R`, or by an
//! override, an id there too or a key's whole resource name, `projects/../cryptoKeys/K`, in a
//! project of the tenant's own (BYOK). Each name is checked as the URL is read.
//!
//! Its credentials are Application Default Credentials, as `object_store` has them for cladefs's
//! `gs://` buckets: a service account's key file or a user's credentials at
//! `GOOGLE_APPLICATION_CREDENTIALS`, gcloud's well-known file, or else the metadata server
//! (GCE, GKE's workload identity); or, for development alone, the access token
//! [`TOKEN_VAR`] holds (`gcloud auth print-access-token`), which expires within the hour.
//! `GOOGLE_CLOUD_QUOTA_PROJECT` names the project billed for its calls, if not the key's.
//! Tokens are sent to the KMS alone, and neither they nor keys are logged or in any error. A key's
//! bytes, in base64, are zeroed in the buffers this module owns; the HTTP client's and TLS's own
//! copies are not.
//!
//! Each call binds the tenant as associated data ([`aad`]), so that the KMS refuses what it
//! encrypted for one tenant to another, even under one key; and carries CRC32Cs of what it sends,
//! checked by the KMS, and checks those of what it gets back, so that bytes corrupt in transit
//! fail the call rather than make a key no unwrap gives back. What it keeps of a wrapped key is
//! [`real`]'s: a header naming the backend and the key's resource name, then the KMS's ciphertext.

use super::background::Background;
use super::http::{self, Unread};
use super::retry::{self, Failed};
use super::{Error, KeyNames, Origin, OverrideFiles, Vars, real};
use crate::{KEY_LEN, Secret, Unauthentic, Wrapped};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::Bytes;
use object_store::StaticCredentialProvider;
use object_store::gcp::{GcpCredential, GcpCredentialProvider, GoogleCloudStorageBuilder};
use serde::Deserialize;
use std::io;
use std::sync::Arc;
use std::time::Duration;
use zeroize::{Zeroize as _, Zeroizing};

/// The scheme of its URLs, and the backend its wrapped keys' headers name.
const SCHEME: &str = "gcp-kms";

/// Where its calls go.
const ENDPOINT: &str = "https://cloudkms.googleapis.com/v1/";

/// For development: an OAuth access token to call the KMS with, in place of Application Default
/// Credentials (`gcloud auth print-access-token`).
pub const TOKEN_VAR: &str = "CLADEFS_KMS_GCP_TOKEN";

/// The project billed for its calls, if not the one each key is in: Google's own client libraries'
/// variable.
const QUOTA_PROJECT_VAR: &str = "GOOGLE_CLOUD_QUOTA_PROJECT";

/// The variables Application Default Credentials are read from, as `object_store`'s
/// `GoogleCloudStorageBuilder::from_env` reads them: each `GOOGLE_*` it takes as its own
/// configuration's key, and its own `SERVICE_ACCOUNT`.
const ADC_VARS: [&str; 6] = [
    "GOOGLE_APPLICATION_CREDENTIALS",
    "GOOGLE_SERVICE_ACCOUNT",
    "GOOGLE_SERVICE_ACCOUNT_PATH",
    "GOOGLE_SERVICE_ACCOUNT_KEY",
    "GOOGLE_BEARER_TOKEN",
    "SERVICE_ACCOUNT",
];

/// The variables its credentials are read from ([`credentials`]): a bucket's own replace the
/// host's as one (board 8485, `super::vars`).
pub(super) const CREDENTIAL_VARS: &[&str] = &[
    TOKEN_VAR,
    QUOTA_PROJECT_VAR,
    ADC_VARS[0],
    ADC_VARS[1],
    ADC_VARS[2],
    ADC_VARS[3],
    ADC_VARS[4],
    ADC_VARS[5],
];

/// What a call waits for an answer at most, and for a connection.
const TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// The KMS `url` names ([`super::from_url_with`]), of `origin`, its credentials as `vars` give
/// them.
pub(super) fn from_url(
    url: &str,
    vars: &Vars,
    origin: Origin,
    files: Option<&OverrideFiles>,
) -> Result<super::Shared, String> {
    let (ring, names) = parse(url, origin, files)?;
    let credentials = credentials(vars).map_err(|why| format!("{url}: {why}"))?;
    let quota_project = vars.get(QUOTA_PROJECT_VAR).map(str::to_owned);
    let kms = GcpKms::new(ENDPOINT, ring, names, credentials, quota_project);
    Ok(Arc::new(kms.map_err(|why| format!("{url}: {why}"))?))
}

pub(super) fn check_url(url: &str, origin: Origin) -> Result<(), String> {
    parse(url, origin, None).map(drop)
}

/// Whether `project` is syntactically a GCP project ID: lowercase letters, digits, hyphens, or a
/// domain-scoped `example.com:id`.
pub(super) fn valid_project(project: &str) -> bool {
    let project_char = |c: char| matches!(c, 'a'..='z' | '0'..='9' | '-' | '.' | ':');
    !project.is_empty() && project.chars().all(project_char)
}

/// Literal GCP project IDs named by a host's own `gcp-kms://` URL (its ring's, and its template's
/// if the template is a full resource name without `{tenant}` in the project segment; board 9686).
pub(super) fn url_projects(url: &str) -> Vec<String> {
    let Some(rest) = url.strip_prefix("gcp-kms://") else { return Vec::new() };
    let (ring, query) = rest.split_once('?').unwrap_or((rest, ""));
    let segments: Vec<&str> = ring.split('/').collect();
    let mut projects = Vec::new();
    if let ["projects", project, "locations", _, "keyRings", _] = segments[..]
        && valid_project(project)
    {
        projects.push(project.to_owned());
    }
    for (name, value) in url::form_urlencoded::parse(query.as_bytes()) {
        if name == "key"
            && let Some(rest) = value.strip_prefix("projects/")
            && let Some(project) = rest.split('/').next()
            && valid_project(project)
            && !projects.iter().any(|existing| existing == project)
        {
            projects.push(project.to_owned());
        }
    }
    projects
}

/// The key ring `url` names and its tenants' keys' names, each checked: of `origin` the registry of
/// buckets, no file of the host's named (board 8525) and only allowed GCP projects (board 9686).
fn parse(
    url: &str,
    origin: Origin,
    files: Option<&OverrideFiles>,
) -> Result<(String, KeyNames), String> {
    let usage = "gcp-kms://projects/P/locations/L/keyRings/R?key=TEMPLATE[&keys=FILE]";
    let rest = url.strip_prefix("gcp-kms://").expect("a gcp-kms:// URL");
    let (ring, query) = rest.split_once('?').unwrap_or((rest, ""));
    let segments: Vec<&str> = ring.split('/').collect();
    let ["projects", project, "locations", location, "keyRings", id] = segments[..] else {
        return Err(format!("{url:?} names no key ring: {usage}"));
    };
    check_ring(project, location, id).map_err(|why| format!("{url:?}: {why}"))?;
    origin.gcp_project(project).map_err(|why| format!("{url:?}: {why}"))?;
    let query: Vec<(String, String)> =
        url::form_urlencoded::parse(query.as_bytes()).into_owned().collect();
    if let Some((name, _)) = query.iter().find(|(name, _)| !matches!(&name[..], "key" | "keys")) {
        return Err(format!("{url:?}: no parameter {name:?}: {usage}"));
    }
    let query_pairs = query.iter().map(|(name, value)| (&name[..], &value[..]));
    let names = KeyNames::of_query_in(query_pairs, origin, check_key, files)
        .map_err(|why| format!("{url:?}: {why}"))?;
    // The template, as the longest tenant names it: its other tenants' names are as valid.
    check_key(&names.of(u64::MAX)).map_err(|why| format!("{url:?}: the key template, {why}"))?;
    // A template naming keys whole names their project: one the host allows, as the template has
    // it, so that a project containing `{tenant}` is refused too (board 9686).
    if let Some(rest) = names.template().strip_prefix("projects/") {
        let template_project = rest.split('/').next().unwrap_or_default();
        origin
            .gcp_project(template_project)
            .map_err(|why| format!("{url:?}: the key template, {why}"))?;
    }
    Ok((ring.to_owned(), names))
}

/// Checks a key ring's resource name, of `project`, `location` and `id`, is one Cloud KMS has.
fn check_ring(project: &str, location: &str, id: &str) -> Result<(), String> {
    if !valid_project(project) {
        return Err(format!("no project {project:?}"));
    }
    let location_char = |c: char| matches!(c, 'a'..='z' | '0'..='9' | '-');
    if location.is_empty() || !location.chars().all(location_char) {
        return Err(format!("no location {location:?}"));
    }
    check_id(id).map_err(|why| format!("no key ring {id:?}: {why}"))
}

/// Checks `id` is a key ring's or a key's: 1 to 63 letters, digits, `_` and `-`.
fn check_id(id: &str) -> Result<(), &'static str> {
    let id_char = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-');
    match (1..=63).contains(&id.len()) && id.chars().all(id_char) {
        true => Ok(()),
        false => Err("an ID is 1 to 63 letters, digits, _ and -"),
    }
}

/// Checks `name`, a key's id in the URL's ring or its whole resource name, names one Cloud KMS
/// has.
fn check_key(name: &str) -> Result<(), String> {
    let refused = |why: &str| format!("{name:?}, names no key: {why}");
    if !name.starts_with("projects/") {
        return check_id(name).map_err(refused);
    }
    let segments: Vec<&str> = name.split('/').collect();
    let ["projects", project, "locations", location, "keyRings", ring_id, "cryptoKeys", id] =
        segments[..]
    else {
        return Err(refused("projects/P/locations/L/keyRings/R/cryptoKeys/K"));
    };
    check_ring(project, location, ring_id).map_err(|why| refused(&why))?;
    check_id(id).map_err(refused)
}

/// The resource name of the key `name` names, an id in `ring` or a resource name itself.
fn qualified(ring: &str, name: &str) -> String {
    match name.starts_with("projects/") {
        true => name.to_owned(),
        false => format!("{ring}/cryptoKeys/{name}"),
    }
}

/// The credentials its calls carry, as `vars` give them: [`TOKEN_VAR`]'s token, if it has one,
/// else Application Default Credentials, found as `object_store` finds them for a `gs://` bucket
/// but in `vars` alone ([`ADC_VARS`]), never the process's environment (board 8485). The token's
/// copies in `object_store`'s `GcpCredential`, and its provider's, are theirs, which nothing here
/// zeroes (board 8589).
fn credentials(vars: &Vars) -> Result<GcpCredentialProvider, String> {
    if let Some(bearer) = vars.get(TOKEN_VAR) {
        let bearer = bearer.to_owned();
        return Ok(Arc::new(StaticCredentialProvider::new(GcpCredential { bearer })));
    }
    // A client of a bucket it never calls: its credentials are what it is built for.
    let mut gcs = GoogleCloudStorageBuilder::new().with_bucket_name("cladefs-kms-credentials");
    for name in ADC_VARS {
        let Some(value) = vars.get(name) else { continue };
        gcs = match name {
            "SERVICE_ACCOUNT" => gcs.with_service_account_path(value),
            name => {
                let key =
                    name.to_ascii_lowercase().parse().map_err(|err| format!("{name}: {err}"))?;
                gcs.with_config(key, value)
            }
        };
    }
    let gcs = gcs.build().map_err(|err| format!("Application Default Credentials: {err}"))?;
    Ok(gcs.credentials().clone())
}

/// What its calls bind the tenant with: `cladefs-tenant:` and the tenant in base 32.
fn aad(tenant: u64) -> Vec<u8> {
    format!("cladefs-tenant:{}", base32_id::Short(tenant)).into_bytes()
}

/// The CRC32C of `bytes`, as the KMS has its integrity fields.
fn crc32c(bytes: &[u8]) -> u64 {
    crc_fast::checksum(crc_fast::CrcAlgorithm::Crc32Iscsi, bytes)
}

/// Google Cloud KMS, its tenants' keys in a key ring, or named whole ([`self`]). Its calls run on
/// the shared KMS runtime (board 8477, [`Background`]).
struct GcpKms {
    inner: Arc<Inner>,
    runtime: Background,
}

/// What [`GcpKms`]'s calls share, on its runtime.
struct Inner {
    /// Where its calls go: [`ENDPOINT`], but in tests.
    endpoint: String,
    /// The key ring's resource name, `projects/P/locations/L/keyRings/R`.
    ring: String,
    names: KeyNames,
    http: reqwest::Client,
    credentials: GcpCredentialProvider,
    quota_project: Option<String>,
}

impl GcpKms {
    /// The KMS at `endpoint` ([`ENDPOINT`]), its tenants' keys in `ring` named by `names`, called
    /// with `credentials`, billing `quota_project` if given.
    fn new(
        endpoint: &str,
        ring: String,
        names: KeyNames,
        credentials: GcpCredentialProvider,
        quota_project: Option<String>,
    ) -> Result<Self, String> {
        // No redirect followed (board 8527): one would take a request's body, a key in the clear
        // among them, elsewhere.
        let http = reqwest::Client::builder()
            .timeout(TIMEOUT)
            .connect_timeout(CONNECT_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|err| format!("an HTTP client: {err}"))?;
        let runtime = Background::shared().map_err(|err| format!("its runtime: {err}"))?;
        let endpoint = endpoint.to_owned();
        let inner = Inner { endpoint, ring, names, http, credentials, quota_project };
        Ok(Self { inner: Arc::new(inner), runtime })
    }
}

/// What a call asks of the KMS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Encrypt,
    Decrypt,
}

impl Op {
    fn method(self) -> &'static str {
        match self {
            Op::Encrypt => "encrypt",
            Op::Decrypt => "decrypt",
        }
    }
}

/// `EncryptRequest`, as JSON.
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct EncryptRequest<'a> {
    plaintext: &'a str,
    plaintext_crc32c: String,
    additional_authenticated_data: &'a str,
    additional_authenticated_data_crc32c: String,
}

/// `EncryptResponse`, what of it is read.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EncryptResponse {
    name: String,
    ciphertext: String,
    ciphertext_crc32c: Option<Int64>,
    #[serde(default)]
    verified_plaintext_crc32c: bool,
    #[serde(default)]
    verified_additional_authenticated_data_crc32c: bool,
}

/// `DecryptRequest`, as JSON.
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct DecryptRequest<'a> {
    ciphertext: &'a str,
    ciphertext_crc32c: String,
    additional_authenticated_data: &'a str,
    additional_authenticated_data_crc32c: String,
}

/// `DecryptResponse`, what of it is read.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DecryptResponse {
    #[serde(default)]
    plaintext: String,
    plaintext_crc32c: Option<Int64>,
}

/// A protobuf `int64`, as JSON has it: a string of decimal digits, or a number.
#[derive(Deserialize)]
#[serde(untagged)]
enum Int64 {
    String(String),
    Number(u64),
}

impl Int64 {
    fn value(&self) -> Option<u64> {
        match self {
            // Not a number: none, which its caller refuses.
            Int64::String(digits) => digits.parse().ok(),
            Int64::Number(number) => Some(*number),
        }
    }
}

impl Inner {
    async fn wrap_now(&self, tenant: u64, key: &Secret) -> Result<Wrapped, Error> {
        let name = qualified(&self.ring, &self.names.of(tenant));
        let aad = aad(tenant);
        let (plaintext, aad_base64) =
            (Zeroizing::new(BASE64.encode(key.expose())), BASE64.encode(&aad));
        let request = EncryptRequest {
            plaintext: &plaintext,
            plaintext_crc32c: crc32c(key.expose()).to_string(),
            additional_authenticated_data: &aad_base64,
            additional_authenticated_data_crc32c: crc32c(&aad).to_string(),
        };
        let answer = self.call(tenant, &name, Op::Encrypt, http::json(&request)).await?;
        let corrupt = |why: &str| io_error(tenant, &name, Op::Encrypt, format!("its answer {why}"));
        let response: EncryptResponse = serde_json::from_slice(&answer)
            .map_err(|err| corrupt(&format!("is not an EncryptResponse: {err}")))?;
        if !(response.verified_plaintext_crc32c
            && response.verified_additional_authenticated_data_crc32c)
        {
            return Err(corrupt("verified not the request's CRC32Cs"));
        }
        if !response
            .name
            .strip_prefix(&name)
            .is_some_and(|version| version.starts_with("/cryptoKeyVersions/"))
        {
            return Err(corrupt(&format!("names another key's version, {:?}", response.name)));
        }
        let ciphertext = BASE64
            .decode(&response.ciphertext)
            .map_err(|err| corrupt(&format!("holds no ciphertext in base64: {err}")))?;
        if response.ciphertext_crc32c.as_ref().and_then(Int64::value) != Some(crc32c(&ciphertext)) {
            return Err(corrupt("holds a ciphertext not of its CRC32C"));
        }
        Ok(real::wrapped(SCHEME, &name, &ciphertext))
    }

    async fn unwrap_now(&self, tenant: u64, wrapped: &Wrapped) -> Result<Secret, Error> {
        let name = qualified(&self.ring, &self.names.of(tenant));
        let unauthentic = |source| Error::Unauthentic { tenant, source };
        let ciphertext = real::ciphertext(wrapped, SCHEME, &name).map_err(unauthentic)?;
        let aad = aad(tenant);
        let (ciphertext_base64, aad_base64) = (BASE64.encode(ciphertext), BASE64.encode(&aad));
        let request = DecryptRequest {
            ciphertext: &ciphertext_base64,
            ciphertext_crc32c: crc32c(ciphertext).to_string(),
            additional_authenticated_data: &aad_base64,
            additional_authenticated_data_crc32c: crc32c(&aad).to_string(),
        };
        let answer = self.call(tenant, &name, Op::Decrypt, http::json(&request)).await?;
        let corrupt = |why: &str| io_error(tenant, &name, Op::Decrypt, format!("its answer {why}"));
        let parsed = serde_json::from_slice::<DecryptResponse>(&answer);
        drop(answer);
        let mut response =
            parsed.map_err(|err| corrupt(&format!("is not a DecryptResponse: {err}")))?;
        let decoded = BASE64.decode(&response.plaintext);
        response.plaintext.zeroize();
        let plaintext =
            Zeroizing::new(decoded.map_err(|_| corrupt("holds no plaintext in base64"))?);
        if response.plaintext_crc32c.as_ref().and_then(Int64::value) != Some(crc32c(&plaintext)) {
            return Err(corrupt("holds a plaintext not of its CRC32C"));
        }
        // Only cladefs encrypts with its tenants' associated data, and only keys.
        let key = <&[u8; KEY_LEN]>::try_from(&plaintext[..])
            .map_err(|_| unauthentic(Unauthentic("a wrapped key, of the wrong length")))?;
        Ok(Secret::from_bytes(key))
    }

    /// The body of the KMS's answer to `op` with key `name` for `tenant`, of request `body`:
    /// tried again while it fails as it may not next time, the service throttling it among them
    /// ([`retry`], board 8473), as Google's client libraries retry `Encrypt` and `Decrypt`.
    async fn call(
        &self,
        tenant: u64,
        name: &str,
        op: Op,
        body: Bytes,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        retry::retried(|| self.attempt(tenant, name, op, body.clone())).await
    }

    async fn attempt(
        &self,
        tenant: u64,
        name: &str,
        op: Op,
        body: Bytes,
    ) -> Result<Zeroizing<Vec<u8>>, Failed<Error>> {
        let failed = |why: String| io_error(tenant, name, op, why);
        // The provider's own errors name no token: it retries its own requests.
        let credential = self
            .credentials
            .get_credential()
            .await
            .map_err(|err| Failed::refused(failed(format!("credentials: {err}"))))?;
        let mut request = self
            .http
            .post(format!("{}{name}:{}", self.endpoint, op.method()))
            .bearer_auth(&credential.bearer)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body);
        if let Some(project) = &self.quota_project {
            request = request.header("x-goog-user-project", project);
        }
        let unread = |unread: Unread, after: Option<Duration>| match unread.transient() {
            true => Failed::transient(failed(unread.why()), after),
            false => Failed::refused(failed(unread.why())),
        };
        let response = request.send().await.map_err(|err| unread(Unread::Transport(err), None))?;
        let status = response.status();
        let after = retry::retry_after(response.headers());
        let body_after = retry::transient_status(status.as_u16()).then_some(after).flatten();
        let answer = match http::body(response, http::MAX).await {
            Ok(answer) => answer,
            // A 429/5xx is transient whatever its body (including a proxy's oversized HTML error
            // page); keep the bounded read but retry rather than refusing immediately (board 14812).
            Err(Unread::TooLong(_)) if retry::transient_status(status.as_u16()) => {
                let refused = refusal(tenant, name, op, status.as_u16(), &[]);
                return Err(Failed { after, ..refused });
            }
            Err(err) => return Err(unread(err, body_after)),
        };
        if status.is_success() {
            return Ok(answer);
        }
        let refused = refusal(tenant, name, op, status.as_u16(), &answer);
        Err(Failed { after, ..refused })
    }
}

impl_runtime_kms!(GcpKms);

/// `google.rpc.Status`, as the KMS answers a call it refuses, what of it is read.
#[derive(Default, Deserialize)]
struct Status {
    #[serde(default)]
    message: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    details: Vec<Detail>,
}

/// One of a [`Status`]'s details: an `ErrorInfo`'s reason, a `PreconditionFailure`'s violations.
#[derive(Deserialize)]
struct Detail {
    #[serde(default)]
    reason: String,
    #[serde(default)]
    violations: Vec<Violation>,
}

#[derive(Deserialize)]
struct Violation {
    #[serde(default, rename = "type")]
    kind: String,
    #[serde(default)]
    subject: String,
}

/// What the KMS's refusal of `op` with key `name` for `tenant`, of HTTP status `code` and body
/// `body`, means (as Cloud KMS answered each, TASK-411.18's notes):
///
/// - 429 or 5xx, whatever its body: the service throttled the call (`RESOURCE_EXHAUSTED`, its
///   quota) or failed, which says nothing of the tenant's key: [`Error::Io`], tried again (board
///   8473);
/// - `NOT_FOUND`, the key named not found ("CryptoKey NAME not found.", a key ring missing
///   too): the tenant has no KEK, [`Error::NoSuchTenant`]. Any other thing not found (a
///   project, a location) is the URL's, not the tenant's: [`Error::Io`];
/// - `PERMISSION_DENIED` of IAM (`ErrorInfo` reason `IAM_PERMISSION_DENIED`, or none given), the
///   tenant took cladefs's role on its key away, or the key is in a project cladefs may not see:
///   [`Error::Revoked`]. Of any other reason, the host's or its project's configuration, not the
///   tenant's key: the KMS API disabled, billing, VPC Service Controls, the quota project, the
///   token's scopes ([`denial`], board 8481): [`Error::Io`], naming the reason;
/// - `FAILED_PRECONDITION`, a version not enabled ("NAME/cryptoKeyVersions/N is not enabled,
///   current state is: S.", [`version_state`]): of an encrypt, the key's primary version, so the
///   tenant's KEK: `DISABLED` [`Error::Revoked`], `DESTROYED` and `DESTROY_SCHEDULED`
///   [`Error::Destroyed`]; of a decrypt, the version that wrapped the key alone, its loss no
///   other cell's (board 8479): [`Error::VersionDisabled`], [`Error::VersionGone`];
/// - `INVALID_ARGUMENT` of a decrypt, not of a checksum ("Decryption failed."): a ciphertext
///   not the key's, or not of this tenant's associated data, [`Error::Unauthentic`];
/// - anything else, `UNAUTHENTICATED` (cladefs's credentials) among them: [`Error::Io`], transient
///   if the service may answer it next time.
fn refusal(tenant: u64, name: &str, op: Op, code: u16, body: &[u8]) -> Failed<Error> {
    // Not JSON, or not Google's error: the default, the status alone saying what failed.
    let rpc = serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|value| serde_json::from_value::<Status>(value.get("error")?.clone()).ok())
        .unwrap_or_default();
    let status = if rpc.status.is_empty() { "no status" } else { &rpc.status[..] };
    let failed = |why: String| io_error(tenant, name, op, format!("HTTP {code}, {status}: {why}"));
    if retry::transient_status(code) {
        return Failed::transient(failed(rpc.message.clone()), None);
    }
    let reasons = || rpc.details.iter().map(|detail| &detail.reason[..]);
    let checksum = reasons().any(|reason| reason == "INVALID_CHECKSUM");
    let refused = Failed::refused;
    let version = || version_of(&rpc);
    match (&rpc.status[..], version_state(&rpc), op) {
        ("NOT_FOUND", ..) if rpc.message == format!("CryptoKey {name} not found.") => {
            refused(Error::NoSuchTenant { tenant })
        }
        ("PERMISSION_DENIED", ..) => match denial(&rpc) {
            None => refused(Error::Revoked { tenant }),
            Some(reason) => refused(failed(format!(
                "{reason}, the host's or its project's, not the tenant's key: {}",
                rpc.message
            ))),
        },
        ("FAILED_PRECONDITION", Some("DISABLED"), Op::Encrypt) => {
            refused(Error::Revoked { tenant })
        }
        ("FAILED_PRECONDITION", Some("DESTROYED" | "DESTROY_SCHEDULED"), Op::Encrypt) => {
            refused(Error::Destroyed { tenant })
        }
        ("FAILED_PRECONDITION", Some("DISABLED"), Op::Decrypt) => {
            refused(Error::VersionDisabled { tenant, version: version() })
        }
        ("FAILED_PRECONDITION", Some("DESTROYED" | "DESTROY_SCHEDULED"), Op::Decrypt) => {
            refused(Error::VersionGone { tenant, version: version() })
        }
        ("INVALID_ARGUMENT", _, Op::Decrypt) if !checksum => refused(Error::Unauthentic {
            tenant,
            source: Unauthentic("a wrapped key, refused by the KMS"),
        }),
        // Retried as Google's client libraries retry, and a checksum failed in transit.
        (status, ..) => Failed {
            transient: matches!(
                status,
                "UNAVAILABLE" | "DEADLINE_EXCEEDED" | "INTERNAL" | "RESOURCE_EXHAUSTED"
            ) || checksum,
            ..refused(failed(rpc.message.clone()))
        },
    }
}

/// The reason a `PERMISSION_DENIED` gives that is not IAM's refusal of the key, if it gives one:
/// its `ErrorInfo`'s (`SERVICE_DISABLED`, `BILLING_DISABLED`, `SECURITY_POLICY_VIOLATED`,
/// `USER_PROJECT_DENIED`, `ACCESS_TOKEN_SCOPE_INSUFFICIENT`, ...), the host's or its project's
/// configuration (board 8481). None for `IAM_PERMISSION_DENIED`, or no reason at all, as Cloud KMS
/// refuses a key whose role the tenant took away (TASK-411.18's notes; hotbed question 456).
fn denial(rpc: &Status) -> Option<&str> {
    let mut reasons = rpc.details.iter().map(|detail| &detail.reason[..]);
    reasons.find(|reason| !reason.is_empty() && *reason != "IAM_PERMISSION_DENIED")
}

/// The state of the key version a refusal says is not enabled: its `PreconditionFailure`'s
/// violation, `KEY_` and the state, or else its message's "current state is: S.".
fn version_state(rpc: &Status) -> Option<&str> {
    let violations = rpc.details.iter().flat_map(|detail| &detail.violations);
    let violated = violations.filter_map(|violation| violation.kind.strip_prefix("KEY_")).next();
    violated.or_else(|| {
        let (_, state) = rpc.message.rsplit_once("current state is: ")?;
        Some(state.trim_end_matches('.'))
    })
}

/// The number of the key version a refusal says is not enabled: of its violation's subject, or
/// its message, `.../cryptoKeyVersions/N`; `unknown` if neither names one.
fn version_of(rpc: &Status) -> String {
    let subjects = rpc.details.iter().flat_map(|detail| &detail.violations);
    let mut named = subjects.map(|violation| &violation.subject[..]).chain([&rpc.message[..]]);
    let number = named.find_map(|text| {
        let (_, after) = text.split_once("/cryptoKeyVersions/")?;
        let digits: String = after.chars().take_while(char::is_ascii_digit).collect();
        (!digits.is_empty()).then_some(digits)
    });
    number.unwrap_or_else(|| "unknown".to_owned())
}

/// The [`Error::Io`] of `op` with key `name` for `tenant`, failing as `why` says.
fn io_error(tenant: u64, name: &str, op: Op, why: String) -> Error {
    let source = io::Error::other(format!("Google Cloud KMS, {} with {name}: {why}", op.method()));
    Error::Io { tenant, source }
}

/// Against real Cloud KMS, given an access token.
#[cfg(test)]
mod service;
