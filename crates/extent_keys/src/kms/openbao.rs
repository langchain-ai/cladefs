// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs's own: OpenBao's Transit engine as a [`Kms`] (TASK-411.16): [`OpenBao`]. OpenBao
//! (MPL-2.0) is self-hosted, so the one real KMS cladefs's tests run anywhere, `bao server -dev`
//! ([`crate::testing::openbao::DevServer`]).

use super::background::Background;
use super::http::{self, Unread};
use super::retry::{self, Failed};
use super::{Error, KeyNames, Kms, Origin, OverrideFiles, Vars};
use crate::{KEY_LEN, Secret, Unauthentic, Wrapped};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::Bytes;
use reqwest::header::HeaderValue;
use reqwest::{Method, StatusCode};
use serde::Deserialize;
use std::future::Future;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use zeroize::{Zeroize as _, Zeroizing};

/// The environment variable holding the token cladefs's processes call OpenBao with.
pub const TOKEN_ENV: &str = "CLADEFS_KMS_OPENBAO_TOKEN";

/// The environment variable naming a file holding the token, in place of [`TOKEN_ENV`]: read when
/// the KMS is made, and again whenever OpenBao refuses a call (403), so that a token renewed in it
/// (OpenBao Agent's file sink) is taken up.
pub const TOKEN_FILE_ENV: &str = "CLADEFS_KMS_OPENBAO_TOKEN_FILE";

/// OpenBao's port, if a URL names none.
const DEFAULT_PORT: u16 = 8200;

/// The start of what a real KMS of cladefs's wraps: its own, then the format of the rest.
const MAGIC: &[u8; 4] = b"fxkm";

/// The format of what [`OpenBao`] wraps, frozen at 1 (doc-28, board 10042).
pub const FORMAT: formats::Format = formats::Format::new("kms openbao", 1, 1);

/// The backend a wrapped key's header names.
const BACKEND: &[u8] = b"openbao";

/// What starts the ciphertexts Transit makes, before their key's version.
const CIPHERTEXT_PREFIX: &str = "vault:v";

/// The longest key name a header holds.
const MAX_NAME_LEN: usize = 255;

/// How long a connection to OpenBao may take to make.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// How long one request may take, connecting, sending and reading its reply.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// The token [`OpenBao`] calls with, or where it is.
pub enum Token {
    /// The token itself, zeroed when dropped (board 8589).
    Value(String),
    /// A file holding it, white space around it ignored, read again as [`TOKEN_FILE_ENV`] says.
    File(PathBuf),
}

impl Token {
    /// The token `vars` give: [`TOKEN_ENV`]'s, or [`TOKEN_FILE_ENV`]'s file, exactly one of them
    /// set (board 8485: a bucket's own, or the host's).
    pub fn of_vars(vars: &Vars) -> Result<Self, String> {
        match (vars.get(TOKEN_ENV), vars.get(TOKEN_FILE_ENV)) {
            (Some(token), None) => Ok(Self::Value(token.to_owned())),
            (None, Some(path)) => Ok(Self::File(path.into())),
            (Some(_), Some(_)) => {
                Err(format!("both {TOKEN_ENV} and {TOKEN_FILE_ENV} are set: one"))
            }
            (None, None) => {
                Err(format!("OpenBao's token is in neither {TOKEN_ENV} nor {TOKEN_FILE_ENV}"))
            }
        }
    }
}

impl Drop for Token {
    fn drop(&mut self) {
        if let Token::Value(token) = self {
            token.zeroize();
        }
    }
}

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Value(_) => f.write_str("Token::Value(..)"),
            Self::File(path) => f.debug_tuple("Token::File").field(path).finish(),
        }
    }
}

/// OpenBao's Transit engine (openbao.org/api-docs/secret/transit), as a KMS: each tenant's KEK a
/// Transit key, named as [`KeyNames`] says, which never leaves it. Its URL is
/// `openbao://HOST[:PORT]/MOUNT?key=TEMPLATE[&keys=FILE][&namespace=NS]`, or `openbaos://` over
/// TLS, which may add `&ca=FILE`, a PEM file of the only CAs trusted (the system's are, without
/// it). `MOUNT` is the Transit engine's path, `NS` its namespace (`X-Vault-Namespace`); the token
/// is [`Token`]'s. `openbao://` sends the token in the clear: for a loopback or a trusted network.
///
/// A wrap is an `encrypt` of the key under the tenant's key's newest version; an unwrap a
/// `decrypt`, under whichever version made it, as long as the key keeps it. What it wraps is a
/// header, [`MAGIC`], [`FORMAT`] (1), the backend's name ([`BACKEND`], a byte of its length
/// first), the tenant (big-endian) and the key's name (two bytes of its length, big-endian,
/// first), then Transit's ciphertext (`vault:vN:...`). The header lets an unwrap refuse a key
/// wrapped by another KMS, for another tenant or under another key without asking OpenBao; it is
/// the `associated_data` of the encryption, so that one changed fails its AES-GCM's (or
/// ChaCha20-Poly1305's) check, and its `context`, so that a key made `derived` derives one of its
/// own for it. The keys must be of a type that encrypts with associated data: `aes256-gcm96`,
/// Transit's default, or `chacha20-poly1305`.
///
/// What it is told maps to [`Error`] as follows, each as OpenBao 2.7 says it (its tests check
/// each): a key not found (a 404 reading it, after a 403) is [`Error::NoSuchTenant`] when wrapping,
/// [`Error::Destroyed`] when unwrapping, as the header says it wrapped; a key soft-deleted, or a
/// refused call (403) of a token OpenBao knows (`auth/token/lookup-self`), is [`Error::Revoked`];
/// the version that wrapped a key unwrapped below the key's `min_decryption_version` is
/// [`Error::VersionDisabled`], trimmed (below `min_available_version`) [`Error::VersionGone`], that
/// version's alone, never the tenant's (board 8479); a ciphertext failing its check, or of a
/// version the key never had, [`Error::Unauthentic`]; anything else, a token OpenBao refuses
/// altogether, a missing mount, the network or the server failing, [`Error::Io`], saying what
/// failed. A 403 is read on as it is because OpenBao answers one both for a token lacking rights
/// to a key and for an encryption of a key that does not exist, which would make it (Transit's
/// upsert), with a token that may not: the key's metadata says which. Nothing it says is
/// [`Error::NoSuchTenant`] but a key OpenBao says it has not, which cladefs refuses as destroyed
/// (TASK-411.28). A mount the token has no rights to, there or not, is one whose keys it
/// may not use: revoked, as OpenBao refuses the token before it looks for the mount.
///
/// The token needs, of each tenant's key `NAME`: `update` on `MOUNT/encrypt/NAME` and
/// `MOUNT/decrypt/NAME`, `read` on `MOUNT/keys/NAME` (without which a tenant without a key is
/// refused as revoked, rather than as having no key), and `auth/token/lookup-self`
/// (in the `default` policy); and not `create` on `MOUNT/encrypt/NAME`, which would make a key for
/// each tenant wrapping without one.
///
/// A call failing as the network does, or with a 412, 429 or 5xx, is tried again through
/// [`super::retry`] (jittered exponential backoff, honouring `Retry-After` up to 30 s; board 9386);
/// each connection may take [`CONNECT_TIMEOUT`], each request [`REQUEST_TIMEOUT`]. Its calls run on
/// the shared KMS runtime, so that
/// whatever polls its futures, of any executor or none, waits for them alone. It logs nothing, and
/// no error says its token; the bytes of keys and of OpenBao's replies it holds are zeroed when
/// dropped, as far as its HTTP client lets it (not that client's own buffers).
pub struct OpenBao {
    inner: Arc<Inner>,
    runtime: Background,
}

/// What [`OpenBao`]'s calls share, on its runtime.
struct Inner {
    client: reqwest::Client,
    /// `http(s)://HOST:PORT/`.
    origin: url::Url,
    /// The Transit engine's path, a segment at a time.
    mount: Vec<String>,
    namespace: Option<HeaderValue>,
    names: KeyNames,
    token: Credentials,
    /// The KMS, as errors name it: its URL, without its query.
    shown: String,
}

/// The KMS `url` names ([`super::from_url_with`]), of `origin`, its token as `vars` give it.
pub(super) fn from_url(
    url: &str,
    vars: &Vars,
    origin: Origin,
    files: Option<&OverrideFiles>,
) -> Result<super::Shared, String> {
    let token = Token::of_vars(vars).map_err(|why| format!("{url:?}: {why}"))?;
    Ok(Arc::new(OpenBao::of(url, token, origin, files)?))
}

pub(super) fn check_url(url: &str, origin: Origin) -> Result<(), String> {
    ParsedUrl::of(url, origin, None).map(drop)
}

struct ParsedUrl {
    tls: bool,
    ca: Option<String>,
    origin: url::Url,
    mount: Vec<String>,
    namespace: Option<HeaderValue>,
    names: KeyNames,
    shown: String,
}

impl ParsedUrl {
    /// A recorded URL reaches only the permitted hosts, uses TLS remotely, and names no host
    /// files. The checks run before opening any of the files (board 8525).
    fn of(url: &str, origin: Origin, files: Option<&OverrideFiles>) -> Result<Self, String> {
        let at = |why: &dyn std::fmt::Display| format!("{url:?}: {why}");
        let parsed = url::Url::parse(url).map_err(|err| at(&err))?;
        let tls = match parsed.scheme() {
            "openbao" => false,
            "openbaos" => true,
            _ => return Err(at(&"names no OpenBao: openbao:// or openbaos://")),
        };
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(at(&format!("holds credentials: OpenBao's token is {TOKEN_ENV}'s")));
        }
        let host = parsed.host_str().filter(|host| !host.is_empty());
        let host = host.ok_or_else(|| at(&"names no host: openbao://HOST[:PORT]/MOUNT"))?;
        let port = parsed.port().unwrap_or(DEFAULT_PORT);
        origin.host(host, Some(port)).map_err(|why| at(&why))?;
        if !tls {
            origin.cleartext(host).map_err(|why| at(&why))?;
        }
        let mount: Vec<String> = (parsed.path_segments().into_iter().flatten())
            .filter(|segment| !segment.is_empty())
            .map(str::to_owned)
            .collect();
        if mount.is_empty() || mount.iter().any(|segment| segment == "." || segment == "..") {
            return Err(at(&"names no Transit engine's mount: openbao://HOST[:PORT]/MOUNT"));
        }
        let query: Vec<(String, String)> = parsed.query_pairs().into_owned().collect();
        let (mut namespace, mut ca) = (None, None);
        for (name, value) in &query {
            match name.as_str() {
                "key" | "keys" => {}
                "namespace" => namespace = Some(value.as_str()),
                "ca" if tls => ca = Some(value.as_str()),
                "ca" => return Err(at(&"ca=FILE is for openbaos://, over TLS")),
                _ => return Err(at(&format!("{name:?} is none of key, keys, namespace or ca"))),
            }
        }
        if ca.is_some() {
            origin.file("ca=FILE").map_err(|why| at(&why))?;
        }
        let query_pairs = query.iter().map(|(n, v)| (n.as_str(), v.as_str()));
        let names =
            KeyNames::of_query_in(query_pairs, origin, key_name, files).map_err(|why| at(&why))?;
        key_name(&names.of(0)).map_err(|why| at(&why))?;
        let namespace = (namespace.map(HeaderValue::from_str).transpose())
            .map_err(|_| at(&"the namespace is no HTTP header's value"))?;
        let endpoint = format!("{}://{host}:{port}/", if tls { "https" } else { "http" });
        let origin = url::Url::parse(&endpoint).map_err(|err| at(&err))?;
        let shown = format!("{}://{host}:{port}/{}", parsed.scheme(), mount.join("/"));
        Ok(Self { tls, ca: ca.map(str::to_owned), origin, mount, namespace, names, shown })
    }
}

impl OpenBao {
    /// The KMS `url` names (see [`OpenBao`]), calling with `token`: the host's own.
    pub fn new(url: &str, token: Token) -> Result<Self, String> {
        Self::of(url, token, Origin::Host, None)
    }

    fn of(
        url: &str,
        token: Token,
        origin: Origin,
        files: Option<&OverrideFiles>,
    ) -> Result<Self, String> {
        let at = |why: &dyn std::fmt::Display| format!("{url:?}: {why}");
        let ParsedUrl { tls, ca, origin, mount, namespace, names, shown } =
            ParsedUrl::of(url, origin, files)?;
        let mut client = reqwest::Client::builder()
            .user_agent(concat!("cladefs/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .https_only(tls);
        if let Some(path) = ca {
            let pem =
                // OpenBao client credentials live outside the simulation.
                std::fs::read(&path).map_err(|err| at(&format!("the CAs {path:?}: {err}")))?;
            let cas = reqwest::Certificate::from_pem_bundle(&pem)
                .map_err(|err| at(&format!("the CAs {path:?}: {err}")))?;
            if cas.is_empty() {
                return Err(at(&format!("the CAs {path:?}: no PEM certificate")));
            }
            client = client.tls_certs_only(cas);
        }
        let client = client.build().map_err(|err| at(&err))?;
        let token = Credentials::new(token).map_err(|why| at(&why))?;
        let runtime = Background::shared().map_err(|err| at(&format!("its runtime: {err}")))?;
        let inner = Inner { client, origin, mount, namespace, names, token, shown };
        Ok(Self { inner: Arc::new(inner), runtime })
    }

    /// Runs `call` on its runtime ([`Background::run`]).
    fn run<T: Send + 'static>(
        &self,
        tenant: u64,
        call: impl Future<Output = Result<T, Error>> + Send + 'static,
    ) -> impl Future<Output = Result<T, Error>> + Send + 'static {
        self.runtime.run(tenant, call)
    }
}

impl Kms for OpenBao {
    fn wrap(
        &self,
        tenant: u64,
        key: &Secret,
    ) -> impl Future<Output = Result<Wrapped, Error>> + Send {
        let inner = self.inner.clone();
        let request = inner.encryption(tenant, key);
        self.run(tenant, async move { inner.wrap(tenant, request?).await })
    }

    fn unwrap(
        &self,
        tenant: u64,
        wrapped: &Wrapped,
    ) -> impl Future<Output = Result<Secret, Error>> + Send {
        let inner = self.inner.clone();
        let request = inner.decryption(tenant, wrapped);
        self.run(tenant, async move { inner.unwrap(tenant, request?).await })
    }

    fn names(&self) -> Option<&KeyNames> {
        Some(&self.inner.names)
    }
}

/// An encryption to ask of OpenBao: the key's name, the header, and the request's body.
struct Encryption {
    name: String,
    header: Vec<u8>,
    body: Bytes,
}

/// A decryption to ask of OpenBao: the key's name, the version of the key the ciphertext names,
/// and the request's body.
struct Decryption {
    name: String,
    version: u32,
    body: Bytes,
}

/// Which call was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Encrypt,
    /// A decryption of a ciphertext of this version of the key.
    Decrypt(u32),
}

impl Op {
    fn name(self) -> &'static str {
        match self {
            Self::Encrypt => "encrypt",
            Self::Decrypt(_) => "decrypt",
        }
    }
}

impl Inner {
    /// `tenant`'s key's name, if it is one Transit may have.
    fn name_of(&self, tenant: u64) -> Result<String, Error> {
        let name = self.names.of(tenant);
        key_name(&name).map_err(|why| io(tenant, &why))?;
        Ok(name)
    }

    fn encryption(&self, tenant: u64, key: &Secret) -> Result<Encryption, Error> {
        let name = self.name_of(tenant)?;
        let header = header(tenant, &name);
        let plaintext = Zeroizing::new(BASE64.encode(key.expose()));
        let header_text = BASE64.encode(&header);
        let body = http::json(&EncryptRequest {
            plaintext: &plaintext,
            associated_data: &header_text,
            context: &header_text,
        });
        Ok(Encryption { name, header, body })
    }

    fn decryption(&self, tenant: u64, wrapped: &Wrapped) -> Result<Decryption, Error> {
        let unauthentic = |why| Error::Unauthentic { tenant, source: Unauthentic(why) };
        let parsed = Parsed::of(&wrapped.0).map_err(|Unauthentic(why)| unauthentic(why))?;
        if parsed.tenant != tenant {
            return Err(unauthentic("a wrapped key, wrapped for another tenant"));
        }
        let name = self.name_of(tenant)?;
        if parsed.name != name.as_bytes() {
            return Err(unauthentic("a wrapped key, wrapped under another key"));
        }
        let header_text = BASE64.encode(parsed.header);
        let body = http::json(&DecryptRequest {
            ciphertext: parsed.ciphertext,
            associated_data: &header_text,
            context: &header_text,
        });
        Ok(Decryption { name, version: parsed.version, body })
    }

    async fn wrap(&self, tenant: u64, request: Encryption) -> Result<Wrapped, Error> {
        let Encryption { name, header, body } = request;
        let path = self.mounted(&["encrypt", &name]);
        let reply = self.call(tenant, Method::POST, &path, Some(body)).await?;
        if reply.status != StatusCode::OK {
            return Err(self.refusal(tenant, &name, Op::Encrypt, reply).await);
        }
        let encrypted: Reply<Encrypted> = reply.json(tenant, &self.what(Op::Encrypt, &name))?;
        let ciphertext = encrypted.data.ciphertext;
        if Parsed::version_of(&ciphertext).is_none() {
            let why = format!("{}: not Transit's ciphertext", self.what(Op::Encrypt, &name));
            return Err(io(tenant, &why));
        }
        Ok(Wrapped([&header[..], ciphertext.as_bytes()].concat()))
    }

    async fn unwrap(&self, tenant: u64, request: Decryption) -> Result<Secret, Error> {
        let Decryption { name, version, body } = request;
        let op = Op::Decrypt(version);
        let path = self.mounted(&["decrypt", &name]);
        let reply = self.call(tenant, Method::POST, &path, Some(body)).await?;
        if reply.status != StatusCode::OK {
            return Err(self.refusal(tenant, &name, op, reply).await);
        }
        let decrypted: Reply<Decrypted> = reply.json(tenant, &self.what(op, &name))?;
        let mut key = Zeroizing::new(Vec::with_capacity(KEY_LEN + 3));
        let unauthentic = |why| Error::Unauthentic { tenant, source: Unauthentic(why) };
        BASE64
            .decode_vec(decrypted.data.plaintext.as_bytes(), &mut key)
            .map_err(|_| unauthentic("a wrapped key, of no key's bytes"))?;
        let key = <&[u8; KEY_LEN]>::try_from(&key[..])
            .map_err(|_| unauthentic("a wrapped key, of the wrong length"))?;
        Ok(Secret::from_bytes(key))
    }

    /// What OpenBao's refusal of `op` with `tenant`'s key `name` says (see [`OpenBao`]).
    async fn refusal(&self, tenant: u64, name: &str, op: Op, reply: Received) -> Error {
        let why = reply.errors();
        let unauthentic = |why| Error::Unauthentic { tenant, source: Unauthentic(why) };
        match (reply.status, op) {
            (StatusCode::BAD_REQUEST, _) if why.contains("encryption key not found") => {
                missing(tenant, op)
            }
            (StatusCode::BAD_REQUEST, _) if why.contains("soft-deleted key") => {
                Error::Revoked { tenant }
            }
            (StatusCode::BAD_REQUEST, Op::Decrypt(_)) if why.contains("disallowed by policy") => {
                self.probe(tenant, name, op).await
            }
            (StatusCode::BAD_REQUEST, Op::Decrypt(_)) if why.contains("version is too new") => {
                unauthentic("a wrapped key, of a version the tenant's key has not")
            }
            (StatusCode::BAD_REQUEST, Op::Decrypt(_))
                if why.contains("message authentication failed")
                    || why.starts_with("invalid ciphertext") =>
            {
                unauthentic("a wrapped key, by the KMS's integrity check")
            }
            (StatusCode::FORBIDDEN, _) => self.probe(tenant, name, op).await,
            (status, _) => io(tenant, &format!("{}: {status}: {why}", self.what(op, name))),
        }
    }

    /// What became of `tenant`'s key `name` that OpenBao refused `op` with it, as its metadata and
    /// its token's say (see [`OpenBao`]).
    async fn probe(&self, tenant: u64, name: &str, op: Op) -> Error {
        let path = self.mounted(&["keys", name]);
        let reply = match self.call(tenant, Method::GET, &path, None).await {
            Ok(reply) => reply,
            Err(err) => return err,
        };
        let what = format!("reading key {name:?}, refused {}", op.name());
        match reply.status {
            // A key missing has no errors said; a route missing (no such mount) has.
            StatusCode::NOT_FOUND if reply.errors().is_empty() => missing(tenant, op),
            StatusCode::OK => {
                let key: Reply<KeyConfig> = match reply.json(tenant, &self.at(&what)) {
                    Ok(key) => key,
                    Err(err) => return err,
                };
                // A version of the key gone, or disallowed, is that version's: the key, its newer
                // versions, the tenant's other cells, live (board 8479).
                match op {
                    Op::Decrypt(version) if version < key.data.min_available_version => {
                        Error::VersionGone { tenant, version: version.to_string() }
                    }
                    Op::Decrypt(version) if version < key.data.min_decryption_version => {
                        Error::VersionDisabled { tenant, version: version.to_string() }
                    }
                    _ => Error::Revoked { tenant },
                }
            }
            StatusCode::FORBIDDEN => self.token_refused(tenant, &what).await,
            status => io(tenant, &format!("{}: {status}: {}", self.at(&what), reply.errors())),
        }
    }

    /// Why OpenBao refuses its token what it does: the tenant's revocation if it knows the token,
    /// else the token's own failing.
    async fn token_refused(&self, tenant: u64, what: &str) -> Error {
        let lookup = self.call(tenant, Method::GET, &["auth", "token", "lookup-self"], None);
        let reply = match lookup.await {
            Ok(reply) => reply,
            Err(err) => return err,
        };
        match reply.status {
            StatusCode::OK => Error::Revoked { tenant },
            StatusCode::FORBIDDEN => io(
                tenant,
                &format!(
                    "{}: OpenBao refuses cladefs's token: invalid, expired or revoked \
                     ({TOKEN_ENV}, {TOKEN_FILE_ENV})",
                    self.at(what)
                ),
            ),
            status => io(tenant, &format!("{}: {status}: {}", self.at(what), reply.errors())),
        }
    }

    /// The call `path` names, after `/v1/`, with the current token; refused (403) with a token read
    /// from a file, made once more if the file holds another since. Retried through [`retry`] on
    /// network failures, 412, 429 and 5xx, honouring `Retry-After` (board 9386).
    async fn call(
        &self,
        tenant: u64,
        method: Method,
        path: &[&str],
        body: Option<Bytes>,
    ) -> Result<Received, Error> {
        let mut reread = false;
        loop {
            let token = self.token.current();
            let mut tries = 0u32;
            let reply = retry::retried(|| {
                tries += 1;
                self.send(&method, path, body.clone(), &token)
            })
            .await
            .map_err(|why| {
                let tried = if tries > 1 { format!(" ({tries} tries)") } else { String::new() };
                io(tenant, &format!("{}: {why}{tried}", self.at(&path.join("/"))))
            })?;
            if reply.status == StatusCode::FORBIDDEN && !reread && self.token.reread(&token) {
                reread = true;
                continue;
            }
            return Ok(reply);
        }
    }

    /// One request, and its reply, read whole, of [`http::TOKEN_MAX`] bytes at most (board
    /// 8527); or why neither was had.
    async fn send(
        &self,
        method: &Method,
        path: &[&str],
        body: Option<Bytes>,
        token: &HeaderValue,
    ) -> Result<Received, Failed<String>> {
        let mut url = self.origin.clone();
        {
            let mut segments = url.path_segments_mut().expect("an http(s) URL has a path");
            segments.push("v1").extend(path);
        }
        let mut request = self.client.request(method.clone(), url).header("X-Vault-Token", token);
        if let Some(namespace) = &self.namespace {
            request = request.header("X-Vault-Namespace", namespace);
        }
        if let Some(body) = body {
            request = request.header("Content-Type", "application/json").body(body);
        }
        let response =
            request.send().await.map_err(|err| Failed::transient(http::chain(&err), None))?;
        let status = response.status();
        let after = retry::retry_after(response.headers());
        let transient_code =
            status == StatusCode::PRECONDITION_FAILED || retry::transient_status(status.as_u16());
        let body_after = transient_code.then_some(after).flatten();
        let body = match http::body(response, http::TOKEN_MAX).await {
            Ok(body) => body,
            // A 412/429/5xx is transient whatever its body (board 14812).
            Err(Unread::TooLong(max)) if transient_code => {
                return Err(Failed::transient(
                    format!("{status}: {}", Unread::TooLong(max).why()),
                    after,
                ));
            }
            Err(unread) => {
                return Err(match unread.transient() {
                    true => Failed::transient(unread.why(), body_after),
                    false => Failed::refused(unread.why()),
                });
            }
        };
        let reply = Received { status, body };
        if transient_code {
            Err(Failed::transient(format!("{}: {}", reply.status, reply.errors()), after))
        } else {
            Ok(reply)
        }
    }

    /// `path`, under the Transit engine's mount.
    fn mounted<'a>(&'a self, path: &[&'a str]) -> Vec<&'a str> {
        self.mount.iter().map(String::as_str).chain(path.iter().copied()).collect()
    }

    /// The KMS, then `what` was asked of it.
    fn at(&self, what: &str) -> String {
        format!("{}: {what}", self.shown)
    }

    fn what(&self, op: Op, name: &str) -> String {
        self.at(&format!("{} with key {name:?}", op.name()))
    }
}

/// A reply, read whole, its body zeroed when dropped ([`http::body`]).
struct Received {
    status: StatusCode,
    body: Zeroizing<Vec<u8>>,
}

impl Received {
    /// The reply's JSON, as a `T`.
    fn json<T: for<'de> Deserialize<'de>>(&self, tenant: u64, what: &str) -> Result<T, Error> {
        serde_json::from_slice(&self.body).map_err(|err| {
            io(tenant, &format!("{what}: {}: a reply of no JSON it reads: {err}", self.status))
        })
    }

    /// The errors OpenBao's reply says, white space collapsed: none if it says none.
    fn errors(&self) -> String {
        #[derive(Deserialize)]
        struct Errors {
            errors: Vec<String>,
        }
        match serde_json::from_slice::<Errors>(&self.body) {
            Ok(errors) => errors.errors.join("; ").split_whitespace().collect::<Vec<_>>().join(" "),
            // Not OpenBao's errors: the body itself, its first bytes.
            Err(_) => String::from_utf8_lossy(&self.body[..self.body.len().min(200)]).into_owned(),
        }
    }
}

/// OpenBao's replies: what each holds in its `data`.
#[derive(Deserialize)]
struct Reply<T> {
    data: T,
}

#[derive(Deserialize)]
struct Encrypted {
    ciphertext: String,
}

#[derive(Deserialize)]
struct Decrypted {
    plaintext: Zeroizing<String>,
}

#[derive(Deserialize)]
struct KeyConfig {
    #[serde(default)]
    min_available_version: u32,
    #[serde(default)]
    min_decryption_version: u32,
}

#[derive(serde::Serialize)]
struct EncryptRequest<'a> {
    plaintext: &'a str,
    associated_data: &'a str,
    context: &'a str,
}

#[derive(serde::Serialize)]
struct DecryptRequest<'a> {
    ciphertext: &'a str,
    associated_data: &'a str,
    context: &'a str,
}

/// The error of `tenant`'s key missing in OpenBao when `op` was asked: no KEK, for a wrap; for an
/// unwrap, a KEK destroyed, as the wrapped key's header says it wrapped it.
fn missing(tenant: u64, op: Op) -> Error {
    match op {
        Op::Encrypt => Error::NoSuchTenant { tenant },
        Op::Decrypt(_) => Error::Destroyed { tenant },
    }
}

fn io(tenant: u64, why: &str) -> Error {
    Error::Io { tenant, source: io::Error::other(why.to_owned()) }
}

/// Checks `name` is a Transit key's name, in a path segment of its own: letters, digits, `-`, `_`
/// and `.`, and not `.` or `..`.
fn key_name(name: &str) -> Result<(), String> {
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
    if name.is_empty() || name.len() > MAX_NAME_LEN || !name.chars().all(plain) {
        return Err(format!("the key name {name:?} is no Transit key's: letters, digits, -, _, ."));
    }
    if name == "." || name == ".." {
        return Err(format!("the key name {name:?} is no Transit key's"));
    }
    Ok(())
}

/// The header of a key wrapped for `tenant` under its key `name` (see [`OpenBao`]).
fn header(tenant: u64, name: &str) -> Vec<u8> {
    let name_len = u16::try_from(name.len()).expect("key names are short");
    let mut header = Vec::with_capacity(MAGIC.len() + 2 + BACKEND.len() + 8 + 2 + name.len());
    header.extend_from_slice(MAGIC);
    header.push(FORMAT.current as u8);
    header.push(BACKEND.len() as u8);
    header.extend_from_slice(BACKEND);
    header.extend_from_slice(&tenant.to_be_bytes());
    header.extend_from_slice(&name_len.to_be_bytes());
    header.extend_from_slice(name.as_bytes());
    header
}

/// A key [`OpenBao`] wrapped, as its header says: whether it is authentic only OpenBao tells.
#[derive(Debug, PartialEq, Eq)]
struct Parsed<'a> {
    header: &'a [u8],
    tenant: u64,
    name: &'a [u8],
    ciphertext: &'a str,
    version: u32,
}

impl<'a> Parsed<'a> {
    fn of(bytes: &'a [u8]) -> Result<Self, Unauthentic> {
        let by_header = Unauthentic("a wrapped key, by its header");
        let mut rest = bytes;
        let mut take = |len: usize| {
            let (taken, left) = rest.split_at_checked(len).ok_or(by_header)?;
            rest = left;
            Ok::<_, Unauthentic>(taken)
        };
        if take(MAGIC.len())? != MAGIC {
            return Err(by_header);
        }
        FORMAT
            .check(u32::from(take(1)?[0]))
            .map_err(|_| Unauthentic("a wrapped key, of another format"))?;
        let backend_len = take(1)?[0];
        if take(backend_len.into())? != BACKEND {
            return Err(Unauthentic("a wrapped key, wrapped by another KMS"));
        }
        let tenant = u64::from_be_bytes(take(8)?.try_into().expect("8 bytes"));
        let name_len = u16::from_be_bytes(take(2)?.try_into().expect("2 bytes"));
        let name = take(name_len.into())?;
        let header = &bytes[..bytes.len() - rest.len()];
        let not_transit = Unauthentic("a wrapped key, not Transit's ciphertext");
        let ciphertext = std::str::from_utf8(rest).map_err(|_| not_transit)?;
        let version = Self::version_of(ciphertext).ok_or(not_transit)?;
        Ok(Self { header, tenant, name, ciphertext, version })
    }

    /// The version of the key Transit's `ciphertext` names: `vault:vN:...`.
    fn version_of(ciphertext: &str) -> Option<u32> {
        let (version, sealed) = ciphertext.strip_prefix(CIPHERTEXT_PREFIX)?.split_once(':')?;
        let digits = !version.is_empty() && version.bytes().all(|b| b.is_ascii_digit());
        // Past a u32: no version Transit gives.
        (digits && !sealed.is_empty()).then(|| version.parse().ok()).flatten()
    }
}

/// The token [`OpenBao`] calls with, and where it came from.
struct Credentials {
    source: Token,
    current: RwLock<HeaderValue>,
}

impl Credentials {
    fn new(source: Token) -> Result<Self, String> {
        let current = RwLock::new(Self::read(&source)?);
        Ok(Self { source, current })
    }

    /// The token `source` holds, white space around it ignored.
    fn read(source: &Token) -> Result<HeaderValue, String> {
        let from_file;
        let token = match source {
            Token::Value(token) => token.trim(),
            Token::File(path) => {
                from_file = Zeroizing::new(
                    // OpenBao client credentials live outside the simulation.
                    std::fs::read_to_string(path)
                        .map_err(|err| format!("the token file {path:?}: {err}"))?,
                );
                from_file.trim()
            }
        };
        if token.is_empty() {
            return Err("OpenBao's token is empty".to_owned());
        }
        // board 8589: the header's copy of the token, and those reqwest and hyper make of it to
        // send it, are theirs: nothing here zeroes them.
        let mut header = HeaderValue::from_str(token)
            .map_err(|_| "OpenBao's token is no HTTP header's value".to_owned())?;
        header.set_sensitive(true);
        Ok(header)
    }

    fn current(&self) -> HeaderValue {
        self.current.read().unwrap().clone()
    }

    /// Reads the token's file again, if it is in one: whether it holds a token other than `used`,
    /// now the current one.
    fn reread(&self, used: &HeaderValue) -> bool {
        if matches!(self.source, Token::Value(_)) {
            return false;
        }
        match Self::read(&self.source) {
            Ok(token) if token != used => {
                *self.current.write().unwrap() = token;
                true
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::openbao::DevServer;
    use assert_matches::assert_matches;
    use futures::executor::block_on;

    const MOUNT: &str = "transit";
    const QUERY: &str = "key=cladefs-tenant-{tenant}";

    /// A dev server, its Transit engine at [`MOUNT`] holding keys for `tenants`, and a token of
    /// cladefs's policy, the least it needs.
    struct Bao {
        server: DevServer,
        token: String,
    }

    fn bao(tenants: &[u64]) -> Option<Bao> {
        bao_of(DevServer::start()?, tenants)
    }

    fn bao_of(server: DevServer, tenants: &[u64]) -> Option<Bao> {
        server.transit(MOUNT);
        for &tenant in tenants {
            server.bao(&["write", "-f", &key_path(tenant)]);
        }
        server.policy("cladefs", &DevServer::cladefs_policy(MOUNT, "cladefs-tenant-*"));
        let token = server.token("cladefs");
        Some(Bao { server, token })
    }

    /// The path of `tenant`'s key in the Transit engine.
    fn key_path(tenant: u64) -> String {
        format!("{MOUNT}/keys/cladefs-tenant-{}", base32_id::Short(tenant))
    }

    impl Bao {
        /// A KMS of its Transit engine, calling with its token.
        fn kms(&self) -> OpenBao {
            self.kms_with(QUERY, Token::Value(self.token.clone()))
        }

        fn kms_with(&self, query: &str, token: Token) -> OpenBao {
            OpenBao::new(&self.server.url(MOUNT, query), token).unwrap()
        }

        fn bao(&self, args: &[&str]) -> String {
            self.server.bao(args)
        }

        /// What a KMS's errors start with, of the call `path` makes.
        fn failed(&self, tenant: u64, path: &str) -> String {
            let port = self.server.port();
            format!("tenant {tenant}: the KMS failed: openbao://127.0.0.1:{port}/{MOUNT}: {path}")
        }
    }

    fn wrap(kms: &impl Kms, tenant: u64, key: &Secret) -> Result<Wrapped, Error> {
        block_on(kms.wrap(tenant, key))
    }

    fn unwrap(kms: &impl Kms, tenant: u64, wrapped: &Wrapped) -> Result<Secret, Error> {
        block_on(kms.unwrap(tenant, wrapped))
    }

    /// The error's text: each names its tenant, which is what callers report.
    fn refusal<T: std::fmt::Debug>(result: Result<T, Error>) -> String {
        result.unwrap_err().to_string()
    }

    /// A port of 127.0.0.1 nothing listens on.
    fn closed_port() -> u16 {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.local_addr().unwrap().port()
    }

    fn token(value: &str) -> Token {
        Token::Value(value.to_owned())
    }

    #[test]
    fn urls_name_the_server_its_mount_and_its_keys() {
        let kms =
            OpenBao::new("openbao://bao.internal/transit?key=t-{tenant}", token("t")).unwrap();
        assert_eq!(kms.inner.origin.as_str(), "http://bao.internal:8200/");
        assert_eq!(kms.inner.mount, ["transit"]);
        assert_eq!(kms.inner.shown, "openbao://bao.internal:8200/transit");
        assert_eq!(kms.inner.names.of(42), "t-1a");
        assert_eq!(kms.inner.namespace, None);
        let kms = OpenBao::new(
            "openbaos://[::1]:8300/kms/transit/?key=t-{tenant}&namespace=team%2Fa",
            token("t"),
        )
        .unwrap();
        assert_eq!(kms.inner.origin.as_str(), "https://[::1]:8300/");
        assert_eq!(kms.inner.mount, ["kms", "transit"]);
        assert_eq!(kms.inner.shown, "openbaos://[::1]:8300/kms/transit");
        assert_eq!(kms.inner.namespace, Some(HeaderValue::from_static("team/a")));
        assert_eq!(kms.inner.mounted(&["encrypt", "t-1"]), ["kms", "transit", "encrypt", "t-1"]);
    }

    #[test]
    fn urls_naming_no_openbao_are_refused() {
        let refused = |url: &str| OpenBao::new(url, token("t")).map(|_| ()).unwrap_err();
        assert_eq!(
            refused("openbao://h/transit"),
            "\"openbao://h/transit\": the KMS URL names no key template: key=...{tenant}..."
        );
        assert_eq!(
            refused("openbao://h/transit?key=one"),
            "\"openbao://h/transit?key=one\": the key template \"one\" holds no {tenant}: every \
             tenant would share one KEK"
        );
        assert_eq!(
            refused("openbao://h/?key={tenant}"),
            "\"openbao://h/?key={tenant}\": names no Transit engine's mount: \
             openbao://HOST[:PORT]/MOUNT"
        );
        assert_eq!(
            refused("openbao://root:secret@h/t?key={tenant}"),
            "\"openbao://root:secret@h/t?key={tenant}\": holds credentials: OpenBao's token is \
             CLADEFS_KMS_OPENBAO_TOKEN's"
        );
        assert_eq!(
            refused("openbao://h/t?key={tenant}&token=x"),
            "\"openbao://h/t?key={tenant}&token=x\": \"token\" is none of key, keys, namespace \
             or ca"
        );
        assert_eq!(
            refused("openbao://h/t?key={tenant}&ca=/ca.pem"),
            "\"openbao://h/t?key={tenant}&ca=/ca.pem\": ca=FILE is for openbaos://, over TLS"
        );
        assert_eq!(
            refused("openbao://h/t?key=a/{tenant}"),
            "\"openbao://h/t?key=a/{tenant}\": the key name \"a/0\" is no Transit key's: \
             letters, digits, -, _, ."
        );
        assert_eq!(
            refused("openbaos://h/t?key={tenant}&ca=/no/such/ca.pem"),
            "\"openbaos://h/t?key={tenant}&ca=/no/such/ca.pem\": the CAs \"/no/such/ca.pem\": No \
             such file or directory (os error 2)"
        );
        assert_eq!(
            refused("vault://h/t?key={tenant}"),
            "\"vault://h/t?key={tenant}\": names no OpenBao: openbao:// or openbaos://"
        );
    }

    #[test]
    fn tokens_come_from_one_variable_of_the_environment() {
        let env = |token: Option<&str>, file: Option<&str>| {
            let vars = [(TOKEN_ENV, token), (TOKEN_FILE_ENV, file)];
            let vars = vars.into_iter().filter_map(|(name, value)| Some((name, value?)));
            Token::of_vars(&Vars::new(vars.map(|(name, value)| (name.into(), value.into()))))
        };
        // A token zeroes itself when dropped (board 8589): matched by reference.
        assert_matches!(env(Some("s.abc"), None), Ok(Token::Value(ref token)) if token == "s.abc");
        let file = std::path::Path::new("/run/token");
        assert_matches!(env(Some(""), Some("/run/token")), Ok(Token::File(ref path)) if path == file);
        assert_eq!(
            env(Some("s.abc"), Some("/run/token")).unwrap_err(),
            "both CLADEFS_KMS_OPENBAO_TOKEN and CLADEFS_KMS_OPENBAO_TOKEN_FILE are set: one"
        );
        assert_eq!(
            env(None, None).unwrap_err(),
            "OpenBao's token is in neither CLADEFS_KMS_OPENBAO_TOKEN nor CLADEFS_KMS_OPENBAO_TOKEN_FILE"
        );
        // Neither says its token.
        assert_eq!(format!("{:?}", token("s.abc")), "Token::Value(..)");
    }

    #[test]
    fn token_files_are_read_trimmed_and_again_when_changed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        std::fs::write(&path, "  s.first\n").unwrap();
        let credentials = Credentials::new(Token::File(path.clone())).unwrap();
        let first = credentials.current();
        assert_eq!(first, "s.first");
        assert!(first.is_sensitive());
        assert!(!credentials.reread(&first));
        std::fs::write(&path, "s.second\n").unwrap();
        assert!(credentials.reread(&first));
        assert_eq!(credentials.current(), "s.second");
        std::fs::write(&path, "\n").unwrap();
        assert_eq!(
            Credentials::new(Token::File(path)).err(),
            Some("OpenBao's token is empty".to_owned())
        );
        assert!(!Credentials::new(token("s.v")).unwrap().reread(&HeaderValue::from_static("s.x")));
    }

    #[test]
    fn headers_name_the_backend_the_tenant_and_the_key() {
        let header = header(0x2a, "k-2a");
        assert_eq!(header, b"fxkm\x01\x07openbao\0\0\0\0\0\0\0\x2a\0\x04k-2a");
        let wrapped = [&header[..], b"vault:v12:c2VhbGVk"].concat();
        let parsed = Parsed::of(&wrapped).unwrap();
        assert_eq!(
            parsed,
            Parsed {
                header: &header,
                tenant: 0x2a,
                name: b"k-2a",
                ciphertext: "vault:v12:c2VhbGVk",
                version: 12,
            }
        );
        for ciphertext in ["vault:v:x", "vault:v1:", "vault:vx:y", "vault:v1", "v1:abc"] {
            assert_eq!(Parsed::version_of(ciphertext), None, "{ciphertext}");
        }
    }

    /// AC #3: what another KMS wrapped, or this one for another tenant or under another key, or
    /// in another format, is refused as not authentic, OpenBao not asked: this one names a port
    /// nothing listens on, which a call would fail as I/O.
    #[test]
    fn keys_wrapped_elsewhere_are_refused_unasked() {
        let dir = tempfile::tempdir().unwrap();
        let overrides = dir.path().join("keys");
        std::fs::write(&overrides, "8 tenants-own\n").unwrap();
        let url = format!(
            "openbao://127.0.0.1:{}/{MOUNT}?{QUERY}&keys={}",
            closed_port(),
            overrides.display()
        );
        let kms = OpenBao::new(&url, token("s.token")).unwrap();
        let ciphertext = b"vault:v1:c2VhbGVk";
        let refused = |tenant, bytes: Vec<u8>| refusal(unwrap(&kms, tenant, &Wrapped(bytes)));
        let local = crate::kms::LocalKms::open(dir.path().join("local")).unwrap();
        local.create(7).unwrap();
        let by_local = wrap(&local, 7, &Secret::random()).unwrap();
        assert_eq!(refused(7, by_local.0), "tenant 7: not authentic: a wrapped key, by its header");
        assert_eq!(
            refused(7, Secret::random().wrap(&Secret::random()).0),
            "tenant 7: not authentic: a wrapped key, by its header"
        );
        let mut other_backend = header(7, "cladefs-tenant-7");
        other_backend[MAGIC.len() + 2..MAGIC.len() + 2 + BACKEND.len()].copy_from_slice(b"gcp-kms");
        assert_eq!(
            refused(7, [&other_backend[..], ciphertext].concat()),
            "tenant 7: not authentic: a wrapped key, wrapped by another KMS"
        );
        let mut other_format = header(7, "cladefs-tenant-7");
        other_format[MAGIC.len()] = 2;
        assert_eq!(
            refused(7, [&other_format[..], ciphertext].concat()),
            "tenant 7: not authentic: a wrapped key, of another format"
        );
        let for_7 = [&header(7, "cladefs-tenant-7")[..], ciphertext].concat();
        assert_eq!(
            refused(9, for_7.clone()),
            "tenant 9: not authentic: a wrapped key, wrapped for another tenant"
        );
        // Tenant 8's key is its own, by the overrides: one named by the template is not its.
        assert_eq!(
            refused(8, [&header(8, "cladefs-tenant-8")[..], ciphertext].concat()),
            "tenant 8: not authentic: a wrapped key, wrapped under another key"
        );
        assert_eq!(
            refused(7, [&header(7, "cladefs-tenant-7")[..], b"vault:c2VhbGVk"].concat()),
            "tenant 7: not authentic: a wrapped key, not Transit's ciphertext"
        );
        assert_eq!(
            refused(7, header(7, "cladefs-tenant-7")[..10].to_vec()),
            "tenant 7: not authentic: a wrapped key, by its header"
        );
        // A key it would ask of OpenBao fails as I/O, saying what failed, and not its token.
        let failed = refused(7, for_7);
        let start = format!(
            "tenant 7: the KMS failed: openbao://127.0.0.1:{}/{MOUNT}: \
             transit/decrypt/cladefs-tenant-7: error sending request for url",
            url::Url::parse(&url).unwrap().port().unwrap()
        );
        assert!(failed.starts_with(&start), "{failed}");
        assert!(failed.ends_with("(5 tries)"), "{failed}");
        assert!(!failed.contains("s.token"), "{failed}");
    }

    /// board 9386: OpenBao retries through `kms::retry` (4 retries / 5 tries, jittered backoff,
    /// honouring `Retry-After`): a burst of wraps refused with 429 all succeed, a single call
    /// surviving 3 consecutive 429s succeeds on try 4 (past the old 3-try limit), `Retry-After`
    /// is waited, and 412 / 503 are retried as before.
    #[test]
    fn throttled_bursts_and_retry_after_use_shared_retry() {
        use crate::kms::fake_http::{Response, Server};
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Part 1: burst of 8 concurrent wraps, first 12 calls return 429 with Retry-After: 0.
        let calls = Arc::new(AtomicUsize::new(0));
        let served = calls.clone();
        let server = Server::start(move |_, request| {
            let n = served.fetch_add(1, Ordering::SeqCst) + 1;
            if n <= 12 {
                return Response::of(429, r#"{"errors":["rate limit quota exceeded"]}"#)
                    .with("retry-after", "0");
            }
            let json: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            if request.route().contains("/encrypt/") {
                let pt = json["plaintext"].as_str().unwrap();
                Response::of(200, format!(r#"{{"data":{{"ciphertext":"vault:v1:{pt}"}}}}"#))
            } else {
                let ct = json["ciphertext"].as_str().unwrap();
                let pt = ct.strip_prefix("vault:v1:").unwrap();
                Response::of(200, format!(r#"{{"data":{{"plaintext":"{pt}"}}}}"#))
            }
        });
        let port = url::Url::parse(server.base()).unwrap().port().unwrap();
        let url = format!("openbao://127.0.0.1:{port}/{MOUNT}?{QUERY}");
        let kms = OpenBao::new(&url, token("s.token")).unwrap();
        let keys: Vec<Secret> = (0..8).map(|_| Secret::random()).collect();
        let wraps = keys.iter().map(|key| kms.wrap(7, key));
        let wrapped = block_on(futures::future::join_all(wraps));
        assert_eq!(calls.load(Ordering::SeqCst), 8 + 12);
        for (key, wrapped) in keys.iter().zip(wrapped) {
            let unwrapped = unwrap(&kms, 7, &wrapped.unwrap()).unwrap();
            assert_eq!(unwrapped.expose(), key.expose());
        }

        // Part 2: single call seeing 429 (Retry-After: 1), 412, 503 then 200 on try 4:
        // verifies Retry-After is honoured and >3 tries succeed.
        let attempts = Arc::new(AtomicUsize::new(0));
        let served = attempts.clone();
        let server = Server::start(move |_, request| {
            let n = served.fetch_add(1, Ordering::SeqCst) + 1;
            match n {
                1 => Response::of(429, r#"{"errors":["rate limit quota exceeded"]}"#)
                    .with("retry-after", "1"),
                2 => Response::of(412, r#"{"errors":["precondition failed"]}"#)
                    .with("retry-after", "0"),
                3 => {
                    Response::of(503, r#"{"errors":["Vault is sealed"]}"#).with("retry-after", "0")
                }
                _ => {
                    let json: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                    let pt = json["plaintext"].as_str().unwrap();
                    Response::of(200, format!(r#"{{"data":{{"ciphertext":"vault:v1:{pt}"}}}}"#))
                }
            }
        });
        let port = url::Url::parse(server.base()).unwrap().port().unwrap();
        let url = format!("openbao://127.0.0.1:{port}/{MOUNT}?{QUERY}");
        let kms = OpenBao::new(&url, token("s.token")).unwrap();
        let started = std::time::Instant::now();
        wrap(&kms, 7, &Secret::random()).unwrap();
        assert!(started.elapsed() >= Duration::from_secs(1), "{:?}", started.elapsed());
        assert_eq!(attempts.load(Ordering::SeqCst), 4);
    }

    /// board 8527: a reply without end is refused, read no further than [`http::TOKEN_MAX`] bytes,
    /// at once and never asked again: before, it was read for its 15 s at each of its 3 tries.
    /// Against a fake of OpenBao, in this process, which no `bao` needs.
    #[test]
    fn endless_replies_are_refused() {
        use crate::kms::fake_http::{Endless, Response, Server};
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let served = asked.clone();
        let server = Server::start(move |_, _| {
            served.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Response::endless(200, Endless::Unsaid)
        });
        let port = url::Url::parse(server.base()).unwrap().port().unwrap();
        let url = format!("openbao://127.0.0.1:{port}/{MOUNT}?{QUERY}");
        let kms = OpenBao::new(&url, token("s.token")).unwrap();
        assert_eq!(
            refusal(wrap(&kms, 7, &Secret::random())),
            format!(
                "tenant 7: the KMS failed: openbao://127.0.0.1:{port}/{MOUNT}: \
                 {MOUNT}/encrypt/cladefs-tenant-7: a reply of over 65536 bytes, refused"
            )
        );
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// Board 14812: a 503 from OpenBao with a body exceeding `http::TOKEN_MAX` is retried rather
    /// than refused immediately on `Unread::TooLong`.
    #[test]
    fn failures_of_the_service_with_long_bodies_are_tried_again() {
        use crate::kms::fake_http::{Response, Server};
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let served = asked.clone();
        let server = Server::start(move |_, _| {
            if served.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                return Response::of(503, "x".repeat(http::TOKEN_MAX + 1));
            }
            Response::of(200, r#"{"data":{"ciphertext":"vault:v1:YWJjZGVm"}}"#)
        });
        let port = url::Url::parse(server.base()).unwrap().port().unwrap();
        let url = format!("openbao://127.0.0.1:{port}/{MOUNT}?{QUERY}");
        let kms = OpenBao::new(&url, token("s.token")).unwrap();
        wrap(&kms, 7, &Secret::random()).unwrap();
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    /// A `derived` key derives a key of its own for each header, its `context`: wraps and unwraps
    /// as any other, a relabelled header failing its check.
    #[test]
    fn derived_keys_wrap_and_unwrap() {
        let Some(bao) = bao(&[]) else { return };
        bao.bao(&["write", &key_path(7), "derived=true"]);
        bao.bao(&["write", &key_path(8), "derived=true"]);
        let kms = bao.kms();
        let key = Secret::random();
        let wrapped = wrap(&kms, 7, &key).unwrap();
        assert_eq!(unwrap(&kms, 7, &wrapped).unwrap().expose(), key.expose());
        let header_len = header(7, "cladefs-tenant-7").len();
        let as_8 = [&header(8, "cladefs-tenant-8")[..], &wrapped.0[header_len..]].concat();
        assert_eq!(
            refusal(unwrap(&kms, 8, &Wrapped(as_8))),
            "tenant 8: not authentic: a wrapped key, by the KMS's integrity check"
        );
    }

    /// AC #1: a rotated key wraps under its new version, and its old ones still unwrap.
    #[test]
    fn rotated_keys_unwrap_what_older_versions_wrapped() {
        let Some(bao) = bao(&[7]) else { return };
        let kms = bao.kms();
        let (old_key, new_key) = (Secret::random(), Secret::random());
        let old = wrap(&kms, 7, &old_key).unwrap();
        bao.bao(&["write", "-f", &format!("{}/rotate", key_path(7))]);
        bao.bao(&["write", "-f", &format!("{}/rotate", key_path(7))]);
        let new = wrap(&kms, 7, &new_key).unwrap();
        assert_eq!(Parsed::of(&old.0).unwrap().version, 1);
        assert_eq!(Parsed::of(&new.0).unwrap().version, 3);
        assert_eq!(unwrap(&kms, 7, &old).unwrap().expose(), old_key.expose());
        assert_eq!(unwrap(&kms, 7, &new).unwrap().expose(), new_key.expose());
    }

    /// AC #2: a tenant's key whose use cladefs's token lost, or soft-deleted, is revoked: until
    /// given back. Its older versions kept from decrypting are those versions' alone, not the
    /// tenant's KEK (board 8479): `destroyed_keys_unwrap_nothing_again`.
    #[test]
    fn revoked_keys_wrap_and_unwrap_nothing_until_given_back() {
        let Some(bao) = bao(&[7, 8]) else { return };
        let kms = bao.kms();
        let key = Secret::random();
        let wrapped = wrap(&kms, 7, &key).unwrap();
        let others = wrap(&kms, 8, &key).unwrap();
        let works = || assert_eq!(unwrap(&kms, 7, &wrapped).unwrap().expose(), key.expose());
        let revoked = |when: &str| {
            assert_matches!(unwrap(&kms, 7, &wrapped), Err(Error::Revoked { tenant: 7 }), "{when}");
            assert_eq!(refusal(wrap(&kms, 7, &key)), "tenant 7: its KEK is revoked", "{when}");
        };

        // The policy keeps tenant 8's key alone: 7's is neither usable nor readable.
        bao.server.policy("cladefs", &DevServer::cladefs_policy(MOUNT, "cladefs-tenant-8"));
        revoked("its policy");
        assert_eq!(unwrap(&kms, 8, &others).unwrap().expose(), key.expose());
        // Readable, but neither encrypting nor decrypting.
        let readable = format!(
            "{}path \"{MOUNT}/keys/cladefs-tenant-7\" {{ capabilities = [\"read\"] }}\n",
            DevServer::cladefs_policy(MOUNT, "cladefs-tenant-8")
        );
        bao.server.policy("cladefs", &readable);
        revoked("its policy, readable");
        bao.server.policy("cladefs", &DevServer::cladefs_policy(MOUNT, "cladefs-tenant-*"));
        works();

        bao.bao(&["delete", &format!("{}/soft-delete", key_path(7))]);
        revoked("soft-deleted");
        bao.bao(&["write", "-f", &format!("{}/soft-delete-restore", key_path(7))]);
        works();
    }

    /// AC #2: a tenant's key whose versions that wrapped are trimmed, or that is deleted, is
    /// destroyed for what they wrapped. Deleted, OpenBao has no more of it than of a key never
    /// made: a wrap says the tenant has none. board 8479: a version disallowed, then trimmed, is
    /// that version's alone, refused naming it, never the tenant's KEK: the key's newer version
    /// wraps and unwraps on.
    #[test]
    fn destroyed_keys_unwrap_nothing_again() {
        let Some(bao) = bao(&[7, 8]) else { return };
        let kms = bao.kms();
        let key = Secret::random();
        let old = wrap(&kms, 7, &key).unwrap();
        bao.bao(&["write", "-f", &format!("{}/rotate", key_path(7))]);
        let config = format!("{}/config", key_path(7));
        bao.bao(&["write", &config, "min_decryption_version=2", "min_encryption_version=2"]);
        assert_eq!(
            refusal(unwrap(&kms, 7, &old)),
            "tenant 7: version 1 of its KEK, which wrapped this key, is disabled"
        );
        bao.bao(&["write", &format!("{}/trim", key_path(7)), "min_available_version=2"]);
        assert_matches!(
            unwrap(&kms, 7, &old),
            Err(Error::VersionGone { tenant: 7, version }) if version == "1"
        );
        assert_eq!(
            refusal(unwrap(&kms, 7, &old)),
            "tenant 7: version 1 of its KEK, which wrapped this key, is destroyed"
        );
        let new = wrap(&kms, 7, &key).unwrap();
        assert_eq!(unwrap(&kms, 7, &new).unwrap().expose(), key.expose());

        let wrapped = wrap(&kms, 8, &key).unwrap();
        bao.bao(&["write", &format!("{}/config", key_path(8)), "deletion_allowed=true"]);
        bao.bao(&["delete", &key_path(8)]);
        assert_matches!(unwrap(&kms, 8, &wrapped), Err(Error::Destroyed { tenant: 8 }));
        assert_matches!(wrap(&kms, 8, &key), Err(Error::NoSuchTenant { tenant: 8 }));
    }

    /// AC #2: a tenant with no key is said to have none, if cladefs's token may read keys' names;
    /// else revoked. A token that may make keys
    /// (`create`, as root's) makes one for each tenant it wraps for (Transit's upsert).
    #[test]
    fn tenants_without_keys_are_named() {
        let Some(bao) = bao(&[7]) else { return };
        let kms = bao.kms();
        let key = Secret::random();
        assert_matches!(wrap(&kms, 9, &key), Err(Error::NoSuchTenant { tenant: 9 }));
        assert_eq!(refusal(wrap(&kms, 9, &key)), "tenant 9: no KEK in the KMS");
        let unreadable = "path \"transit/encrypt/*\" { capabilities = [\"update\"] }\n\
                          path \"transit/decrypt/*\" { capabilities = [\"update\"] }\n";
        bao.server.policy("cladefs", unreadable);
        assert_matches!(wrap(&kms, 9, &key), Err(Error::Revoked { tenant: 9 }));

        let root = bao.kms_with(QUERY, token(bao.server.root()));
        let wrapped = wrap(&root, 9, &key).unwrap();
        assert_eq!(unwrap(&root, 9, &wrapped).unwrap().expose(), key.expose());
        assert_eq!(bao.bao(&["read", "-field=name", &key_path(9)]), "cladefs-tenant-9");
    }

    /// Two tenants sharing a key (each naming it, as overrides may) unwrap only their own wraps:
    /// the header Transit authenticates names the tenant. Ciphertexts changed, or of versions the
    /// key never had, are not authentic.
    #[test]
    fn shared_keys_unwrap_only_their_tenants_wraps() {
        let Some(bao) = bao(&[]) else { return };
        bao.bao(&["write", "-f", &format!("{MOUNT}/keys/shared")]);
        bao.server.policy("cladefs", &DevServer::cladefs_policy(MOUNT, "*"));
        let overrides = bao.server.dir().join("keys");
        std::fs::write(&overrides, "1 shared\n2 shared\n").unwrap();
        let query = format!("{QUERY}&keys={}", overrides.display());
        let kms = bao.kms_with(&query, token(&bao.token));
        let key = Secret::random();
        let wrapped = wrap(&kms, 1, &key).unwrap();
        let header_len = header(1, "shared").len();
        let as_2 = [&header(2, "shared")[..], &wrapped.0[header_len..]].concat();
        assert_eq!(
            refusal(unwrap(&kms, 2, &Wrapped(as_2))),
            "tenant 2: not authentic: a wrapped key, by the KMS's integrity check"
        );
        let mut tampered = wrapped.clone();
        let at = tampered.0.len() - 6;
        tampered.0[at] = if tampered.0[at] == b'A' { b'B' } else { b'A' };
        assert_eq!(
            refusal(unwrap(&kms, 1, &tampered)),
            "tenant 1: not authentic: a wrapped key, by the KMS's integrity check"
        );
        let ciphertext = std::str::from_utf8(&wrapped.0[header_len..]).unwrap();
        let too_new = ciphertext.replacen("vault:v1:", "vault:v9:", 1);
        let too_new = [&header(1, "shared")[..], too_new.as_bytes()].concat();
        assert_eq!(
            refusal(unwrap(&kms, 1, &Wrapped(too_new))),
            "tenant 1: not authentic: a wrapped key, of a version the tenant's key has not"
        );
        assert_eq!(unwrap(&kms, 1, &wrapped).unwrap().expose(), key.expose());
    }

    /// A token OpenBao refuses altogether is cladefs's failing, not the tenant's revoking: I/O,
    /// saying so, and not the token. One in a file is read again, and a new one taken up.
    #[test]
    fn tokens_refused_fail_and_files_give_new_ones() {
        let Some(bao) = bao(&[7]) else { return };
        let file = bao.server.dir().join("token");
        std::fs::write(&file, format!("{}\n", bao.token)).unwrap();
        let kms = bao.kms_with(QUERY, Token::File(file.clone()));
        let key = Secret::random();
        let wrapped = wrap(&kms, 7, &key).unwrap();
        bao.bao(&["token", "revoke", &bao.token]);
        let refused = refusal(unwrap(&kms, 7, &wrapped));
        assert_eq!(
            refused,
            format!(
                "{}: reading key \"cladefs-tenant-7\", refused decrypt: OpenBao refuses cladefs's \
                 token: invalid, expired or revoked (CLADEFS_KMS_OPENBAO_TOKEN, \
                 CLADEFS_KMS_OPENBAO_TOKEN_FILE)",
                bao.failed(7, "").trim_end_matches(": ")
            )
        );
        assert!(!refused.contains(&bao.token));
        std::fs::write(&file, bao.server.token("cladefs")).unwrap();
        assert_eq!(unwrap(&kms, 7, &wrapped).unwrap().expose(), key.expose());
        assert_matches!(wrap(&kms, 7, &key), Ok(_));
    }

    /// AC #2: the server failing, sealed, or without the mount named, fails as I/O, saying what
    /// failed, after its tries. A mount cladefs's token has no rights to, there or not, is one whose
    /// keys it may not use: revoked, as OpenBao refuses the token before it looks for the mount.
    #[test]
    fn servers_failing_fail_as_io() {
        let Some(bao) = bao(&[7]) else { return };
        let kms = bao.kms();
        let url = bao.server.url("elsewhere", QUERY);
        let elsewhere = OpenBao::new(&url, token(bao.server.root())).unwrap();
        assert_eq!(
            refusal(wrap(&elsewhere, 7, &Secret::random())),
            format!(
                "tenant 7: the KMS failed: openbao://127.0.0.1:{}/elsewhere: encrypt with key \
                 \"cladefs-tenant-7\": 404 Not Found: no handler for route \
                 \"elsewhere/encrypt/cladefs-tenant-7\". route entry not found.",
                bao.server.port()
            )
        );
        let unpermitted = OpenBao::new(&url, token(&bao.token)).unwrap();
        assert_matches!(
            wrap(&unpermitted, 7, &Secret::random()),
            Err(Error::Revoked { tenant: 7 })
        );
        let wrapped = wrap(&kms, 7, &Secret::random()).unwrap();
        bao.bao(&["operator", "seal"]);
        assert_eq!(
            refusal(unwrap(&kms, 7, &wrapped)),
            format!(
                "{}: 503 Service Unavailable: Vault is sealed (5 tries)",
                bao.failed(7, "transit/decrypt/cladefs-tenant-7")
            )
        );
    }

    /// A namespace's Transit engine, named by the URL's `namespace`.
    #[test]
    fn namespaces_hold_their_own_engines() {
        let Some(server) = DevServer::start() else { return };
        server.bao(&["namespace", "create", "team"]);
        server.bao(&["secrets", "enable", "-namespace=team", &format!("-path={MOUNT}"), "transit"]);
        server.bao(&["write", "-namespace=team", "-f", &key_path(7)]);
        let in_team = OpenBao::new(
            &server.url(MOUNT, &format!("{QUERY}&namespace=team")),
            token(server.root()),
        )
        .unwrap();
        let key = Secret::random();
        let wrapped = wrap(&in_team, 7, &key).unwrap();
        assert_eq!(unwrap(&in_team, 7, &wrapped).unwrap().expose(), key.expose());
        let in_root = OpenBao::new(&server.url(MOUNT, QUERY), token(server.root())).unwrap();
        assert_eq!(
            refusal(unwrap(&in_root, 7, &wrapped)),
            format!(
                "tenant 7: the KMS failed: openbao://127.0.0.1:{}/{MOUNT}: decrypt with key \
                 \"cladefs-tenant-7\": 404 Not Found: no handler for route \
                 \"transit/decrypt/cladefs-tenant-7\". route entry not found.",
                server.port()
            )
        );
    }

    /// `openbaos://`, over TLS, trusting the CA its `ca` names; refused without it.
    #[test]
    fn tls_servers_are_trusted_by_their_ca() {
        let Some(bao) = DevServer::start_tls().and_then(|server| bao_of(server, &[7])) else {
            return;
        };
        let kms = bao.kms();
        let key = Secret::random();
        let wrapped = wrap(&kms, 7, &key).unwrap();
        assert_eq!(unwrap(&kms, 7, &wrapped).unwrap().expose(), key.expose());
        let url = format!("openbaos://127.0.0.1:{}/{MOUNT}?{QUERY}", bao.server.port());
        let untrusting = OpenBao::new(&url, Token::Value(bao.token.clone())).unwrap();
        assert_eq!(
            refusal(unwrap(&untrusting, 7, &wrapped)),
            format!(
                "tenant 7: the KMS failed: openbaos://127.0.0.1:{port}/{MOUNT}: \
                 transit/decrypt/cladefs-tenant-7: error sending request for url \
                 (https://127.0.0.1:{port}/v1/transit/decrypt/cladefs-tenant-7): client error \
                 (Connect): invalid peer certificate: UnknownIssuer (5 tries)",
                port = bao.server.port()
            )
        );
    }

    #[test]
    fn every_frozen_version_is_read() {
        formats::golden::check::<OpenBaoEnvelope>(env!("CARGO_MANIFEST_DIR"));
    }

    /// [`OpenBao`] wrapped-key envelope, pinned against accidental change (doc-28, board 10042).
    struct OpenBaoEnvelope;

    impl OpenBaoEnvelope {
        fn decode(case: &str, bytes: &[u8]) -> Result<String, String> {
            if case != "wrapped" {
                return Err(format!("no case {case}"));
            }
            let parsed = Parsed::of(bytes).map_err(|e| e.to_string())?;
            let name = std::str::from_utf8(parsed.name).map_err(|e| e.to_string())?;
            Ok(format!(
                "OpenBaoWrapped {{\n    tenant: {},\n    key: {name:?},\n    version: {},\n    ciphertext: {:?},\n}}",
                parsed.tenant, parsed.version, parsed.ciphertext
            ))
        }
    }

    impl formats::golden::Family for OpenBaoEnvelope {
        const FORMAT: formats::Format = FORMAT;

        fn write() -> Vec<(&'static str, Vec<u8>)> {
            let hdr = header(7, "cladefs-tenant-7");
            vec![("wrapped", [&hdr[..], b"vault:v3:YWJjZGVm"].concat())]
        }

        fn written(version: u32, case: &str, bytes: &[u8]) -> Result<String, String> {
            if version != 1 {
                return Err(format!("no decoder of version {version}"));
            }
            Self::decode(case, bytes)
        }

        fn read(case: &str, bytes: &[u8]) -> Result<(), String> {
            Self::decode(case, bytes).map(drop)
        }
    }
}
