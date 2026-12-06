// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! `wasm-bindgen` bindings for `cladefs_wasm` targeting both:
//! - Browser tabs / Web Workers (`unkernel` `BlockDevice` + `Kind::Memory` `KernelSnapshot` +
//!   OPFS `PartCache` + boot-order prefetch), and
//! - Cloudflare Worker gateway (`GatewayBucketKms`, `classifyKey`, `inspectHead`).

use crate::cache::{MemoryPartCache, PartCache};
use crate::client::{CladefsCell, KernelSnapshotInfo};
use crate::gateway::{
    GatewayBucketKms, classify_key, inspect_authenticated_checkpoint_scope, inspect_head,
    materialize_shared_checkpoint, validate_head_transition, verify_head_kek,
};
use crate::kms::KmsBridge;
use bucket_cell::bucket::{
    Bucket, BucketFuture, ByteRange, Error as BucketError, Listing, Meta, Object, Page, PutMode,
    Refusal, Version,
};
use bucket_cell::cell::Kind;
use bucket_cell::layout::{CellId, Origin};
use bucket_cell::{Error, gates};
use bytes::Bytes;
use extent_keys::kms::master::MasterKeys;
use extent_keys::{KEY_LEN, Secret, Wrapped};
use js_sys::{Array, Promise, Reflect, Uint8Array};
use std::sync::Arc;
use wasm_bindgen::JsCast as _;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use zeroize::Zeroizing;

/// Largest integer exactly representable in IEEE-754 `f64` (`Number.MAX_SAFE_INTEGER = 2^53 - 1`).
const MAX_JS_SAFE_INT: f64 = 9_007_199_254_740_991.0;

/// Maximum single JS <-> Wasm transfer buffer length (64 MiB; review 514 #3263).
const MAX_JS_TRANSFER_BYTES: usize = 64 << 20;

/// Copies a JS `Uint8Array` into Rust only AFTER validating its length against
/// `MAX_JS_TRANSFER_BYTES`, preventing unbounded WASM linear-memory allocation by a caller
/// (review 522 #3360).
fn copy_bounded_js_bytes(label: &str, data: &Uint8Array) -> Result<Vec<u8>, JsValue> {
    let len = data.length() as usize;
    if len > MAX_JS_TRANSFER_BYTES {
        return Err(js_err(format!(
            "{label} ({len} bytes) exceeds maximum single transfer size ({MAX_JS_TRANSFER_BYTES} bytes)"
        )));
    }
    let mut out = vec![0u8; len];
    data.copy_to(&mut out);
    Ok(out)
}

fn parse_js_u64(label: &str, value: f64) -> Result<u64, JsValue> {
    if !value.is_finite() || value < 0.0 || value.fract() != 0.0 || value > MAX_JS_SAFE_INT {
        return Err(js_err(format!("invalid {label}: expected safe non-negative integer")));
    }
    Ok(value as u64)
}

fn parse_js_len(label: &str, value: f64) -> Result<usize, JsValue> {
    let n = parse_js_u64(label, value)?;
    if n > MAX_JS_TRANSFER_BYTES as u64 {
        return Err(js_err(format!(
            "{label} ({n} bytes) exceeds maximum single transfer size ({MAX_JS_TRANSFER_BYTES} bytes)"
        )));
    }
    Ok(n as usize)
}

#[wasm_bindgen]
extern "C" {
    /// Duck-typed JS bridge implementing `bucket_cell::Bucket` over either:
    /// - Cloudflare Worker `R2Bucket` (inside the gateway), or
    /// - Browser `GatewayBucketClient` (`fetch` to the gateway HTTP API).
    #[wasm_bindgen(typescript_type = "BucketBridge")]
    pub type BucketBridge;

    #[wasm_bindgen(method, catch)]
    fn get(this: &BucketBridge, key: &str) -> Result<Promise, JsValue>;

    #[wasm_bindgen(method, catch, js_name = "getRange")]
    fn get_range(
        this: &BucketBridge,
        key: &str,
        start: Option<f64>,
        end: Option<f64>,
        suffix: Option<f64>,
    ) -> Result<Promise, JsValue>;

    #[wasm_bindgen(method, catch)]
    fn head(this: &BucketBridge, key: &str) -> Result<Promise, JsValue>;

    #[wasm_bindgen(method, catch)]
    fn list(this: &BucketBridge, prefix: &str) -> Result<Promise, JsValue>;

    #[wasm_bindgen(method, catch, js_name = "listDelimited")]
    fn list_delimited(
        this: &BucketBridge,
        prefix: &str,
        after: Option<String>,
        max: u32,
    ) -> Result<Promise, JsValue>;

    #[wasm_bindgen(method, catch)]
    fn put(
        this: &BucketBridge,
        key: &str,
        bytes: Uint8Array,
        mode: &str,
        etag: Option<String>,
    ) -> Result<Promise, JsValue>;

    #[wasm_bindgen(method, catch)]
    fn delete(this: &BucketBridge, key: &str) -> Result<Promise, JsValue>;

    #[wasm_bindgen(method, catch, js_name = "deleteBatch")]
    fn delete_batch(this: &BucketBridge, keys: Array) -> Result<Promise, JsValue>;

    #[wasm_bindgen(method)]
    fn now(this: &BucketBridge) -> f64;

    #[wasm_bindgen(method, catch)]
    fn sleep(this: &BucketBridge, ms: f64) -> Result<Promise, JsValue>;

    /// Duck-typed JS bridge for cell-scoped KMS wrap/unwrap (`/v1/kms/wrap`, `/v1/kms/unwrap`).
    #[wasm_bindgen(typescript_type = "KmsProxyBridge")]
    pub type KmsProxyBridge;

    #[wasm_bindgen(method, catch, js_name = "wrapKek")]
    fn wrap_kek_js(
        this: &KmsProxyBridge,
        cell_id: &str,
        key: Uint8Array,
    ) -> Result<Promise, JsValue>;

    #[wasm_bindgen(method, catch, js_name = "unwrapKek")]
    fn unwrap_kek_js(
        this: &KmsProxyBridge,
        cell_id: &str,
        wrapped: Uint8Array,
    ) -> Result<Promise, JsValue>;

    /// Optional L2 OPFS cache bridge (`OpfsPartCache` in browser workers).
    #[wasm_bindgen(typescript_type = "PartCacheBridge")]
    pub type PartCacheBridge;

    #[wasm_bindgen(method, catch, js_name = "getTail")]
    fn get_tail_js(this: &PartCacheBridge, key: &str) -> Result<Promise, JsValue>;

    #[wasm_bindgen(method, catch, js_name = "putTail")]
    fn put_tail_js(
        this: &PartCacheBridge,
        key: &str,
        bytes: Uint8Array,
    ) -> Result<Promise, JsValue>;

    #[wasm_bindgen(method, catch, js_name = "getPart")]
    fn get_part_js(this: &PartCacheBridge, key: &str, part_index: f64) -> Result<Promise, JsValue>;

    #[wasm_bindgen(method, catch, js_name = "putPart")]
    fn put_part_js(
        this: &PartCacheBridge,
        key: &str,
        part_index: f64,
        bytes: Uint8Array,
    ) -> Result<Promise, JsValue>;

    #[wasm_bindgen(method, catch, js_name = "hasPart")]
    fn has_part_js(this: &PartCacheBridge, key: &str, part_index: f64) -> Result<Promise, JsValue>;
}

fn js_err(err: impl std::fmt::Display) -> JsValue {
    JsValue::from_str(&format!("{err:#}"))
}

fn js_error_to_string(err: JsValue) -> String {
    if let Some(s) = err.as_string() {
        return s;
    }
    if let Ok(msg) = Reflect::get(&err, &JsValue::from_str("message"))
        && let Some(s) = msg.as_string()
    {
        return s;
    }
    format!("{err:?}")
}

fn classify_js_error(err: &JsValue) -> BucketError {
    if let Ok(code) = Reflect::get(err, &JsValue::from_str("code"))
        && let Some(s) = code.as_string()
    {
        match s.as_str() {
            "NotFound" => return BucketError::NotFound,
            "AlreadyExists" => return BucketError::AlreadyExists,
            "Precondition" => return BucketError::Precondition,
            "Denied" => return BucketError::Refused(Refusal::Denied),
            "Refused" => return BucketError::Refused(Refusal::Request),
            "Expired" => return BucketError::Expired,
            "Unsupported" => return BucketError::Unsupported,
            _ => {}
        }
    }
    BucketError::Unavailable
}

fn get_string(obj: &JsValue, field: &str) -> Option<String> {
    Reflect::get(obj, &JsValue::from_str(field)).ok().and_then(|v| v.as_string())
}

fn get_u64(obj: &JsValue, field: &str) -> u64 {
    Reflect::get(obj, &JsValue::from_str(field))
        .ok()
        .and_then(|v| v.as_f64())
        .filter(|n| n.is_finite() && *n >= 0.0)
        .map(|n| n as u64)
        .unwrap_or(0)
}

fn parse_meta(obj: &JsValue) -> Result<Meta, BucketError> {
    let key = get_string(obj, "key").ok_or(BucketError::Refused(Refusal::Unreadable))?;
    let e_tag = get_string(obj, "etag");
    let version = get_string(obj, "version");
    let size = get_u64(obj, "size");
    let modified = get_u64(obj, "modifiedMs");
    Ok(Meta { key, version: Version { e_tag, version }, size, modified })
}

async fn await_js(promise: Result<Promise, JsValue>) -> Result<JsValue, BucketError> {
    let promise = promise.map_err(|e| classify_js_error(&e))?;
    JsFuture::from(promise).await.map_err(|e| classify_js_error(&e))
}

struct JsBucket {
    bridge: BucketBridge,
    ratchet: gates::Ratchet,
}

impl JsBucket {
    /// Loads `formats` from the bucket, defaulting to `Ratchet::oldest()` when absent so opening a
    /// pre-ratchet bucket never writes newer format versions (doc-28, review 514 #3255).
    async fn load(bridge: BucketBridge) -> Result<Arc<Self>, Error> {
        let mut bucket = Self { bridge, ratchet: gates::Ratchet::oldest() };
        if let Some(obj) = bucket_cell::bucket::get(&bucket, bucket_cell::layout::FORMATS).await? {
            let loaded = gates::Gates::decode(&obj.bytes)?;
            bucket.ratchet =
                gates::Ratchet::from_gates(loaded).map_err(|e| Error::Corrupt(e.to_string()))?;
        }
        Ok(Arc::new(bucket))
    }
}

impl Bucket for JsBucket {
    async fn get(&self, key: &str) -> Result<Object, BucketError> {
        let val = await_js(self.bridge.get(key)).await?;
        if val.is_null() || val.is_undefined() {
            return Err(BucketError::NotFound);
        }
        let meta = parse_meta(&val)?;
        let bytes_val = Reflect::get(&val, &JsValue::from_str("bytes"))
            .map_err(|_| BucketError::Refused(Refusal::Unreadable))?;
        let bytes = Uint8Array::new(&bytes_val).to_vec();
        Ok(Object { bytes, meta })
    }

    async fn get_range(&self, key: &str, range: ByteRange) -> Result<Vec<u8>, BucketError> {
        let (start, end, suffix) = match range {
            ByteRange::Bounded(r) => (Some(r.start as f64), Some(r.end as f64), None),
            ByteRange::Suffix(n) => (None, None, Some(n as f64)),
        };
        let val = await_js(self.bridge.get_range(key, start, end, suffix)).await?;
        if val.is_null() || val.is_undefined() {
            return Err(BucketError::NotFound);
        }
        Ok(Uint8Array::new(&val).to_vec())
    }

    async fn head(&self, key: &str) -> Result<Meta, BucketError> {
        let val = await_js(self.bridge.head(key)).await?;
        if val.is_null() || val.is_undefined() {
            return Err(BucketError::NotFound);
        }
        parse_meta(&val)
    }

    async fn list(&self, prefix: &str) -> Result<Vec<Meta>, BucketError> {
        let val = await_js(self.bridge.list(prefix)).await?;
        let arr = Array::from(&val);
        let mut out = Vec::with_capacity(arr.length() as usize);
        for item in arr.iter() {
            out.push(parse_meta(&item)?);
        }
        Ok(out)
    }

    async fn list_delimited(&self, prefix: &str, page: Page<'_>) -> Result<Listing, BucketError> {
        let val = await_js(self.bridge.list_delimited(
            prefix,
            page.after.map(str::to_owned),
            page.max as u32,
        ))
        .await?;
        let prefixes_val = Reflect::get(&val, &JsValue::from_str("prefixes"))
            .map_err(|_| BucketError::Refused(Refusal::Unreadable))?;
        let objects_val = Reflect::get(&val, &JsValue::from_str("objects"))
            .map_err(|_| BucketError::Refused(Refusal::Unreadable))?;
        let next = get_string(&val, "next");
        let prefixes = Array::from(&prefixes_val).iter().filter_map(|v| v.as_string()).collect();
        let mut objects = Vec::new();
        for item in Array::from(&objects_val).iter() {
            objects.push(parse_meta(&item)?);
        }
        Ok(Listing { prefixes, objects, next })
    }

    async fn put(&self, key: &str, bytes: Bytes, mode: PutMode) -> Result<Version, BucketError> {
        let (mode_str, etag) = match &mode {
            PutMode::Overwrite => ("overwrite", None),
            PutMode::Create => ("create", None),
            PutMode::Update(v) => ("update", v.e_tag.clone()),
        };
        let arr = Uint8Array::from(bytes.as_ref());
        let val = await_js(self.bridge.put(key, arr, mode_str, etag)).await?;
        if val.is_null() || val.is_undefined() {
            return Err(match mode {
                PutMode::Create => BucketError::AlreadyExists,
                PutMode::Update(_) => BucketError::Precondition,
                PutMode::Overwrite => BucketError::Unavailable,
            });
        }
        Ok(Version { e_tag: get_string(&val, "etag"), version: get_string(&val, "version") })
    }

    async fn delete(&self, key: &str) -> Result<(), BucketError> {
        await_js(self.bridge.delete(key)).await?;
        Ok(())
    }

    async fn delete_batch(&self, keys: &[&str]) -> Result<(), BucketError> {
        let arr = Array::new_with_length(keys.len() as u32);
        for (i, k) in keys.iter().enumerate() {
            arr.set(i as u32, JsValue::from_str(k));
        }
        await_js(self.bridge.delete_batch(arr)).await?;
        Ok(())
    }

    fn now(&self) -> u64 {
        let ms = self.bridge.now();
        if ms.is_finite() && ms >= 0.0 { ms as u64 } else { 0 }
    }

    async fn pause(&self, failures: u32) {
        let shift = failures.saturating_sub(1).min(6);
        let ms = (100u32 << shift).min(5_000);
        // Backoff sleep failure is non-fatal; retry proceeds immediately if JS timer fails.
        if let Ok(promise) = self.bridge.sleep(f64::from(ms)) {
            let _ = JsFuture::from(promise).await;
        }
    }

    fn random_u64(&self) -> u64 {
        let mut buf = [0u8; 8];
        extent_keys::random::fill(&mut buf);
        u64::from_le_bytes(buf)
    }

    fn ratchet(&self) -> &gates::Ratchet {
        &self.ratchet
    }
}

struct JsKmsProxy(KmsProxyBridge);

impl KmsBridge for JsKmsProxy {
    fn wrap_kek<'a>(
        &'a self,
        cell: CellId,
        key: &'a Secret,
    ) -> BucketFuture<'a, Result<Wrapped, Error>> {
        Box::pin(async move {
            let arr = Uint8Array::from(key.expose().as_slice());
            let promise = match self.0.wrap_kek_js(&cell.to_string(), arr.clone()) {
                Ok(p) => p,
                Err(e) => {
                    arr.fill(0, 0, arr.length());
                    return Err(Error::Kms(js_error_to_string(e)));
                }
            };
            let res = JsFuture::from(promise).await;
            arr.fill(0, 0, arr.length());
            let val = res.map_err(|e| Error::Kms(js_error_to_string(e)))?;
            Ok(Wrapped(Uint8Array::new(&val).to_vec()))
        })
    }

    fn unwrap_kek<'a>(
        &'a self,
        cell: CellId,
        wrapped: &'a Wrapped,
    ) -> BucketFuture<'a, Result<Secret, Error>> {
        Box::pin(async move {
            let arr = Uint8Array::from(wrapped.0.as_slice());
            let promise = self
                .0
                .unwrap_kek_js(&cell.to_string(), arr)
                .map_err(|e| Error::Kms(js_error_to_string(e)))?;
            let val =
                JsFuture::from(promise).await.map_err(|e| Error::Kms(js_error_to_string(e)))?;
            let js_arr = Uint8Array::new(&val);
            if js_arr.length() as usize != KEY_LEN {
                js_arr.fill(0, 0, js_arr.length());
                if let Ok(orig) = val.dyn_into::<Uint8Array>() {
                    orig.fill(0, 0, orig.length());
                }
                return Err(Error::Kms("unwrapped KEK has wrong length".into()));
            }
            let mut raw = Zeroizing::new([0u8; KEY_LEN]);
            js_arr.copy_to(&mut raw[..]);
            js_arr.fill(0, 0, js_arr.length());
            if let Ok(orig) = val.dyn_into::<Uint8Array>() {
                orig.fill(0, 0, orig.length());
            }
            Ok(Secret::from_bytes(&raw))
        })
    }
}

/// Two-tier part cache: L1 in-memory LRU + optional L2 JS/OPFS bridge.
struct TieredCache {
    l1: MemoryPartCache,
    l2: Option<PartCacheBridge>,
}

impl TieredCache {
    fn new(l1_bytes: usize, l2: Option<PartCacheBridge>) -> Arc<Self> {
        Arc::new(Self { l1: MemoryPartCache::new(l1_bytes), l2 })
    }
}

impl PartCache for TieredCache {
    fn get_tail<'a>(&'a self, key: &'a str) -> BucketFuture<'a, Option<Vec<u8>>> {
        Box::pin(async move {
            if let Some(hit) = self.l1.get_tail(key).await {
                return Some(hit);
            }
            if let Some(l2) = &self.l2
                && let Ok(promise) = l2.get_tail_js(key)
                && let Ok(val) = JsFuture::from(promise).await
                && !val.is_null()
                && !val.is_undefined()
            {
                let bytes = Uint8Array::new(&val).to_vec();
                self.l1.put_tail(key, bytes.clone()).await;
                return Some(bytes);
            }
            None
        })
    }

    fn put_tail<'a>(&'a self, key: &'a str, bytes: Vec<u8>) -> BucketFuture<'a, ()> {
        Box::pin(async move {
            self.l1.put_tail(key, bytes.clone()).await;
            if let Some(l2) = &self.l2
                && let Ok(promise) = l2.put_tail_js(key, Uint8Array::from(bytes.as_slice()))
            {
                let _ = JsFuture::from(promise).await;
            }
        })
    }

    fn get_part<'a>(&'a self, key: &'a str, part_index: u64) -> BucketFuture<'a, Option<Vec<u8>>> {
        Box::pin(async move {
            if let Some(hit) = self.l1.get_part(key, part_index).await {
                return Some(hit);
            }
            if let Some(l2) = &self.l2
                && let Ok(promise) = l2.get_part_js(key, part_index as f64)
                && let Ok(val) = JsFuture::from(promise).await
                && !val.is_null()
                && !val.is_undefined()
            {
                let bytes = Uint8Array::new(&val).to_vec();
                self.l1.put_part(key, part_index, bytes.clone()).await;
                return Some(bytes);
            }
            None
        })
    }

    fn put_part<'a>(
        &'a self,
        key: &'a str,
        part_index: u64,
        bytes: Vec<u8>,
    ) -> BucketFuture<'a, ()> {
        Box::pin(async move {
            self.l1.put_part(key, part_index, bytes.clone()).await;
            if let Some(l2) = &self.l2
                && let Ok(promise) =
                    l2.put_part_js(key, part_index as f64, Uint8Array::from(bytes.as_slice()))
            {
                let _ = JsFuture::from(promise).await;
            }
        })
    }

    fn has_part<'a>(&'a self, key: &'a str, part_index: u64) -> BucketFuture<'a, bool> {
        Box::pin(async move {
            if self.l1.has_part(key, part_index).await {
                return true;
            }
            if let Some(l2) = &self.l2
                && let Ok(promise) = l2.has_part_js(key, part_index as f64)
                && let Ok(val) = JsFuture::from(promise).await
            {
                return val.as_bool().unwrap_or(false);
            }
            false
        })
    }
}

fn parse_cell(text: &str) -> Result<CellId, JsValue> {
    text.parse::<CellId>().map_err(|e| js_err(format!("invalid cell id {text:?}: {e}")))
}

fn parse_u64_str(label: &str, text: &str) -> Result<u64, JsValue> {
    text.parse::<u64>().map_err(|e| js_err(format!("invalid {label} {text:?}: {e}")))
}

fn parse_version_id(text: &str) -> Result<u64, JsValue> {
    base32_id::parse(text).ok_or_else(|| js_err(format!("invalid base32 version id {text:?}")))
}

fn parse_kind(text: &str) -> Result<Kind, JsValue> {
    match text {
        "disk" => Ok(Kind::Disk),
        "memory" => Ok(Kind::Memory),
        "sqlite" => Ok(Kind::Sqlite),
        other => Err(js_err(format!("unsupported cell kind {other:?}"))),
    }
}

/// Live browser handle to a `Kind::Disk` or `Kind::Memory` `cladefs` cell.
#[wasm_bindgen]
pub struct BrowserCellHandle {
    cell: CladefsCell<JsBucket, TieredCache>,
}

#[wasm_bindgen]
impl BrowserCellHandle {
    #[wasm_bindgen(js_name = "blockSize")]
    pub fn block_size(&self) -> f64 {
        self.cell.block_size() as f64
    }

    #[wasm_bindgen(js_name = "isReadOnly")]
    pub fn is_read_only(&self) -> bool {
        self.cell.is_read_only()
    }

    #[wasm_bindgen(js_name = "isFenced")]
    pub fn is_fenced(&self) -> bool {
        self.cell.is_fenced()
    }

    pub async fn size(&self) -> Result<f64, JsValue> {
        let s = self.cell.size().await.map_err(js_err)?;
        Ok(s as f64)
    }

    pub async fn info(&self) -> Result<String, JsValue> {
        let info = self.cell.info().await.map_err(js_err)?;
        serde_json::to_string(&info).map_err(js_err)
    }

    pub async fn read(&self, offset: f64, length: f64) -> Result<Uint8Array, JsValue> {
        let off = parse_js_u64("read offset", offset)?;
        let len = parse_js_len("read length", length)?;
        let _end = off.checked_add(len as u64).ok_or_else(|| js_err("read range overflow"))?;
        let mut buf = vec![0u8; len];
        let n = self.cell.read(off, &mut buf).await.map_err(js_err)?;
        buf.truncate(n);
        Ok(Uint8Array::from(buf.as_slice()))
    }

    pub async fn write(&self, offset: f64, data: &Uint8Array) -> Result<(), JsValue> {
        let off = parse_js_u64("write offset", offset)?;
        let bytes = copy_bounded_js_bytes("write length", data)?;
        let _end =
            off.checked_add(bytes.len() as u64).ok_or_else(|| js_err("write range overflow"))?;
        self.cell.write(off, &bytes).await.map_err(js_err)
    }

    pub async fn discard(&self, offset: f64, length: f64) -> Result<(), JsValue> {
        let off = parse_js_u64("discard offset", offset)?;
        let len = parse_js_u64("discard length", length)?;
        let _end = off.checked_add(len).ok_or_else(|| js_err("discard range overflow"))?;
        self.cell.discard(off, len).await.map_err(js_err)
    }

    #[wasm_bindgen(js_name = "writeZeroes")]
    pub async fn write_zeroes(&self, offset: f64, length: f64) -> Result<(), JsValue> {
        let off = parse_js_u64("writeZeroes offset", offset)?;
        let len = parse_js_u64("writeZeroes length", length)?;
        let _end = off.checked_add(len).ok_or_else(|| js_err("writeZeroes range overflow"))?;
        self.cell.write_zeroes(off, len).await.map_err(js_err)
    }

    pub async fn resize(&self, size: f64) -> Result<(), JsValue> {
        let sz = parse_js_u64("resize size", size)?;
        self.cell.resize(sz).await.map_err(js_err)
    }

    pub async fn flush(&self) -> Result<(), JsValue> {
        self.cell.flush().await.map_err(js_err)
    }

    #[wasm_bindgen(js_name = "makeVersion")]
    pub async fn make_version(&self, keep_last: Option<u32>) -> Result<String, JsValue> {
        let ver = self.cell.make_version(keep_last).await.map_err(js_err)?;
        serde_json::to_string(&ver).map_err(js_err)
    }

    #[wasm_bindgen(js_name = "shareVersion")]
    pub async fn share_version(&self, version_id: &str, shared: bool) -> Result<(), JsValue> {
        let vid = parse_version_id(version_id)?;
        self.cell.share_version(vid, shared).await.map_err(js_err)
    }

    #[wasm_bindgen(js_name = "planBootPrefetch")]
    pub async fn plan_boot_prefetch(
        &self,
        origin_parent: Option<String>,
        origin_at: Option<f64>,
        origin_epoch: Option<f64>,
        tenant: Option<String>,
    ) -> Result<String, JsValue> {
        let origin_override = match (origin_parent, origin_at, origin_epoch, tenant) {
            (Some(parent), Some(at), Some(epoch), Some(tenant)) => {
                let p = parse_cell(&parent)?;
                let at_u64 = parse_js_u64("origin_at", at)?;
                let epoch_u64 = parse_js_u64("origin_epoch", epoch)?;
                let t = base32_id::parse(&tenant)
                    .ok_or_else(|| js_err(format!("invalid tenant {tenant:?}")))?;
                Some((Origin { parent: p, at: at_u64, epoch: epoch_u64 }, t))
            }
            _ => None,
        };
        let plan = self.cell.plan_boot_prefetch(origin_override, &[]).await.map_err(js_err)?;
        serde_json::to_string(&plan).map_err(js_err)
    }

    #[wasm_bindgen(js_name = "ingestPrefetchedPart")]
    pub async fn ingest_prefetched_part(
        &self,
        key: &str,
        part_index: f64,
        stored_bytes: &Uint8Array,
    ) -> Result<(), JsValue> {
        let idx = parse_js_u64("part_index", part_index)?;
        let bytes = copy_bounded_js_bytes("prefetched part", stored_bytes)?;
        self.cell.ingest_prefetched_part(key, idx, &bytes).await.map_err(js_err)
    }

    #[wasm_bindgen(js_name = "prefetchBootOrder")]
    pub async fn prefetch_boot_order(&self, concurrency: u32) -> Result<String, JsValue> {
        let stats =
            self.cell.prefetch_boot_order(None, &[], concurrency as usize).await.map_err(js_err)?;
        serde_json::to_string(&stats).map_err(js_err)
    }

    #[wasm_bindgen(js_name = "flushReadEvidence")]
    pub async fn flush_read_evidence(&self) -> Result<Option<String>, JsValue> {
        self.cell.flush_read_evidence(None).await.map_err(js_err)
    }

    #[wasm_bindgen(js_name = "beginKernelSnapshot")]
    pub async fn begin_kernel_snapshot(
        &self,
        metadata_json: &str,
        ram_len: f64,
    ) -> Result<String, JsValue> {
        let ram_len_u64 = parse_js_u64("ram_len", ram_len)?;
        let info =
            self.cell.begin_kernel_snapshot(metadata_json, ram_len_u64).await.map_err(js_err)?;
        serde_json::to_string(&info).map_err(js_err)
    }

    #[wasm_bindgen(js_name = "writeSnapshotChunk")]
    pub async fn write_snapshot_chunk(
        &self,
        guest_ram_offset: f64,
        chunk: &Uint8Array,
    ) -> Result<(), JsValue> {
        let off = parse_js_u64("guest_ram_offset", guest_ram_offset)?;
        let bytes = copy_bounded_js_bytes("snapshot chunk", chunk)?;
        self.cell.write_snapshot_chunk(off, &bytes).await.map_err(js_err)
    }

    #[wasm_bindgen(js_name = "commitKernelSnapshot")]
    pub async fn commit_kernel_snapshot(&self) -> Result<String, JsValue> {
        let info = self.cell.commit_kernel_snapshot().await.map_err(js_err)?;
        serde_json::to_string(&info).map_err(js_err)
    }

    #[wasm_bindgen(js_name = "abortKernelSnapshot")]
    pub async fn abort_kernel_snapshot(&self) -> Result<(), JsValue> {
        self.cell.abort_kernel_snapshot().await.map_err(js_err)
    }

    #[wasm_bindgen(js_name = "saveKernelSnapshot")]
    pub async fn save_kernel_snapshot(
        &self,
        metadata_json: &str,
        ram: &Uint8Array,
    ) -> Result<String, JsValue> {
        let bytes = copy_bounded_js_bytes("saveKernelSnapshot RAM", ram)?;
        let info = self.cell.save_kernel_snapshot(metadata_json, &bytes).await.map_err(js_err)?;
        serde_json::to_string(&info).map_err(js_err)
    }

    #[wasm_bindgen(js_name = "loadKernelSnapshot")]
    pub async fn load_kernel_snapshot(&self) -> Result<String, JsValue> {
        let loaded = self.cell.load_kernel_snapshot().await.map_err(js_err)?;
        serde_json::to_string(&loaded).map_err(js_err)
    }

    #[wasm_bindgen(js_name = "readSnapshotRam")]
    pub async fn read_snapshot_ram(
        &self,
        info_json: &str,
        guest_ram_offset: f64,
        length: f64,
    ) -> Result<Uint8Array, JsValue> {
        let info: KernelSnapshotInfo = serde_json::from_str(info_json).map_err(js_err)?;
        let off = parse_js_u64("guest_ram_offset", guest_ram_offset)?;
        let len = parse_js_len("readSnapshotRam length", length)?;
        let end =
            off.checked_add(len as u64).ok_or_else(|| js_err("snapshot RAM read overflow"))?;
        if end > info.ram_len {
            return Err(js_err(format!(
                "snapshot RAM read {off}..{end} exceeds ram_len {}",
                info.ram_len
            )));
        }
        let mut buf = vec![0u8; len];
        let n = self.cell.read_snapshot_ram(&info, off, &mut buf).await.map_err(js_err)?;
        buf.truncate(n);
        Ok(Uint8Array::from(buf.as_slice()))
    }

    pub async fn close(&self) -> Result<(), JsValue> {
        self.cell.close().await.map_err(js_err)
    }
}

/// Creates a new `Kind::Disk` or `Kind::Memory` cell and opens it for read/write access.
#[wasm_bindgen(js_name = "createCell")]
#[allow(clippy::too_many_arguments)]
pub async fn create_cell(
    bucket: BucketBridge,
    kms: KmsProxyBridge,
    cache: Option<PartCacheBridge>,
    cell_id: &str,
    kind: &str,
    size: f64,
    holder: &str,
    token: &str,
    l1_cache_bytes: Option<u32>,
) -> Result<BrowserCellHandle, JsValue> {
    let bucket = JsBucket::load(bucket).await.map_err(js_err)?;
    let kms = JsKmsProxy(kms);
    let cache = TieredCache::new(l1_cache_bytes.map_or(64 << 20, |n| n as usize), cache);
    let cell = parse_cell(cell_id)?;
    let kind = parse_kind(kind)?;
    let size_u64 = parse_js_u64("size", size)?;
    let holder = parse_u64_str("holder", holder)?;
    let token = parse_u64_str("token", token)?;
    let opened =
        CladefsCell::create_and_open(bucket, &kms, cache, cell, kind, size_u64, holder, token)
            .await
            .map_err(js_err)?;
    Ok(BrowserCellHandle { cell: opened })
}

/// Opens an existing `Kind::Disk` or `Kind::Memory` cell for read/write access (taking `head`).
#[wasm_bindgen(js_name = "openCell")]
#[allow(clippy::too_many_arguments)]
pub async fn open_cell(
    bucket: BucketBridge,
    kms: KmsProxyBridge,
    cache: Option<PartCacheBridge>,
    cell_id: &str,
    kind: &str,
    holder: &str,
    token: &str,
    l1_cache_bytes: Option<u32>,
) -> Result<BrowserCellHandle, JsValue> {
    let bucket = JsBucket::load(bucket).await.map_err(js_err)?;
    let kms = JsKmsProxy(kms);
    let cache = TieredCache::new(l1_cache_bytes.map_or(64 << 20, |n| n as usize), cache);
    let cell = parse_cell(cell_id)?;
    let kind = parse_kind(kind)?;
    let holder = parse_u64_str("holder", holder)?;
    let token = parse_u64_str("token", token)?;
    let opened = CladefsCell::open_writable(bucket, &kms, cache, cell, kind, holder, token)
        .await
        .map_err(js_err)?;
    Ok(BrowserCellHandle { cell: opened })
}

/// Opens an existing cell (or a named `version_id` of it) strictly read-only (zero head writes).
#[wasm_bindgen(js_name = "openReadOnly")]
pub async fn open_read_only(
    bucket: BucketBridge,
    kms: KmsProxyBridge,
    cache: Option<PartCacheBridge>,
    cell_id: &str,
    version_id: Option<String>,
    evidence_tenant: Option<String>,
    l1_cache_bytes: Option<u32>,
) -> Result<BrowserCellHandle, JsValue> {
    let bucket = JsBucket::load(bucket).await.map_err(js_err)?;
    let kms = JsKmsProxy(kms);
    let cache = TieredCache::new(l1_cache_bytes.map_or(64 << 20, |n| n as usize), cache);
    let cell = parse_cell(cell_id)?;
    let vid = version_id.as_deref().map(parse_version_id).transpose()?;
    let ev_tenant = evidence_tenant
        .as_deref()
        .map(|t| base32_id::parse(t).ok_or_else(|| js_err(format!("invalid tenant {t:?}"))))
        .transpose()?;
    let opened = CladefsCell::open_read_only(bucket, &kms, cache, cell, vid, ev_tenant)
        .await
        .map_err(js_err)?;
    Ok(BrowserCellHandle { cell: opened })
}

/// Forks `parent_cell`'s `version_id` into a new `child_cell` in O(1), returning its JSON
/// [`crate::HeadSummary`].
#[wasm_bindgen(js_name = "forkVersion")]
pub async fn fork_version(
    bucket: BucketBridge,
    kms: KmsProxyBridge,
    parent_cell: &str,
    version_id: &str,
    child_cell: &str,
) -> Result<String, JsValue> {
    let bucket = JsBucket::load(bucket).await.map_err(js_err)?;
    let kms = JsKmsProxy(kms);
    let parent = parse_cell(parent_cell)?;
    let child = parse_cell(child_cell)?;
    let vid = parse_version_id(version_id)?;
    let summary =
        CladefsCell::<JsBucket, TieredCache>::fork_version(&bucket, &kms, parent, vid, child)
            .await
            .map_err(js_err)?;
    serde_json::to_string(&summary).map_err(js_err)
}

/// Classifies a bucket object key using authoritative `bucket_cell::layout::kind` rules.
#[wasm_bindgen(js_name = "classifyKey")]
pub fn classify_key_js(key: &str) -> Result<String, JsValue> {
    serde_json::to_string(&classify_key(key)).map_err(js_err)
}

/// Returns the canonical `TENANT/CELL` base32 string for `cell_id` (review 514 #3268).
#[wasm_bindgen(js_name = "canonicalCellId")]
pub fn canonical_cell_id_js(cell_id: &str) -> Result<String, JsValue> {
    let cell = parse_cell(cell_id)?;
    Ok(cell.to_string())
}

/// Returns the authoritative R2 object key for `cell_id`'s `head` object (13-char padded base32).
#[wasm_bindgen(js_name = "headKey")]
pub fn head_key_js(cell_id: &str) -> Result<String, JsValue> {
    let cell = parse_cell(cell_id)?;
    Ok(bucket_cell::layout::head(cell))
}

/// Returns the authoritative R2 object key for `cell_id`'s version checkpoint at `(at, epoch)`: of a
/// cell of format 38, whose keys are flat, the only cells the browser client writes or forks
/// (board 16378; doc-33, Keys; board 16391).
#[wasm_bindgen(js_name = "checkpointKey")]
pub fn checkpoint_key_js(cell_id: &str, at: f64, epoch: f64) -> Result<String, JsValue> {
    let cell = parse_cell(cell_id)?;
    let at_u64 = parse_js_u64("checkpoint at", at)?;
    let epoch_u64 = parse_js_u64("checkpoint epoch", epoch)?;
    Ok(bucket_cell::layout::flat::checkpoint(cell, at_u64, epoch_u64))
}

/// Returns the authoritative R2 object key for the clone reference from `parent_cell` at `at` to
/// `child_cell`.
#[wasm_bindgen(js_name = "referenceKey")]
pub fn reference_key_js(parent_cell: &str, at: f64, child_cell: &str) -> Result<String, JsValue> {
    let parent = parse_cell(parent_cell)?;
    let at_u64 = parse_js_u64("reference at", at)?;
    let child = parse_cell(child_cell)?;
    Ok(bucket_cell::layout::reference(parent, at_u64, child))
}

/// Authenticates a checkpoint against `target_cell`'s live R2 `head` + KMS ring, verifies
/// `through == expected_at`, and extracts exact live object byte spans and `maxLiveDekGen`
/// (review 522 #3334, #3335, #3336; review 533 #3408, #3410, #3411).
#[wasm_bindgen(js_name = "inspectAuthenticatedCheckpointScope")]
pub async fn inspect_authenticated_checkpoint_scope_js(
    bucket: BucketBridge,
    master_keys_text: &str,
    target_cell: &str,
    expected_at: f64,
    checkpoint_bytes: &[u8],
    only_key: Option<String>,
    need_dek_cap: bool,
) -> Result<String, JsValue> {
    let bucket = JsBucket::load(bucket).await.map_err(js_err)?;
    let master_keys = MasterKeys::parse(master_keys_text, "CLADEFS_MASTER_KEY").map_err(js_err)?;
    let cell = parse_cell(target_cell)?;
    let at_u64 = parse_js_u64("expected_at", expected_at)?;
    let scope = inspect_authenticated_checkpoint_scope(
        bucket,
        master_keys,
        cell,
        at_u64,
        checkpoint_bytes,
        only_key.as_deref(),
        need_dek_cap,
    )
    .await
    .map_err(js_err)?;
    serde_json::to_string(&scope).map_err(js_err)
}

/// Decodes a cell's raw `head` bytes into a JSON [`crate::HeadSummary`].
#[wasm_bindgen(js_name = "inspectHead")]
pub fn inspect_head_js(cell_id: &str, bytes: &[u8]) -> Result<String, JsValue> {
    let cell = parse_cell(cell_id)?;
    let summary = inspect_head(cell, bytes).map_err(js_err)?;
    serde_json::to_string(&summary).map_err(js_err)
}

/// Verifies whether `wrapped_bytes` belongs to `cell_id`'s live (non-deleted, non-shredded) `head`
/// and (when `max_shared_dek_gen` is given) is bounded to DEKs up to that generation (review 514
/// #3249, review 522 #3336).
#[wasm_bindgen(js_name = "verifyHeadKek")]
pub fn verify_head_kek_js(
    cell_id: &str,
    head_bytes: &[u8],
    wrapped_bytes: &[u8],
    max_shared_dek_gen: Option<u32>,
) -> Result<String, JsValue> {
    let cell = parse_cell(cell_id)?;
    let check =
        verify_head_kek(cell, head_bytes, wrapped_bytes, max_shared_dek_gen).map_err(js_err)?;
    serde_json::to_string(&check).map_err(js_err)
}

/// Validates a client-submitted `head` creation (`prev_bytes = None`) or CAS update
/// (`prev_bytes = Some(...)`) server-side against the bucket's `formats` ratchet (review 514
/// #3249, #3251; review 522 #3339, #3340, #3341).
#[wasm_bindgen(js_name = "validateHeadTransition")]
pub fn validate_head_transition_js(
    cell_id: &str,
    formats_bytes: Option<Vec<u8>>,
    prev_bytes: Option<Vec<u8>>,
    next_bytes: &[u8],
) -> Result<String, JsValue> {
    let cell = parse_cell(cell_id)?;
    let transition =
        validate_head_transition(cell, formats_bytes.as_deref(), prev_bytes.as_deref(), next_bytes)
            .map_err(js_err)?;
    serde_json::to_string(&transition).map_err(js_err)
}

/// Encodes `bucket_cell::gates::Gates::current()` for initializing fresh buckets (`formats` object;
/// review 514 #3255).
#[wasm_bindgen(js_name = "currentFormatsBytes")]
pub fn current_formats_bytes_js() -> Uint8Array {
    let bytes = gates::Gates::current().encode();
    Uint8Array::from(bytes.as_slice())
}

/// Server-side gateway helper: materializes the parent version checkpoint at `(parent_cell,
/// version_id)` so cross-tenant scoped callers can fork shared versions without checkpoint write
/// permission on the parent cell (review 514 #3277).
#[wasm_bindgen(js_name = "materializeSharedCheckpoint")]
pub async fn materialize_shared_checkpoint_js(
    bucket: BucketBridge,
    master_keys_text: &str,
    parent_cell: &str,
    version_id: &str,
    allow_unshared: bool,
) -> Result<String, JsValue> {
    let bucket = JsBucket::load(bucket).await.map_err(js_err)?;
    let master_keys = MasterKeys::parse(master_keys_text, "CLADEFS_MASTER_KEY").map_err(js_err)?;
    let parent = parse_cell(parent_cell)?;
    let vid = parse_version_id(version_id)?;
    let res = materialize_shared_checkpoint(bucket, master_keys, parent, vid, allow_unshared)
        .await
        .map_err(js_err)?;
    serde_json::to_string(&res).map_err(js_err)
}

/// Gateway helper: wraps a 32-byte `Cell KEK` using real `BucketKms` (`CLADEFS_MASTER_KEY`).
/// Copies directly from JS `Uint8Array` into a [`Zeroizing`] stack buffer and wipes the JS view
/// immediately so plaintext key material is never left in unzeroized WASM heap memory (review 522
/// #3361).
#[wasm_bindgen(js_name = "kmsWrap")]
pub async fn kms_wrap(
    bucket: BucketBridge,
    master_keys_text: &str,
    tenant_base32: &str,
    key_bytes: &Uint8Array,
) -> Result<Uint8Array, JsValue> {
    if key_bytes.length() as usize != KEY_LEN {
        return Err(js_err("KEK must be exactly 32 bytes"));
    }
    let mut raw = Zeroizing::new([0u8; KEY_LEN]);
    key_bytes.copy_to(&mut raw[..]);
    key_bytes.fill(0, 0, key_bytes.length());
    let secret = Secret::from_bytes(&raw);
    let bucket = JsBucket::load(bucket).await.map_err(js_err)?;
    let master_keys = MasterKeys::parse(master_keys_text, "CLADEFS_MASTER_KEY").map_err(js_err)?;
    let tenant = base32_id::parse(tenant_base32)
        .ok_or_else(|| js_err(format!("invalid base32 tenant id {tenant_base32:?}")))?;
    let kms = GatewayBucketKms::new(bucket, master_keys);
    let wrapped = kms.wrap_for_tenant(tenant, &secret).await.map_err(js_err)?;
    Ok(Uint8Array::from(wrapped.0.as_slice()))
}

/// Gateway helper: unwraps a wrapped `Cell KEK` using real `BucketKms` (`CLADEFS_MASTER_KEY`).
#[wasm_bindgen(js_name = "kmsUnwrap")]
pub async fn kms_unwrap(
    bucket: BucketBridge,
    master_keys_text: &str,
    tenant_base32: &str,
    wrapped_bytes: &[u8],
) -> Result<Uint8Array, JsValue> {
    let bucket = JsBucket::load(bucket).await.map_err(js_err)?;
    let master_keys = MasterKeys::parse(master_keys_text, "CLADEFS_MASTER_KEY").map_err(js_err)?;
    let tenant = base32_id::parse(tenant_base32)
        .ok_or_else(|| js_err(format!("invalid base32 tenant id {tenant_base32:?}")))?;
    let kms = GatewayBucketKms::new(bucket, master_keys);
    let secret =
        kms.unwrap_for_tenant(tenant, &Wrapped(wrapped_bytes.to_vec())).await.map_err(js_err)?;
    Ok(Uint8Array::from(secret.expose().as_slice()))
}
