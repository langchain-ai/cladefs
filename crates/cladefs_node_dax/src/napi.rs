// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Minimal raw `extern "C"` N-API v8 bindings and ergonomic helpers (zero proc-macro deps).

use crate::dax_ffi::{NapiEnv, NapiValue};
use anyhow::{Result, bail};
use std::ffi::{CString, c_char, c_void};
use std::ptr;

pub const NAPI_AUTO_LENGTH: usize = usize::MAX;
pub const NAPI_VERSION: i32 = 8;

#[repr(C)]
pub struct NapiRefOpaque {
    _private: [u8; 0],
}
pub type NapiRef = *mut NapiRefOpaque;

#[repr(C)]
pub struct NapiCallbackInfoOpaque {
    _private: [u8; 0],
}
pub type NapiCallbackInfo = *mut NapiCallbackInfoOpaque;

pub type NapiCallback =
    Option<unsafe extern "C" fn(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue>;

pub type NapiFinalize = Option<
    unsafe extern "C" fn(env: NapiEnv, finalize_data: *mut c_void, finalize_hint: *mut c_void),
>;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NapiTypeTag {
    pub lower: u64,
    pub upper: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum NapiValueType {
    Undefined = 0,
    Null = 1,
    Boolean = 2,
    Number = 3,
    String = 4,
    Symbol = 5,
    Object = 6,
    Function = 7,
    External = 8,
    BigInt = 9,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum NapiTypedArrayType {
    Int8 = 0,
    Uint8 = 1,
    Uint8Clamped = 2,
    Int16 = 3,
    Uint16 = 4,
    Int32 = 5,
    Uint32 = 6,
    Float32 = 7,
    Float64 = 8,
    BigInt64 = 9,
    BigUint64 = 10,
    Float16 = 11,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum NapiStatus {
    Ok = 0,
    InvalidArg = 1,
    ObjectExpected = 2,
    StringExpected = 3,
    NameExpected = 4,
    FunctionExpected = 5,
    NumberExpected = 6,
    BooleanExpected = 7,
    ArrayExpected = 8,
    GenericFailure = 9,
    PendingException = 10,
    Cancelled = 11,
    EscapeCalledTwice = 12,
    HandleScopeMismatch = 13,
    CallbackScopeMismatch = 14,
    QueueFull = 15,
    Closing = 16,
    BigIntExpected = 17,
    DateExpected = 18,
    ArrayBufferExpected = 19,
    DetachableArrayBufferExpected = 20,
    WouldDeadlock = 21,
    NoExternalBuffersAllowed = 22,
    CannotRunJs = 23,
}

unsafe extern "C" {
    pub fn napi_get_cb_info(
        env: NapiEnv,
        cbinfo: NapiCallbackInfo,
        argc: *mut usize,
        argv: *mut NapiValue,
        this_arg: *mut NapiValue,
        data: *mut *mut c_void,
    ) -> NapiStatus;

    pub fn napi_typeof(env: NapiEnv, value: NapiValue, result: *mut NapiValueType) -> NapiStatus;
    pub fn napi_get_undefined(env: NapiEnv, result: *mut NapiValue) -> NapiStatus;
    pub fn napi_get_null(env: NapiEnv, result: *mut NapiValue) -> NapiStatus;
    pub fn napi_get_boolean(env: NapiEnv, value: bool, result: *mut NapiValue) -> NapiStatus;
    pub fn napi_get_value_bool(env: NapiEnv, value: NapiValue, result: *mut bool) -> NapiStatus;
    pub fn napi_create_double(env: NapiEnv, value: f64, result: *mut NapiValue) -> NapiStatus;
    pub fn napi_get_value_double(env: NapiEnv, value: NapiValue, result: *mut f64) -> NapiStatus;
    pub fn napi_create_uint32(env: NapiEnv, value: u32, result: *mut NapiValue) -> NapiStatus;
    pub fn napi_create_bigint_uint64(
        env: NapiEnv,
        value: u64,
        result: *mut NapiValue,
    ) -> NapiStatus;
    pub fn napi_get_value_bigint_uint64(
        env: NapiEnv,
        value: NapiValue,
        result: *mut u64,
        lossless: *mut bool,
    ) -> NapiStatus;
    pub fn napi_create_string_utf8(
        env: NapiEnv,
        str_: *const c_char,
        length: usize,
        result: *mut NapiValue,
    ) -> NapiStatus;
    pub fn napi_get_value_string_utf8(
        env: NapiEnv,
        value: NapiValue,
        buf: *mut c_char,
        bufsize: usize,
        result: *mut usize,
    ) -> NapiStatus;
    pub fn napi_create_object(env: NapiEnv, result: *mut NapiValue) -> NapiStatus;
    pub fn napi_create_array_with_length(
        env: NapiEnv,
        length: usize,
        result: *mut NapiValue,
    ) -> NapiStatus;
    pub fn napi_set_element(
        env: NapiEnv,
        object: NapiValue,
        index: u32,
        value: NapiValue,
    ) -> NapiStatus;
    pub fn napi_set_named_property(
        env: NapiEnv,
        object: NapiValue,
        utf8name: *const c_char,
        value: NapiValue,
    ) -> NapiStatus;
    pub fn napi_get_named_property(
        env: NapiEnv,
        object: NapiValue,
        utf8name: *const c_char,
        result: *mut NapiValue,
    ) -> NapiStatus;
    pub fn napi_has_named_property(
        env: NapiEnv,
        object: NapiValue,
        utf8name: *const c_char,
        result: *mut bool,
    ) -> NapiStatus;
    pub fn napi_create_function(
        env: NapiEnv,
        utf8name: *const c_char,
        length: usize,
        cb: NapiCallback,
        data: *mut c_void,
        result: *mut NapiValue,
    ) -> NapiStatus;
    pub fn napi_create_external(
        env: NapiEnv,
        data: *mut c_void,
        finalize_cb: NapiFinalize,
        finalize_hint: *mut c_void,
        result: *mut NapiValue,
    ) -> NapiStatus;
    pub fn napi_get_value_external(
        env: NapiEnv,
        value: NapiValue,
        result: *mut *mut c_void,
    ) -> NapiStatus;
    pub fn napi_type_tag_object(
        env: NapiEnv,
        value: NapiValue,
        type_tag: *const NapiTypeTag,
    ) -> NapiStatus;
    pub fn napi_check_object_type_tag(
        env: NapiEnv,
        value: NapiValue,
        type_tag: *const NapiTypeTag,
        result: *mut bool,
    ) -> NapiStatus;
    pub fn napi_is_arraybuffer(env: NapiEnv, value: NapiValue, result: *mut bool) -> NapiStatus;
    pub fn napi_create_reference(
        env: NapiEnv,
        value: NapiValue,
        initial_refcount: u32,
        result: *mut NapiRef,
    ) -> NapiStatus;
    pub fn napi_delete_reference(env: NapiEnv, ref_: NapiRef) -> NapiStatus;
    pub fn napi_get_reference_value(
        env: NapiEnv,
        ref_: NapiRef,
        result: *mut NapiValue,
    ) -> NapiStatus;
    pub fn napi_throw_error(env: NapiEnv, code: *const c_char, msg: *const c_char) -> NapiStatus;
    pub fn napi_is_exception_pending(env: NapiEnv, result: *mut bool) -> NapiStatus;
    pub fn napi_is_typedarray(env: NapiEnv, value: NapiValue, result: *mut bool) -> NapiStatus;
    pub fn napi_get_typedarray_info(
        env: NapiEnv,
        typedarray: NapiValue,
        type_: *mut NapiTypedArrayType,
        length: *mut usize,
        data: *mut *mut c_void,
        arraybuffer: *mut NapiValue,
        byte_offset: *mut usize,
    ) -> NapiStatus;
}

/// Thin wrapper over `napi_env` providing checked conversions and error propagation.
#[derive(Clone, Copy)]
pub struct Env(pub NapiEnv);

impl Env {
    #[inline]
    pub fn check(status: NapiStatus, what: &str) -> Result<()> {
        if status == NapiStatus::Ok { Ok(()) } else { bail!("N-API {what} failed with {status:?}") }
    }

    pub fn undefined(self) -> Result<NapiValue> {
        let mut out = ptr::null_mut();
        // SAFETY: `self.0` is a valid `napi_env` and `out` is a valid out-pointer.
        Self::check(unsafe { napi_get_undefined(self.0, &mut out) }, "napi_get_undefined")?;
        Ok(out)
    }

    #[allow(dead_code)]
    pub fn null(self) -> Result<NapiValue> {
        let mut out = ptr::null_mut();
        // SAFETY: `self.0` is a valid `napi_env` and `out` is a valid out-pointer.
        Self::check(unsafe { napi_get_null(self.0, &mut out) }, "napi_get_null")?;
        Ok(out)
    }

    pub fn boolean(self, v: bool) -> Result<NapiValue> {
        let mut out = ptr::null_mut();
        // SAFETY: `self.0` is a valid `napi_env` and `out` is a valid out-pointer.
        Self::check(unsafe { napi_get_boolean(self.0, v, &mut out) }, "napi_get_boolean")?;
        Ok(out)
    }

    pub fn u32(self, v: u32) -> Result<NapiValue> {
        let mut out = ptr::null_mut();
        // SAFETY: `self.0` is a valid `napi_env` and `out` is a valid out-pointer.
        Self::check(unsafe { napi_create_uint32(self.0, v, &mut out) }, "napi_create_uint32")?;
        Ok(out)
    }

    pub fn f64(self, v: f64) -> Result<NapiValue> {
        let mut out = ptr::null_mut();
        // SAFETY: `self.0` is a valid `napi_env` and `out` is a valid out-pointer.
        Self::check(unsafe { napi_create_double(self.0, v, &mut out) }, "napi_create_double")?;
        Ok(out)
    }

    pub fn bigint_u64(self, v: u64) -> Result<NapiValue> {
        let mut out = ptr::null_mut();
        // SAFETY: `self.0` is a valid `napi_env` and `out` is a valid out-pointer.
        let status = unsafe { napi_create_bigint_uint64(self.0, v, &mut out) };
        Self::check(status, "napi_create_bigint_uint64")?;
        Ok(out)
    }

    pub fn object(self) -> Result<NapiValue> {
        let mut out = ptr::null_mut();
        // SAFETY: `self.0` is a valid `napi_env` and `out` is a valid out-pointer.
        Self::check(unsafe { napi_create_object(self.0, &mut out) }, "napi_create_object")?;
        Ok(out)
    }

    pub fn string(self, s: &str) -> Result<NapiValue> {
        let mut out = ptr::null_mut();
        // SAFETY: `s.as_ptr()` is valid for `s.len()` UTF-8 bytes during the call.
        let status =
            unsafe { napi_create_string_utf8(self.0, s.as_ptr().cast(), s.len(), &mut out) };
        Self::check(status, "napi_create_string_utf8")?;
        Ok(out)
    }

    pub fn array_of_bigints(self, values: &[u64]) -> Result<NapiValue> {
        let mut arr = ptr::null_mut();
        // SAFETY: `self.0` is a valid `napi_env` and `arr` is a valid out-pointer.
        let status = unsafe { napi_create_array_with_length(self.0, values.len(), &mut arr) };
        Self::check(status, "napi_create_array_with_length")?;
        for (i, &v) in values.iter().enumerate() {
            let elem = self.bigint_u64(v)?;
            // SAFETY: `arr` is a valid JS array created above and `i` fits in u32.
            let st = unsafe { napi_set_element(self.0, arr, i as u32, elem) };
            Self::check(st, "napi_set_element")?;
        }
        Ok(arr)
    }

    pub fn set_prop(self, obj: NapiValue, name: &str, val: NapiValue) -> Result<()> {
        let cname = CString::new(name)?;
        // SAFETY: `obj`, `cname`, and `val` are valid for the call.
        let status = unsafe { napi_set_named_property(self.0, obj, cname.as_ptr(), val) };
        Self::check(status, "napi_set_named_property")
    }

    pub fn get_opt_prop(self, obj: NapiValue, name: &str) -> Result<Option<NapiValue>> {
        let cname = CString::new(name)?;
        let mut has = false;
        // SAFETY: `obj` and `cname` are valid for the call.
        let status = unsafe { napi_has_named_property(self.0, obj, cname.as_ptr(), &mut has) };
        Self::check(status, "napi_has_named_property")?;
        if !has {
            return Ok(None);
        }
        let mut out = ptr::null_mut();
        // SAFETY: `obj`, `cname`, and `out` are valid for the call.
        let status = unsafe { napi_get_named_property(self.0, obj, cname.as_ptr(), &mut out) };
        Self::check(status, "napi_get_named_property")?;
        let ty = self.typeof_val(out)?;
        if matches!(ty, NapiValueType::Undefined | NapiValueType::Null) {
            return Ok(None);
        }
        Ok(Some(out))
    }

    pub fn typeof_val(self, val: NapiValue) -> Result<NapiValueType> {
        let mut ty = NapiValueType::Undefined;
        // SAFETY: `val` and `ty` are valid for the call.
        Self::check(unsafe { napi_typeof(self.0, val, &mut ty) }, "napi_typeof")?;
        Ok(ty)
    }

    pub fn is_nullish(self, val: NapiValue) -> Result<bool> {
        Ok(matches!(self.typeof_val(val)?, NapiValueType::Undefined | NapiValueType::Null))
    }

    pub fn get_bool(self, val: NapiValue) -> Result<bool> {
        let mut out = false;
        // SAFETY: `val` and `out` are valid for the call.
        Self::check(unsafe { napi_get_value_bool(self.0, val, &mut out) }, "napi_get_value_bool")?;
        Ok(out)
    }

    /// Reads an unsigned 64-bit integer from a JS `number`, `bigint`, or decimal `string`.
    pub fn get_u64(self, val: NapiValue, label: &str) -> Result<u64> {
        match self.typeof_val(val)? {
            NapiValueType::BigInt => {
                let mut v = 0u64;
                let mut lossless = false;
                // SAFETY: `val`, `v`, and `lossless` are valid for the call.
                let status =
                    unsafe { napi_get_value_bigint_uint64(self.0, val, &mut v, &mut lossless) };
                Self::check(status, "napi_get_value_bigint_uint64")?;
                if !lossless {
                    bail!("{label}: bigint out of u64 range");
                }
                Ok(v)
            }
            NapiValueType::Number => {
                let mut d = 0.0f64;
                // SAFETY: `val` and `d` are valid for the call.
                let status = unsafe { napi_get_value_double(self.0, val, &mut d) };
                Self::check(status, "napi_get_value_double")?;
                if !d.is_finite() || d < 0.0 || d.fract() != 0.0 || d > 9_007_199_254_740_991.0 {
                    bail!("{label}: number {d} is not a non-negative safe integer");
                }
                Ok(d as u64)
            }
            NapiValueType::String => {
                let s = self.get_string(val)?;
                s.parse::<u64>()
                    .map_err(|err| anyhow::anyhow!("{label}: invalid u64 string '{s}': {err}"))
            }
            other => bail!("{label}: expected number or bigint, got {other:?}"),
        }
    }

    pub fn get_string(self, val: NapiValue) -> Result<String> {
        let mut len = 0usize;
        // SAFETY: Querying UTF-8 byte length by passing null buffer and 0 size is documented N-API.
        let status =
            unsafe { napi_get_value_string_utf8(self.0, val, ptr::null_mut(), 0, &mut len) };
        Self::check(status, "napi_get_value_string_utf8(len)")?;
        let mut buf = vec![0u8; len + 1];
        let mut copied = 0usize;
        // SAFETY: `buf` has capacity `len + 1` bytes for string data plus NUL terminator.
        let status = unsafe {
            napi_get_value_string_utf8(self.0, val, buf.as_mut_ptr().cast(), buf.len(), &mut copied)
        };
        Self::check(status, "napi_get_value_string_utf8(copy)")?;
        buf.truncate(copied);
        String::from_utf8(buf).map_err(Into::into)
    }

    pub fn get_bytes_slice<'a>(self, val: NapiValue) -> Result<&'a [u8]> {
        let mut is_ta = false;
        // SAFETY: `val` and `is_ta` are valid for the call.
        Self::check(unsafe { napi_is_typedarray(self.0, val, &mut is_ta) }, "napi_is_typedarray")?;
        if !is_ta {
            bail!("expected a TypedArray (Uint8Array / Buffer)");
        }
        let mut ta_type = NapiTypedArrayType::Uint8;
        let mut len = 0usize;
        let mut data = ptr::null_mut();
        let mut arraybuffer = ptr::null_mut();
        // SAFETY: `val` was verified to be a TypedArray; optional out-params may be null.
        let status = unsafe {
            napi_get_typedarray_info(
                self.0,
                val,
                &mut ta_type,
                &mut len,
                &mut data,
                &mut arraybuffer,
                ptr::null_mut(),
            )
        };
        Self::check(status, "napi_get_typedarray_info")?;
        let mut is_ab = false;
        // SAFETY: `arraybuffer` was returned by `napi_get_typedarray_info`.
        let ab_status = unsafe { napi_is_arraybuffer(self.0, arraybuffer, &mut is_ab) };
        Self::check(ab_status, "napi_is_arraybuffer")?;
        if !is_ab {
            bail!(
                "SharedArrayBuffer-backed TypedArray views are not supported for direct disk I/O"
            );
        }
        if !matches!(ta_type, NapiTypedArrayType::Uint8 | NapiTypedArrayType::Uint8Clamped) {
            bail!("expected Uint8Array / Buffer, got {ta_type:?}");
        }
        if len == 0 {
            return Ok(&[]);
        }
        if data.is_null() {
            bail!("TypedArray has null backing pointer");
        }
        // SAFETY: Non-shared `ArrayBuffer` backing store cannot be mutated concurrently by another
        // worker thread during this synchronous N-API call.
        Ok(unsafe { std::slice::from_raw_parts(data.cast::<u8>(), len) })
    }

    pub fn get_bytes_slice_mut<'a>(self, val: NapiValue) -> Result<&'a mut [u8]> {
        let mut is_ta = false;
        // SAFETY: `val` and `is_ta` are valid for the call.
        Self::check(unsafe { napi_is_typedarray(self.0, val, &mut is_ta) }, "napi_is_typedarray")?;
        if !is_ta {
            bail!("expected a TypedArray (Uint8Array / Buffer)");
        }
        let mut ta_type = NapiTypedArrayType::Uint8;
        let mut len = 0usize;
        let mut data = ptr::null_mut();
        let mut arraybuffer = ptr::null_mut();
        // SAFETY: `val` was verified to be a TypedArray; optional out-params may be null.
        let status = unsafe {
            napi_get_typedarray_info(
                self.0,
                val,
                &mut ta_type,
                &mut len,
                &mut data,
                &mut arraybuffer,
                ptr::null_mut(),
            )
        };
        Self::check(status, "napi_get_typedarray_info")?;
        let mut is_ab = false;
        // SAFETY: `arraybuffer` was returned by `napi_get_typedarray_info`.
        let ab_status = unsafe { napi_is_arraybuffer(self.0, arraybuffer, &mut is_ab) };
        Self::check(ab_status, "napi_is_arraybuffer")?;
        if !is_ab {
            bail!(
                "SharedArrayBuffer-backed TypedArray views are not supported for direct disk I/O"
            );
        }
        if !matches!(ta_type, NapiTypedArrayType::Uint8 | NapiTypedArrayType::Uint8Clamped) {
            bail!("expected Uint8Array / Buffer, got {ta_type:?}");
        }
        if len == 0 {
            return Ok(&mut []);
        }
        if data.is_null() {
            bail!("TypedArray has null backing pointer");
        }
        // SAFETY: Non-shared `ArrayBuffer` backing store cannot be accessed concurrently by another
        // worker thread during this synchronous N-API call.
        Ok(unsafe { std::slice::from_raw_parts_mut(data.cast::<u8>(), len) })
    }

    pub fn get_args<const N: usize>(
        self,
        info: NapiCallbackInfo,
    ) -> Result<([NapiValue; N], usize)> {
        let mut argc = N;
        let mut argv = [ptr::null_mut(); N];
        // SAFETY: `argv` has space for `N` values and `argc` is initialized to `N`.
        let status = unsafe {
            napi_get_cb_info(
                self.0,
                info,
                &mut argc,
                argv.as_mut_ptr(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        Self::check(status, "napi_get_cb_info")?;
        Ok((argv, argc))
    }

    pub fn export_fn(self, exports: NapiValue, name: &str, cb: NapiCallback) -> Result<()> {
        let cname = CString::new(name)?;
        let mut func = ptr::null_mut();
        // SAFETY: `cname` is NUL-terminated; `cb` is a valid N-API callback function pointer.
        let status = unsafe {
            napi_create_function(
                self.0,
                cname.as_ptr(),
                NAPI_AUTO_LENGTH,
                cb,
                ptr::null_mut(),
                &mut func,
            )
        };
        Self::check(status, "napi_create_function")?;
        self.set_prop(exports, name, func)
    }

    pub fn create_tagged_external<T>(
        self,
        value: Box<T>,
        finalize: NapiFinalize,
        tag: &NapiTypeTag,
    ) -> Result<NapiValue> {
        let raw = Box::into_raw(value).cast::<c_void>();
        let mut out = ptr::null_mut();
        // SAFETY: `raw` is a heap allocation owned by the JS external; freed if creation fails.
        let status =
            unsafe { napi_create_external(self.0, raw, finalize, ptr::null_mut(), &mut out) };
        if status != NapiStatus::Ok {
            // SAFETY: `napi_create_external` failed, so V8 never took ownership of `raw`.
            drop(unsafe { Box::from_raw(raw.cast::<T>()) });
            Self::check(status, "napi_create_external")?;
        }
        // SAFETY: `out` is a freshly created N-API External; `tag` is a valid type tag.
        let tag_status = unsafe { napi_type_tag_object(self.0, out, tag) };
        Self::check(tag_status, "napi_type_tag_object")?;
        Ok(out)
    }

    pub fn get_tagged_external_ptr<T>(self, val: NapiValue, tag: &NapiTypeTag) -> Result<*mut T> {
        let mut matches = false;
        // SAFETY: `val`, `tag`, and `matches` are valid for the call.
        let tag_status = unsafe { napi_check_object_type_tag(self.0, val, tag, &mut matches) };
        if tag_status != NapiStatus::Ok || !matches {
            bail!("invalid native DiskHandle external (type tag mismatch)");
        }
        let mut raw = ptr::null_mut();
        // SAFETY: `val` matched this addon's unique `NapiTypeTag` above.
        let status = unsafe { napi_get_value_external(self.0, val, &mut raw) };
        Self::check(status, "napi_get_value_external")?;
        if raw.is_null() {
            bail!("native handle is null");
        }
        Ok(raw.cast::<T>())
    }

    pub fn throw(self, err: impl std::fmt::Display) -> NapiValue {
        self.throw_with_code(None, err)
    }

    pub fn throw_with_code(self, code: Option<&str>, err: impl std::fmt::Display) -> NapiValue {
        let mut pending = false;
        // SAFETY: Querying pending exception state on a valid `napi_env`.
        let _ = unsafe { napi_is_exception_pending(self.0, &mut pending) };
        if !pending {
            let msg = err.to_string().replace('\0', " ");
            let ccode = code.and_then(|c| CString::new(c).ok());
            if let Ok(cmsg) = CString::new(msg) {
                let code_ptr = ccode.as_ref().map_or(ptr::null(), |c| c.as_ptr());
                // SAFETY: `cmsg` and optional `ccode` are valid NUL-terminated C strings.
                let _ = unsafe { napi_throw_error(self.0, code_ptr, cmsg.as_ptr()) };
            }
        }
        ptr::null_mut()
    }
}

/// Extracts a POSIX errno name (e.g. `"EBUSY"`, `"ENOENT"`) from an `anyhow::Error` chain so JS
/// callers receive a typed `err.code` (`review 575 #3705`).
fn error_errno_code(err: &anyhow::Error) -> Option<&'static str> {
    err.chain()
        .find_map(|cause| {
            cause
                .downcast_ref::<cladefs_core::Errno>()
                .copied()
                .or_else(|| {
                    cause
                        .downcast_ref::<cladefs_core::error::Error>()
                        .and_then(cladefs_core::error::Error::errno)
                })
                .and_then(cladefs_core::Errno::name)
        })
}

/// Executes a fallible N-API callback body, converting `Err` or panics into JS exceptions.
pub fn wrap_callback(
    env: NapiEnv,
    f: impl FnOnce(Env) -> Result<NapiValue> + std::panic::UnwindSafe,
) -> NapiValue {
    let env = Env(env);
    match std::panic::catch_unwind(move || f(env)) {
        Ok(Ok(val)) => val,
        Ok(Err(err)) => env.throw_with_code(error_errno_code(&err), format!("{err:#}")),
        Err(payload) => {
            let msg = if let Some(s) = payload.downcast_ref::<&str>() {
                (*s).to_owned()
            } else if let Some(s) = payload.downcast_ref::<String>() {
                s.clone()
            } else {
                "panic in cladefs_node_dax native callback".to_owned()
            };
            env.throw(msg)
        }
    }
}
