// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! S3 multipart requests, response parsing and cancellation.

use super::*;

/// Minimum object size (16 MiB) at which S3/R2/S3 Express `PutMode::Create` uploads switch from a
/// single HTTP PUT to parallel 8 MiB multipart uploads across multiple TCP connections (board 17253).
pub const S3_MULTIPART_THRESHOLD: usize = 16 << 20;

/// Part size (8 MiB) used by S3 multipart create uploads (>= S3's 5 MiB minimum part size).
pub(super) const S3_MULTIPART_PART_BYTES: usize = 8 << 20;

/// Maximum concurrent `UploadPart` HTTP requests per large S3 object upload (board 17253).
pub(super) const S3_MULTIPART_CONCURRENCY: usize = 8;

/// Maximum total concurrent `UploadPart` HTTP requests across all multipart uploads on one bucket
/// instance so many busy cells saturate the NIC without opening unbounded sockets (board 17253).
pub(super) const S3_MULTIPART_MAX_PARTS_IN_FLIGHT: usize = 64;

/// Maximum transient retries per individual `UploadPart` inside a multipart upload before aborting
/// the upload and deferring to the outer `bucket::create` retry loop.
pub(super) const S3_MULTIPART_PART_RETRIES: u32 = 2;

/// S3 endpoint, signing, encryption, requester-pays, stall-timeout, clock, and part-concurrency
/// configuration captured from `AmazonS3Builder` so streaming and parallel multipart creates
/// preserve all configured S3 options and work without credential lookup when `skip_signature` is
/// set (review 865 #5074/#5075, board 17253).
#[derive(Clone, Debug)]
pub(crate) struct S3MultipartConfig {
    pub(super) bucket_name: String,
    pub(super) bucket_endpoint: String,
    pub(super) unsigned_payload: bool,
    pub(super) request_payer: bool,
    pub(super) encryption_headers: Vec<(String, String)>,
    pub(super) ssec_configured: bool,
    pub(super) stall: std::time::Duration,
    pub(super) clock: Arc<crate::clock::Served>,
    pub(super) part_permits: Arc<tokio::sync::Semaphore>,
}

/// Unescapes standard XML character references inside element text.
pub(super) fn xml_unescape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        rest = &rest[amp + 1..];
        let Some(semi) = rest.find(';') else {
            out.push('&');
            break;
        };
        let entity = &rest[..semi];
        match entity {
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "amp" => out.push('&'),
            _ => {
                if let Some(hex) = entity.strip_prefix("#x").or_else(|| entity.strip_prefix("#X"))
                    && let Ok(code) = u32::from_str_radix(hex, 16)
                    && let Some(ch) = char::from_u32(code)
                {
                    out.push(ch);
                } else if let Some(dec) = entity.strip_prefix('#')
                    && let Ok(code) = dec.parse::<u32>()
                    && let Some(ch) = char::from_u32(code)
                {
                    out.push(ch);
                } else {
                    out.push('&');
                    out.push_str(entity);
                    out.push(';');
                }
            }
        }
        rest = &rest[semi + 1..];
    }
    out.push_str(rest);
    out
}

/// Strips an optional XML namespace prefix (`ns:Tag` -> `Tag`).
pub(super) fn xml_local_name(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

pub(super) fn is_xml_name_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b':'
}

pub(super) fn is_xml_name_char(b: u8) -> bool {
    is_xml_name_start(b) || b.is_ascii_digit() || b == b'-' || b == b'.'
}

/// Strictly parses an XML tag's attribute list `(S Name Eq AttValue)* S? ('>' | '/>')`, rejecting
/// `<` anywhere inside an attribute list or value, stray `/` before `>`, or unquoted values so a
/// comment terminator `-->` can never substitute for a missing start-tag `>` (review 871 #5103).
/// Returns `(rest_after_gt, self_closing)`.
pub(super) fn xml_skip_attrs(mut s: &str) -> Result<(&str, bool), &'static str> {
    loop {
        let before_ws = s;
        s = s.trim_start_matches(|c: char| matches!(c, ' ' | '\t' | '\r' | '\n'));
        if let Some(rest) = s.strip_prefix('>') {
            return Ok((rest, false));
        }
        if let Some(rest) = s.strip_prefix("/>") {
            return Ok((rest, true));
        }
        if s.len() == before_ws.len() {
            return Err("missing whitespace before XML attribute");
        }
        let bytes = s.as_bytes();
        let Some(&first) = bytes.first() else {
            return Err("unterminated XML tag");
        };
        if !is_xml_name_start(first) {
            return Err("invalid XML attribute name");
        }
        let mut i = 1usize;
        while i < bytes.len() && is_xml_name_char(bytes[i]) {
            i += 1;
        }
        s = s[i..].trim_start_matches(|c: char| matches!(c, ' ' | '\t' | '\r' | '\n'));
        s = s.strip_prefix('=').ok_or("missing '=' in XML attribute")?;
        s = s.trim_start_matches(|c: char| matches!(c, ' ' | '\t' | '\r' | '\n'));
        let quote = match s.as_bytes().first() {
            Some(&q @ (b'"' | b'\'')) => q,
            _ => return Err("missing quoted XML attribute value"),
        };
        s = &s[1..];
        let val_bytes = s.as_bytes();
        let mut j = 0usize;
        while j < val_bytes.len() && val_bytes[j] != quote {
            if val_bytes[j] == b'<' {
                return Err("'<' not allowed inside XML attribute value");
            }
            j += 1;
        }
        if j >= val_bytes.len() {
            return Err("unterminated XML attribute value");
        }
        s = &s[j + 1..];
    }
}

/// Strictly parses an S3 XML document, validating the root element tag, balanced nesting,
/// comments, CDATA sections, and absence of trailing content. Returns `(root_local_name,
/// direct_children)` where `direct_children` collects `(child_local_name, text)` ONLY for scalar
/// direct child elements of the root (depth 2), ignoring CDATA/tags inside other elements or
/// nested descendants (review 868 #5098).
pub(super) fn parse_s3_xml_doc(xml: &str) -> Result<(String, Vec<(String, String)>), &'static str> {
    let mut s = xml.strip_prefix('\u{feff}').unwrap_or(xml);
    loop {
        s = s.trim_start();
        if let Some(rest) = s.strip_prefix("<?") {
            let end = rest.find("?>").ok_or("unterminated XML processing instruction")?;
            s = &rest[end + 2..];
        } else if let Some(rest) = s.strip_prefix("<!--") {
            let end = rest.find("-->").ok_or("unterminated XML comment")?;
            s = &rest[end + 3..];
        } else {
            break;
        }
    }
    let rest = s.strip_prefix('<').ok_or("missing XML root element")?;
    if rest.starts_with(['/', '!', '?']) {
        return Err("invalid XML root element");
    }
    let name_end = rest
        .find(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/')
        .ok_or("unterminated XML root tag")?;
    if name_end == 0 {
        return Err("empty XML root tag");
    }
    let root_raw = &rest[..name_end];
    let root_local = xml_local_name(root_raw).to_owned();
    let (mut s, self_closing) = xml_skip_attrs(&rest[name_end..])?;
    let mut children: Vec<(String, String)> = Vec::new();
    if !self_closing {
        let mut stack: Vec<String> = vec![root_raw.to_owned()];
        let mut current_child: Option<(String, String)> = None;
        while !stack.is_empty() {
            let lt = s.find('<').ok_or("unclosed XML element")?;
            if lt > 0
                && stack.len() == 2
                && let Some((_, ref mut text)) = current_child
            {
                text.push_str(&xml_unescape(&s[..lt]));
            }
            s = &s[lt..];
            if let Some(after) = s.strip_prefix("<!--") {
                let end = after.find("-->").ok_or("unterminated XML comment")?;
                s = &after[end + 3..];
            } else if let Some(after) = s.strip_prefix("<![CDATA[") {
                let end = after.find("]]>").ok_or("unterminated XML CDATA")?;
                if stack.len() == 2
                    && let Some((_, ref mut text)) = current_child
                {
                    text.push_str(&after[..end]);
                }
                s = &after[end + 3..];
            } else if let Some(after) = s.strip_prefix("<?") {
                let end = after.find("?>").ok_or("unterminated XML processing instruction")?;
                s = &after[end + 2..];
            } else if let Some(after) = s.strip_prefix("</") {
                let gt = after.find('>').ok_or("unterminated XML end tag")?;
                let close_name = after[..gt].trim();
                let expected = stack.pop().ok_or("unexpected XML end tag")?;
                if close_name != expected {
                    return Err("mismatched XML end tag");
                }
                if stack.len() == 1
                    && let Some(done) = current_child.take()
                {
                    children.push(done);
                }
                s = &after[gt + 1..];
            } else if let Some(after) = s.strip_prefix('<') {
                if after.starts_with('!') {
                    return Err("unsupported XML declaration inside element");
                }
                let tag_end = after
                    .find(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/')
                    .ok_or("unterminated XML start tag")?;
                if tag_end == 0 {
                    return Err("empty XML start tag");
                }
                let tag_raw = &after[..tag_end];
                let (next_s, is_self_closing) = xml_skip_attrs(&after[tag_end..])?;
                if is_self_closing {
                    if stack.len() == 1 {
                        children.push((xml_local_name(tag_raw).to_owned(), String::new()));
                    } else if stack.len() == 2 {
                        current_child = None;
                    }
                } else {
                    if stack.len() == 1 {
                        current_child = Some((xml_local_name(tag_raw).to_owned(), String::new()));
                    } else if stack.len() == 2 {
                        // A direct child that contains nested elements is not a scalar child.
                        current_child = None;
                    }
                    stack.push(tag_raw.to_owned());
                }
                s = next_s;
            } else {
                return Err("invalid XML token");
            }
        }
    }
    loop {
        s = s.trim_start();
        if let Some(rest) = s.strip_prefix("<!--") {
            let end = rest.find("-->").ok_or("unterminated trailing XML comment")?;
            s = &rest[end + 3..];
        } else {
            break;
        }
    }
    if !s.is_empty() {
        return Err("trailing content after XML root element");
    }
    Ok((root_local, children))
}

pub(super) fn s3_xml_child<'a>(children: &'a [(String, String)], name: &str) -> Option<&'a str> {
    children.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
}

pub(super) fn s3_object_url(
    bucket_endpoint: &str,
    path: &Path,
) -> object_store::Result<reqwest::Url> {
    let mut url = reqwest::Url::parse(bucket_endpoint)
        .map_err(|err| object_store::Error::Generic { store: "cladefs", source: Box::new(err) })?;
    {
        let mut segs = url.path_segments_mut().map_err(|()| object_store::Error::Generic {
            store: "cladefs",
            source: format!("invalid S3 bucket endpoint {bucket_endpoint}").into(),
        })?;
        segs.pop_if_empty();
        for part in path.parts() {
            segs.push(part.as_ref());
        }
    }
    Ok(url)
}

/// Typed non-2xx HTTP response from direct S3 multipart calls so [`refusal_of`] classifies
/// 401/403/4xx/5xx identically to `object_store`'s retry client while keeping recoverable S3
/// multipart errors (`404 NoSuchUpload`, `400 RequestTimeout`, `SlowDown`, `5xx`, `429`, `408`)
/// retryable and letting [`failure_of`] catch `ExpiredToken`/`TokenRefreshRequired`/
/// `RequestExpired` for credential refresh (board 17253).
#[derive(Debug)]
pub(super) struct S3HttpError {
    pub(super) status: u16,
    pub(super) retryable: bool,
    pub(super) message: String,
}

impl std::fmt::Display for S3HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for S3HttpError {}

pub(super) fn s3_error_code(body: &str) -> Option<String> {
    match parse_s3_xml_doc(body) {
        Ok((root, children)) if root == "Error" => {
            s3_xml_child(&children, "Code").map(str::to_owned)
        }
        _ => None,
    }
}

/// Whether an S3 `UploadPart` response error can succeed if retried on the SAME `upload_id`.
/// AWS S3 returns HTTP 400 `RequestTimeout` (not 408) when a congested upload socket stalls.
pub(super) fn s3_is_retryable_part_error(status: reqwest::StatusCode, code: Option<&str>) -> bool {
    status.is_server_error()
        || status == reqwest::StatusCode::TOO_MANY_REQUESTS
        || status == reqwest::StatusCode::REQUEST_TIMEOUT
        || matches!(
            code,
            Some("RequestTimeout" | "SlowDown" | "InternalError" | "ServiceUnavailable")
        )
}

/// Whether an S3 multipart HTTP error should classify as retryable (`Error::Unavailable`, letting
/// the outer `bucket::create` retry loop initiate a fresh multipart upload) rather than latching
/// `Error::Refused`. Includes `404 NoSuchUpload` (incomplete multipart upload expired or store
/// restarted mid-upload) in addition to per-part transient errors.
pub(super) fn s3_is_retryable_upload_error(
    status: reqwest::StatusCode,
    code: Option<&str>,
) -> bool {
    s3_is_retryable_part_error(status, code)
        || (status == reqwest::StatusCode::NOT_FOUND && code == Some("NoSuchUpload"))
}

pub(super) fn s3_http_error(
    path: &Path,
    op: &str,
    status: reqwest::StatusCode,
    body: &str,
) -> object_store::Error {
    let code = s3_error_code(body);
    let retryable = s3_is_retryable_upload_error(status, code.as_deref());
    object_store::Error::Generic {
        store: "cladefs",
        source: Box::new(S3HttpError {
            status: status.as_u16(),
            retryable,
            message: format!("{path}: {op} failed with {status}: {body}"),
        }),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn s3_send_signed(
    s3: &Arc<object_store::aws::AmazonS3>,
    client: &reqwest::Client,
    region: &str,
    s3_express: bool,
    skip_signature: bool,
    multipart: &S3MultipartConfig,
    method: hyper::Method,
    url: reqwest::Url,
    extra_headers: &[(&str, &str)],
    body: bytes::Bytes,
) -> object_store::Result<reqwest::Response> {
    let mut http_req = hyper::Request::builder().method(method.clone()).uri(url.as_str());
    for &(name, val) in extra_headers {
        http_req = http_req.header(name, val);
    }
    if skip_signature && multipart.request_payer {
        http_req = http_req.header("x-amz-request-payer", "requester");
    }
    let mut http_req = http_req
        .body(object_store::client::HttpRequestBody::from(body.clone()))
        .map_err(|err| object_store::Error::Generic { store: "cladefs", source: Box::new(err) })?;
    if !skip_signature {
        let cred = s3.credentials().get_credential().await?;
        let service = if s3_express { "s3express" } else { "s3" };
        object_store::aws::AwsAuthorizer::new(&cred, service, region)
            .with_sign_payload(!multipart.unsigned_payload)
            .with_request_payer(multipart.request_payer)
            .try_authorize(&mut http_req, None)?;
    }
    let (parts, _) = http_req.into_parts();
    let mut req = reqwest::Request::new(method, url);
    for (header_name, header_value) in parts.headers {
        if let Some(header_name) = header_name {
            req.headers_mut().append(header_name, header_value);
        }
    }
    crate::client::execute_watched(
        client,
        req,
        body,
        multipart.stall,
        &multipart.clock,
        &multipart.bucket_name,
    )
    .await
    .map_err(|err| object_store::Error::Generic { store: "cladefs", source: Box::new(err) })
}

pub(super) struct S3AbortState {
    pub(super) s3: Arc<object_store::aws::AmazonS3>,
    pub(super) client: reqwest::Client,
    pub(super) region: String,
    pub(super) s3_express: bool,
    pub(super) skip_signature: bool,
    pub(super) multipart: S3MultipartConfig,
    pub(super) base: reqwest::Url,
    pub(super) upload_id: String,
}

impl S3AbortState {
    pub(super) async fn abort(self) {
        let mut url = self.base;
        url.query_pairs_mut().append_pair("uploadId", &self.upload_id);
        let enc: Vec<(&str, &str)> = self
            .multipart
            .encryption_headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        match s3_send_signed(
            &self.s3,
            &self.client,
            &self.region,
            self.s3_express,
            self.skip_signature,
            &self.multipart,
            hyper::Method::DELETE,
            url,
            &enc,
            bytes::Bytes::new(),
        )
        .await
        {
            Ok(resp)
                if resp.status().is_success()
                    || resp.status() == reqwest::StatusCode::NOT_FOUND => {}
            Ok(resp) => {
                log::debug!(
                    "cladefs: S3 AbortMultipartUpload {} returned {}",
                    self.upload_id,
                    resp.status()
                );
            }
            Err(err) => {
                log::debug!("cladefs: S3 AbortMultipartUpload {}: {err}", self.upload_id);
            }
        }
    }
}

/// Ensures an in-flight S3 multipart upload is aborted on error OR future cancellation (review 861
/// #5051).
pub(super) struct S3AbortGuard(pub(super) Option<S3AbortState>);

impl S3AbortGuard {
    pub(super) fn disarm(&mut self) {
        self.0 = None;
    }

    pub(super) async fn abort_now(&mut self) {
        if let Some(state) = self.0.take() {
            run_cleanup_uncancellable(state.abort()).await;
        }
    }
}

impl Drop for S3AbortGuard {
    fn drop(&mut self) {
        if let Some(state) = self.0.take()
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            handle.spawn(state.abort());
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn s3_initiate_multipart(
    s3: &Arc<object_store::aws::AmazonS3>,
    client: &reqwest::Client,
    region: &str,
    s3_express: bool,
    skip_signature: bool,
    multipart: &S3MultipartConfig,
    path: &Path,
    base: &reqwest::Url,
) -> object_store::Result<(String, S3AbortGuard)> {
    let mut create_url = base.clone();
    create_url.set_query(Some("uploads="));
    let mut create_headers: Vec<(&str, &str)> =
        multipart.encryption_headers.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    create_headers.push(("content-length", "0"));
    let create_resp = s3_send_signed(
        s3,
        client,
        region,
        s3_express,
        skip_signature,
        multipart,
        hyper::Method::POST,
        create_url,
        &create_headers,
        bytes::Bytes::new(),
    )
    .await?;
    let create_status = create_resp.status();
    let create_body = crate::client::response_text_watched(create_resp, multipart.stall)
        .await
        .map_err(|err| object_store::Error::Generic { store: "cladefs", source: Box::new(err) })?;
    if !create_status.is_success() {
        return Err(s3_http_error(path, "CreateMultipartUpload", create_status, &create_body));
    }
    let (create_root, create_children) =
        parse_s3_xml_doc(&create_body).map_err(|reason| object_store::Error::Generic {
            store: "cladefs",
            source: format!("{path}: CreateMultipartUpload invalid XML ({reason}): {create_body}")
                .into(),
        })?;
    if create_root != "InitiateMultipartUploadResult" {
        return Err(object_store::Error::Generic {
            store: "cladefs",
            source: format!(
                "{path}: CreateMultipartUpload unexpected XML root <{create_root}>: {create_body}"
            )
            .into(),
        });
    }
    let upload_id = s3_xml_child(&create_children, "UploadId")
        .filter(|id| !id.trim().is_empty())
        .ok_or_else(|| object_store::Error::Generic {
            store: "cladefs",
            source: format!("{path}: CreateMultipartUpload missing <UploadId>").into(),
        })?
        .to_owned();
    let guard = S3AbortGuard(Some(S3AbortState {
        s3: Arc::clone(s3),
        client: client.clone(),
        region: region.to_owned(),
        s3_express,
        skip_signature,
        multipart: multipart.clone(),
        base: base.clone(),
        upload_id: upload_id.clone(),
    }));
    Ok((upload_id, guard))
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn s3_upload_part_once(
    s3: &Arc<object_store::aws::AmazonS3>,
    client: &reqwest::Client,
    region: &str,
    s3_express: bool,
    skip_signature: bool,
    multipart: &S3MultipartConfig,
    path: &Path,
    base: &reqwest::Url,
    upload_id: &str,
    part_number: u32,
    body: bytes::Bytes,
) -> Result<String, (object_store::Error, bool)> {
    let mut part_url = base.clone();
    part_url
        .query_pairs_mut()
        .append_pair("partNumber", &part_number.to_string())
        .append_pair("uploadId", upload_id);
    let part_resp = s3_send_signed(
        s3,
        client,
        region,
        s3_express,
        skip_signature,
        multipart,
        hyper::Method::PUT,
        part_url,
        &[],
        body,
    )
    .await
    .map_err(|err| {
        let retryable = matches!(error(&err), Error::Unavailable);
        (err, retryable)
    })?;
    if !part_resp.status().is_success() {
        let status = part_resp.status();
        // Propagate transport resets/stalls while reading error bodies as retryable transport
        // errors instead of swallowing them into a 4xx S3HttpError (which could mask
        // ExpiredToken/RequestTimeout and latch Refusal::Request; board 17253).
        let text = crate::client::response_text_watched(part_resp, multipart.stall).await.map_err(
            |err| (object_store::Error::Generic { store: "cladefs", source: Box::new(err) }, true),
        )?;
        let code = s3_error_code(&text);
        let err = s3_http_error(path, &format!("UploadPart {part_number}"), status, &text);
        return Err((err, s3_is_retryable_part_error(status, code.as_deref())));
    }
    let etag = match part_resp.headers().get(reqwest::header::ETAG).map(|v| v.to_str()) {
        Some(Ok(etag)) => etag.to_owned(),
        Some(Err(err)) => {
            return Err((
                object_store::Error::Generic {
                    store: "cladefs",
                    source: format!("{path}: UploadPart {part_number} invalid ETag: {err}").into(),
                },
                false,
            ));
        }
        None => {
            return Err((
                object_store::Error::Generic {
                    store: "cladefs",
                    source: format!("{path}: UploadPart {part_number} missing ETag").into(),
                },
                false,
            ));
        }
    };
    Ok(etag)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn s3_complete_multipart(
    s3: &Arc<object_store::aws::AmazonS3>,
    client: &reqwest::Client,
    region: &str,
    s3_express: bool,
    skip_signature: bool,
    multipart: &S3MultipartConfig,
    path: &Path,
    base: &reqwest::Url,
    upload_id: &str,
    parts: &[(u32, String)],
    guard: &mut S3AbortGuard,
) -> object_store::Result<object_store::PutResult> {
    let mut xml = String::from("<CompleteMultipartUpload>");
    for (num, etag) in parts {
        xml.push_str(&format!("<Part><PartNumber>{num}</PartNumber><ETag>{etag}</ETag></Part>"));
    }
    xml.push_str("</CompleteMultipartUpload>");
    let mut complete_url = base.clone();
    complete_url.query_pairs_mut().append_pair("uploadId", upload_id);
    let complete_resp = match s3_send_signed(
        s3,
        client,
        region,
        s3_express,
        skip_signature,
        multipart,
        hyper::Method::POST,
        complete_url,
        &[("if-none-match", "*")],
        bytes::Bytes::from(xml),
    )
    .await
    {
        Ok(resp) => resp,
        Err(err) => {
            guard.abort_now().await;
            return Err(err);
        }
    };
    let status = complete_resp.status();
    let raw_version = complete_resp.headers().get("x-amz-version-id").cloned();
    // S3 can return HTTP 200 and then reset the connection or emit an embedded `<Error>` while
    // completing: propagate body read failures and require a parsed
    // `<CompleteMultipartUploadResult>` with non-empty `<ETag>` before acknowledging durability
    // (#5071).
    let body = match crate::client::response_text_watched(complete_resp, multipart.stall).await {
        Ok(body) => body,
        Err(err) => {
            guard.abort_now().await;
            return Err(object_store::Error::Generic { store: "cladefs", source: Box::new(err) });
        }
    };
    // Parse the XML document strictly so `<Error ...>` with attributes or diagnostic CDATA
    // containing `<CompleteMultipartUploadResult><ETag>...` can never be mistaken for durable
    // completion (review 865 #5071, review 868 #5098).
    let parsed = parse_s3_xml_doc(&body);
    let error_code = match &parsed {
        Ok((root, children)) if root == "Error" => {
            s3_xml_child(children, "Code").map(str::to_owned)
        }
        _ => None,
    };
    if status == reqwest::StatusCode::PRECONDITION_FAILED
        || status == reqwest::StatusCode::CONFLICT
        || matches!(
            error_code.as_deref(),
            Some("PreconditionFailed" | "ConditionalRequestConflict")
        )
    {
        guard.abort_now().await;
        return Err(object_store::Error::AlreadyExists {
            path: path.to_string(),
            source: format!("CompleteMultipartUpload precondition failed ({status}): {body}")
                .into(),
        });
    }
    if !status.is_success() {
        guard.abort_now().await;
        return Err(s3_http_error(path, "CompleteMultipartUpload", status, &body));
    }
    let e_tag = match parsed {
        Ok((root, children)) if root == "CompleteMultipartUploadResult" => {
            s3_xml_child(&children, "ETag").filter(|e| !e.trim().is_empty()).map(str::to_owned)
        }
        Ok((root, _)) => {
            guard.abort_now().await;
            return Err(object_store::Error::Generic {
                store: "cladefs",
                source: format!(
                    "{path}: CompleteMultipartUpload returned unexpected XML root <{root}> ({status}): {body}"
                )
                .into(),
            });
        }
        Err(reason) => {
            guard.abort_now().await;
            return Err(object_store::Error::Generic {
                store: "cladefs",
                source: format!(
                    "{path}: CompleteMultipartUpload invalid XML ({reason}) ({status}): {body}"
                )
                .into(),
            });
        }
    };
    let Some(e_tag) = e_tag else {
        guard.abort_now().await;
        return Err(object_store::Error::Generic {
            store: "cladefs",
            source: format!(
                "{path}: CompleteMultipartUpload missing direct <ETag> child ({status}): {body}"
            )
            .into(),
        });
    };
    guard.disarm();
    let version = match raw_version {
        Some(v) => Some(
            v.to_str()
                .map_err(|err| object_store::Error::Generic {
                    store: "cladefs",
                    source: format!(
                        "{path}: CompleteMultipartUpload invalid x-amz-version-id: {err}"
                    )
                    .into(),
                })?
                .to_owned(),
        ),
        None => None,
    };
    Ok(object_store::PutResult { e_tag: Some(e_tag), version, extensions: Default::default() })
}

/// Uploads an already-buffered large object (`bytes.len() >= S3_MULTIPART_THRESHOLD`) to
/// S3/R2/S3 Express via parallel zero-copy 8 MiB `UploadPart` requests (`Bytes::slice`) bounded
/// both per-object ([`S3_MULTIPART_CONCURRENCY`]) and per-bucket
/// ([`S3_MULTIPART_MAX_PARTS_IN_FLIGHT`]), completing atomically with `If-None-Match: *` and
/// aborting cleanly on any error or future cancellation (board 17253).
#[allow(clippy::too_many_arguments)]
pub(super) async fn s3_multipart_bytes_create(
    s3: &Arc<object_store::aws::AmazonS3>,
    client: &reqwest::Client,
    region: &str,
    s3_express: bool,
    skip_signature: bool,
    multipart: &S3MultipartConfig,
    path: &Path,
    bytes: bytes::Bytes,
) -> object_store::Result<object_store::PutResult> {
    if multipart.ssec_configured {
        return Err(object_store::Error::NotSupported {
            source: "S3 multipart create does not support SSE-C customer keys".into(),
        });
    }
    let base = s3_object_url(&multipart.bucket_endpoint, path)?;
    let (upload_id, mut guard) = s3_initiate_multipart(
        s3,
        client,
        region,
        s3_express,
        skip_signature,
        multipart,
        path,
        &base,
    )
    .await?;

    let total = bytes.len();
    let mut part_ranges: Vec<(u32, std::ops::Range<usize>)> = Vec::new();
    let mut offset = 0usize;
    let mut part_number = 1u32;
    while offset < total {
        let end = (offset + S3_MULTIPART_PART_BYTES).min(total);
        part_ranges.push((part_number, offset..end));
        offset = end;
        part_number = part_number.saturating_add(1);
    }

    let upload_id_ref = upload_id.as_str();
    let base_ref = &base;
    let bytes_ref = &bytes;
    let uploaded = stream::iter(part_ranges)
        .map(|(part_number, range)| async move {
            let mut attempt = 0u32;
            loop {
                let permit = multipart.part_permits.acquire().await.map_err(|_| {
                    object_store::Error::Generic {
                        store: "cladefs",
                        source: "S3 multipart part semaphore closed".into(),
                    }
                })?;
                let res = s3_upload_part_once(
                    s3,
                    client,
                    region,
                    s3_express,
                    skip_signature,
                    multipart,
                    path,
                    base_ref,
                    upload_id_ref,
                    part_number,
                    bytes_ref.slice(range.clone()),
                )
                .await;
                drop(permit);
                match res {
                    Ok(etag) => return Ok((part_number, etag)),
                    Err((err, true)) if attempt < S3_MULTIPART_PART_RETRIES => {
                        attempt += 1;
                        log::debug!(
                            "cladefs: transient S3 UploadPart {part_number} error for {path} \
                             (attempt {attempt}/{S3_MULTIPART_PART_RETRIES}): {err}; retrying"
                        );
                        let delay = std::time::Duration::from_millis(100 * u64::from(attempt));
                        tokio::time::sleep(delay).await;
                    }
                    Err((err, _)) => return Err(err),
                }
            }
        })
        .buffer_unordered(S3_MULTIPART_CONCURRENCY)
        .try_collect::<Vec<(u32, String)>>()
        .await;

    let mut parts = match uploaded {
        Ok(parts) => parts,
        Err(err) => {
            guard.abort_now().await;
            return Err(err);
        }
    };
    parts.sort_unstable_by_key(|(num, _)| *num);

    s3_complete_multipart(
        s3,
        client,
        region,
        s3_express,
        skip_signature,
        multipart,
        path,
        &base,
        &upload_id,
        &parts,
        &mut guard,
    )
    .await
}
