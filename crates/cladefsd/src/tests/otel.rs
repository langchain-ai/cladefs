// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! TASK-258: the daemon's spans, exported to OpenTelemetry's in-memory exporter, as a collector
//! would get them: a request's and a commit's trees, and their attributes; and none while tracing
//! is off.

use super::{BLOCK, connect, host, pattern, read, write};
use crate::otel;
use cladefs_core::ExtentId;
use opentelemetry::Value;
use opentelemetry_sdk::trace::{
    InMemorySpanExporter, Sampler, SdkTracerProvider, SimpleSpanProcessor, SpanData,
};
use std::collections::BTreeSet;

/// A tracer provider keeping every span, at once, in `exporter`.
fn provider(exporter: &InMemorySpanExporter) -> SdkTracerProvider {
    SdkTracerProvider::builder()
        .with_simple_exporter(exporter.clone())
        .with_sampler(Sampler::AlwaysOn)
        .build()
}

/// Writes 2 blocks, reads them back and commits them, uploaded,, in a cell a daemon serves, as a VM
/// process would: returns the cell.
fn write_read_commit() -> cladefs_core::CellId {
    let dir = tempfile::tempdir().unwrap();
    let (client, served) = connect(&dir.path().join("store"), 1 << 20);
    let cell = super::cell_at(&dir.path().join("store"));
    let extent = ExtentId { cell: cell.id, sequence: 1 };
    // TASK-260: the write for the guest's request 42.
    let guest = std::num::NonZeroU64::new(42)
        .map(|guest| cladefs_core::request::RequestId { guest, open_cell: None });
    cladefs_core::request::within_now(guest, || write(&client, extent, 0, &pattern(1, 2 * BLOCK)))
        .unwrap();
    assert_eq!(read(&client, extent, 0, 2 * BLOCK), Ok(pattern(1, 2 * BLOCK)));
    client.commit(Some(b"root")).unwrap();
    drop(client);
    served.join().unwrap();
    cell
}

/// The span of `spans` named `name`, the one there is.
fn the<'a>(spans: &'a [SpanData], name: &str) -> &'a SpanData {
    let named: Vec<&SpanData> = spans.iter().filter(|span| span.name == name).collect();
    assert_eq!(named.len(), 1, "spans named {name}: {:?}", names(spans.iter()));
    named[0]
}

/// The names of `spans`, in order.
fn names<'a>(spans: impl Iterator<Item = &'a SpanData>) -> Vec<String> {
    spans.map(|span| span.name.to_string()).collect()
}

/// The names of the children of `parent` in `spans`, each once.
fn children(spans: &[SpanData], parent: &SpanData) -> BTreeSet<String> {
    let id = parent.span_context.span_id();
    let of = spans.iter().filter(|span| span.parent_span_id == id);
    for child in of.clone() {
        assert_eq!(child.span_context.trace_id(), parent.span_context.trace_id(), "{}", child.name);
    }
    names(of).into_iter().collect()
}

/// The attribute `key` of `span`, if it has it.
fn attribute(span: &SpanData, key: &str) -> Option<Value> {
    span.attributes.iter().find(|kv| kv.key.as_str() == key).map(|kv| kv.value.clone())
}

/// A request served is a trace's root, named by its kind, which says the cell and what
/// it asked for; a durable commit's span has its phases as children, sealing, writing, the flush
/// and the wait for object storage; and the upload of its segment is a span whose children are
/// the bucket's requests.
#[test]
fn spans_trace_requests_commits_and_uploads() {
    host();
    let exporter = InMemorySpanExporter::default();
    otel::install(Sampler::AlwaysOn, SimpleSpanProcessor::new(exporter.clone()));
    let cell = write_read_commit();
    let spans = exporter.get_finished_spans().unwrap();
    // cladefs: as `TENANT/CELL`, in base 32 (TASK-364, TASK-504).
    let named = Value::from(cell.to_string());

    let opened = the(&spans, "cladefsd.open");
    assert_eq!(children(&spans, opened), BTreeSet::from(["store.create".to_owned()]));
    let created = the(&spans, "store.create");
    assert_eq!(attribute(created, "cladefs.cell"), Some(named.clone()));

    let written = the(&spans, "cladefsd.write");
    assert_eq!(written.parent_span_id, opentelemetry::trace::SpanId::INVALID);
    assert_eq!(attribute(written, "cladefs.request.kind"), Some(Value::from("write")));
    assert_eq!(attribute(written, "cladefs.cell"), Some(named.clone()));
    assert_eq!(attribute(written, "cladefs.bytes"), Some(Value::I64(2 * BLOCK as i64)));
    assert_eq!(written.status, opentelemetry::trace::Status::Unset);
    assert_eq!(attribute(written, "cladefs.request_id"), Some(Value::from("42")));
    let read = the(&spans, "cladefsd.read");
    assert_eq!(attribute(read, "cladefs.bytes"), Some(Value::I64(2 * BLOCK as i64)));
    assert_eq!(attribute(read, "cladefs.request_id"), None, "a call for no guest request");

    let committed = the(&spans, "cladefsd.commit");
    assert_eq!(attribute(committed, "cladefs.level"), Some(Value::from("uploaded")));
    assert_eq!(children(&spans, committed), BTreeSet::from(["store.commit".to_owned()]));
    let commit = the(&spans, "store.commit");
    assert_eq!(attribute(commit, "cladefs.cell"), Some(named.clone()));
    assert_eq!(
        children(&spans, commit),
        ["commit.seal", "commit.upload_wait", "commit.write", "store.flush"]
            .map(str::to_owned)
            .into()
    );
    let sealed = the(&spans, "commit.seal");
    assert_eq!(attribute(sealed, "cladefs.extents"), Some(Value::I64(1)));

    // The commit's segment, created, the commit's small extents in it; then the cell's
    // checkpoint, created, then named: of layout 39, the daemon's bucket formatted at storage 6, by
    // a state of its writer's, created, counted by a GET of the cell's record (doc-33, Per-epoch
    // state: written on a checkpoint; Acknowledge), where 38 swapped the cell's head (TASK-407). It
    // lists nothing, the collector moving nothing (doc-27).
    let upload = the(&spans, "upload.segment");
    assert_eq!(attribute(upload, "cladefs.cell"), Some(named.clone()));
    assert_eq!(attribute(upload, "cladefs.extents"), Some(Value::I64(0)));
    assert_eq!(children(&spans, upload), BTreeSet::from(["bucket.create".to_owned()]));
    let checkpoint = the(&spans, "upload.checkpoint");
    assert_eq!(attribute(checkpoint, "cladefs.cell"), Some(named));
    assert_eq!(
        children(&spans, checkpoint),
        ["bucket.create", "bucket.get"].map(str::to_owned).into()
    );
}

/// With tracing off, as the daemon starts unless told otherwise, nothing is exported: not even
/// with a tracer provider set, as another library of the process may set one.
#[test]
fn nothing_is_exported_while_tracing_is_off() {
    host();
    let exporter = InMemorySpanExporter::default();
    let provider = provider(&exporter);
    opentelemetry::global::set_tracer_provider(provider.clone());
    write_read_commit();
    provider.force_flush().unwrap();
    assert!(!bucket_cell::trace::enabled());
    assert_eq!(names(exporter.get_finished_spans().unwrap().iter()), Vec::<String>::new());
}

/// board 8571: a record logged while a span is current names it, `trace_id` and `span_id`, where
/// it is to be found in its trace; one logged within none, nothing.
#[test]
fn records_logged_within_spans_name_them() {
    let lines = crate::logging::capture();
    host();
    let exporter = InMemorySpanExporter::default();
    otel::install(Sampler::AlwaysOn, SimpleSpanProcessor::new(exporter.clone()));
    let span = bucket_cell::trace::Span::start("test.logged");
    let entered = span.enter();
    log::info!("cladefsd: within a span");
    drop(entered);
    drop(span);
    log::info!("cladefsd: within none");
    let spans = exporter.get_finished_spans().unwrap();
    let logged = &the(&spans, "test.logged").span_context;
    let lines = lines.lock().unwrap();
    let line = |what: &str| lines.iter().find(|line| line.contains(what)).cloned().unwrap();
    let ids = format!(" trace_id={} span_id={}", logged.trace_id(), logged.span_id());
    let within = line("within a span");
    assert!(within.ends_with(&ids), "{within}");
    assert!(!line("within none").contains("trace_id="));
}
