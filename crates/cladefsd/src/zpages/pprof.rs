// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: CPU profiles of the daemon, taken as they are asked for (TASK-672.3), as Go serves
//! them at `/debug/pprof/profile`: `/z/pprof/profile?seconds=N`, the daemon's threads sampled for
//! N seconds, as pprof's protobuf, which `go tool pprof` reads; `/z/pprof/flamegraph?seconds=N`,
//! the same as an SVG flamegraph. N from 1 to [`MOST`], [`DEFAULT`] if not given. Sampled by
//! pprof-rs (Apache-2.0), with SIGPROF, [`FREQUENCY`] times a CPU second, walking frame pointers,
//! which every build here keeps (`.cargo/config.toml`). Protobuf encoding uses workspace `prost`
//! directly and SVG flamegraphs are rendered in-crate without `inferno`/`quick-xml`. One at a time:
//! a second asked for while one is taken is refused, `409`, as SIGPROF's timer is the process's.
//! cladefs: a profile whose client hung up ends then, within [`HUNG_UP_EVERY`], rather than sample
//! on for the seconds no one waits for any more, holding one of the HTTP server's turns (board
//! 8559).
//!
//! What sampling costs the daemon: a signal on a thread running, about [`FREQUENCY`] times a
//! second for each, its stack walked; and SIGPROF interrupts system calls, which it restarts
//! (`SA_RESTART`) where the kernel can, the others failing `EINTR`, as Rust's standard library,
//! tokio and the daemon's own loops take.
//!
//! Untagged: samples say the stack alone, not the cell or the request they were for (Census's
//! tags), which pprof-rs keeps no place for.

use crate::http::{Client, Response};
use prost::Message as _;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

/// How long a profile samples, unless `seconds` says.
pub const DEFAULT: Duration = Duration::from_secs(30);

/// The longest a profile samples.
pub const MOST: Duration = Duration::from_secs(300);

/// How many times a CPU second a thread is sampled: 99, not 100, so that samples don't fall in
/// step with what runs every 10 ms.
pub const FREQUENCY: i32 = 99;

/// cladefs: how often a profile asks whether its client hung up ([`Client::hung_up`]).
const HUNG_UP_EVERY: Duration = Duration::from_millis(250);

/// Set while a profile is taken ([`Profiling`]): one at a time. cladefs: a flag, not a mutex, which
/// a panic while profiling poisoned, every profile after refused as if one were being taken
/// (board 8559).
// The process's profiler, which samples every thread of it: one profile at a time for the process.
static PROFILING: AtomicBool = AtomicBool::new(false);

/// cladefs: the profile being taken, the only one, until it drops, however it does.
struct Profiling;

impl Profiling {
    /// The profile, unless one is being taken.
    fn take() -> Option<Self> {
        // Relaxed on failure: refused, it reads nothing the profile being taken wrote.
        let taken = PROFILING.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed);
        // Its Err is the answer, not a failure: one is being taken.
        taken.ok().map(|_| Self)
    }
}

impl Drop for Profiling {
    fn drop(&mut self) {
        PROFILING.store(false, Ordering::Release);
    }
}

/// What a profile is given as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Format {
    /// pprof's protobuf, uncompressed, which `go tool pprof` reads as it reads it gzipped.
    Pprof,
    /// An SVG flamegraph.
    Flamegraph,
}

/// The page at `/z/pprof{page}`, asked with `query`, of `client`: none, if it hung up first.
pub(super) fn serve(page: &str, query: &str, client: &Client<'_>) -> Option<Response> {
    let format = match page {
        "/profile" => Format::Pprof,
        "/flamegraph" => Format::Flamegraph,
        _ => return Some(Response::not_found()),
    };
    let duration = match seconds(query) {
        Ok(duration) => duration,
        Err(why) => return Some(Response::plain("400 Bad Request", why)),
    };
    let Some(_profiling) = Profiling::take() else {
        return Some(Response::plain("409 Conflict", "a profile is being taken: one at a time"));
    };
    match profile(duration, format, client) {
        Ok(response) => response,
        Err(error) => {
            log::warn!("cladefsd: taking a CPU profile: {error}");
            Some(Response::plain("500 Internal Server Error", format!("taking a profile: {error}")))
        }
    }
}

/// How long `query` asks a profile to sample: its `seconds`, from 1 to [`MOST`]'s, or [`DEFAULT`];
/// why not, if it asks for another.
fn seconds(query: &str) -> Result<Duration, String> {
    let asked = url::form_urlencoded::parse(query.as_bytes())
        .find(|(key, _)| key == "seconds")
        .map(|(_, value)| value.into_owned());
    let Some(asked) = asked else { return Ok(DEFAULT) };
    // Not a number: refused below.
    asked
        .parse::<u64>()
        .ok()
        .map(Duration::from_secs)
        .filter(|duration| (Duration::from_secs(1)..=MOST).contains(duration))
        .ok_or_else(|| format!("seconds must be 1 to {}, not {asked:?}", MOST.as_secs()))
}

/// The daemon's threads sampled for `duration`, given as `format`: none, if `client` hung up
/// meanwhile.
fn profile(
    duration: Duration,
    format: Format,
    client: &Client<'_>,
) -> Result<Option<Response>, pprof::Error> {
    // cladefs: a panic while profiling, which the tests inject (board 8559).
    fail::fail_point!("cladefsd::pprof::profile");
    let profiler = pprof::ProfilerGuardBuilder::default()
        .frequency(FREQUENCY)
        // Not sampled within them: a signal there would walk, or resolve, through code that may
        // hold the locks doing so takes.
        .blocklist(&["libc", "libgcc", "pthread", "vdso"])
        .build()?;
    let until = Instant::now() + duration;
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        std::thread::sleep(left.min(HUNG_UP_EVERY));
        if client.hung_up() {
            log::info!("cladefsd: a CPU profile's client hung up: profiling no more");
            return Ok(None);
        }
    }
    let report = profiler.report().build()?;
    drop(profiler);
    let samples = collect_samples(&report);
    let timing = ProfileTiming {
        frequency: report.timing.frequency,
        start_time: report.timing.start_time,
        duration: report.timing.duration,
    };
    Ok(Some(match format {
        Format::Pprof => {
            let mut body = Vec::new();
            encode_pprof(&samples, timing).encode(&mut body).map_err(std::io::Error::other)?;
            Response::ok("application/octet-stream", body)
        }
        Format::Flamegraph => Response::ok("image/svg+xml", render_flamegraph(&samples)),
    }))
}

/// Symbolized frame within a sampled stack.
struct FrameSymbol {
    name: String,
    sys_name: String,
    filename: String,
    lineno: u32,
}

/// One aggregated stack trace (leaf-to-root) and its sample count.
struct SampleEntry {
    /// Frames ordered leaf-to-root, matching `perftools.profiles.Sample.location_id`.
    frames: Vec<FrameSymbol>,
    thread: String,
    count: u64,
}

#[derive(Clone, Copy)]
struct ProfileTiming {
    frequency: i32,
    start_time: SystemTime,
    duration: Duration,
}

fn collect_samples(report: &pprof::Report) -> Vec<SampleEntry> {
    let mut entries = Vec::with_capacity(report.data.len());
    for (key, &count) in &report.data {
        let Ok(count) = u64::try_from(count) else {
            continue;
        };
        if count == 0 {
            continue;
        }
        let mut frames = Vec::new();
        for frame in &key.frames {
            for symbol in frame {
                frames.push(FrameSymbol {
                    name: symbol.name(),
                    sys_name: symbol.sys_name().into_owned(),
                    filename: symbol.filename().into_owned(),
                    lineno: symbol.lineno(),
                });
            }
        }
        entries.push(SampleEntry { frames, thread: key.thread_name_or_id(), count });
    }
    entries
}

/// Wire-compatible subset of Google's `perftools.profiles.Profile` (`profile.proto`), encoded with
/// the workspace's `prost` instead of `pprof`'s `prost-codec` feature.
mod proto {
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Profile {
        #[prost(message, repeated, tag = "1")]
        pub sample_type: Vec<ValueType>,
        #[prost(message, repeated, tag = "2")]
        pub sample: Vec<Sample>,
        #[prost(message, repeated, tag = "4")]
        pub location: Vec<Location>,
        #[prost(message, repeated, tag = "5")]
        pub function: Vec<Function>,
        #[prost(string, repeated, tag = "6")]
        pub string_table: Vec<String>,
        #[prost(int64, tag = "9")]
        pub time_nanos: i64,
        #[prost(int64, tag = "10")]
        pub duration_nanos: i64,
        #[prost(message, optional, tag = "11")]
        pub period_type: Option<ValueType>,
        #[prost(int64, tag = "12")]
        pub period: i64,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct ValueType {
        #[prost(int64, tag = "1")]
        pub r#type: i64,
        #[prost(int64, tag = "2")]
        pub unit: i64,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Sample {
        #[prost(uint64, repeated, tag = "1")]
        pub location_id: Vec<u64>,
        #[prost(int64, repeated, tag = "2")]
        pub value: Vec<i64>,
        #[prost(message, repeated, tag = "3")]
        pub label: Vec<Label>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Label {
        #[prost(int64, tag = "1")]
        pub key: i64,
        #[prost(int64, tag = "2")]
        pub str: i64,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Location {
        #[prost(uint64, tag = "1")]
        pub id: u64,
        #[prost(message, repeated, tag = "4")]
        pub line: Vec<Line>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Line {
        #[prost(uint64, tag = "1")]
        pub function_id: u64,
        #[prost(int64, tag = "2")]
        pub line: i64,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Function {
        #[prost(uint64, tag = "1")]
        pub id: u64,
        #[prost(int64, tag = "2")]
        pub name: i64,
        #[prost(int64, tag = "3")]
        pub system_name: i64,
        #[prost(int64, tag = "4")]
        pub filename: i64,
    }
}

struct StringTable {
    table: Vec<String>,
    index: HashMap<String, i64>,
}

impl StringTable {
    fn new() -> Self {
        let mut index = HashMap::new();
        // Per profile.proto, string_table[0] must always be "".
        index.insert(String::new(), 0);
        Self { table: vec![String::new()], index }
    }

    fn intern(&mut self, s: &str) -> i64 {
        if let Some(&id) = self.index.get(s) {
            return id;
        }
        let id = i64::try_from(self.table.len()).unwrap_or(i64::MAX);
        self.table.push(s.to_owned());
        self.index.insert(s.to_owned(), id);
        id
    }
}

fn encode_pprof(entries: &[SampleEntry], timing: ProfileTiming) -> proto::Profile {
    let mut strings = StringTable::new();
    let samples_str = strings.intern("samples");
    let count_str = strings.intern("count");
    let cpu_str = strings.intern("cpu");
    let nanos_str = strings.intern("nanoseconds");
    let thread_str = strings.intern("thread");

    let freq = i64::from(timing.frequency).max(1);
    let period = 1_000_000_000_i64 / freq;

    let mut fn_ids: HashMap<(i64, i64, i64), u64> = HashMap::new();
    let mut loc_ids: HashMap<(u64, i64), u64> = HashMap::new();
    let mut fn_tbl = Vec::new();
    let mut loc_tbl = Vec::new();
    let mut samples = Vec::with_capacity(entries.len());

    for entry in entries {
        let mut locs = Vec::with_capacity(entry.frames.len());
        for sym in &entry.frames {
            let name_id = strings.intern(&sym.name);
            let sys_name_id = strings.intern(&sym.sys_name);
            let file_id = strings.intern(&sym.filename);
            let fn_id = *fn_ids.entry((name_id, sys_name_id, file_id)).or_insert_with(|| {
                let id = fn_tbl.len() as u64 + 1;
                fn_tbl.push(proto::Function {
                    id,
                    name: name_id,
                    system_name: sys_name_id,
                    filename: file_id,
                });
                id
            });
            let lineno = i64::from(sym.lineno);
            let loc_id = *loc_ids.entry((fn_id, lineno)).or_insert_with(|| {
                let id = loc_tbl.len() as u64 + 1;
                loc_tbl.push(proto::Location {
                    id,
                    line: vec![proto::Line { function_id: fn_id, line: lineno }],
                });
                id
            });
            locs.push(loc_id);
        }
        let thread_label = proto::Label { key: thread_str, str: strings.intern(&entry.thread) };
        let count = i64::try_from(entry.count).unwrap_or(i64::MAX);
        let cpu_nanos = count.saturating_mul(period);
        samples.push(proto::Sample {
            location_id: locs,
            value: vec![count, cpu_nanos],
            label: vec![thread_label],
        });
    }

    let samples_type = proto::ValueType { r#type: samples_str, unit: count_str };
    let cpu_type = proto::ValueType { r#type: cpu_str, unit: nanos_str };
    let time_nanos =
        timing.start_time.duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_nanos();
    let duration_nanos = timing.duration.as_nanos();

    proto::Profile {
        sample_type: vec![samples_type, cpu_type.clone()],
        sample: samples,
        location: loc_tbl,
        function: fn_tbl,
        string_table: strings.table,
        time_nanos: i64::try_from(time_nanos).unwrap_or(i64::MAX),
        duration_nanos: i64::try_from(duration_nanos).unwrap_or(i64::MAX),
        period_type: Some(cpu_type),
        period,
    }
}

#[derive(Default)]
struct FlameNode {
    total: u64,
    children: BTreeMap<String, FlameNode>,
}

impl FlameNode {
    fn max_depth(&self) -> usize {
        self.children.values().map(|child| 1 + child.max_depth()).max().unwrap_or(0)
    }
}

/// Renders aggregated stack samples into a standalone SVG flamegraph without external XML crates.
fn render_flamegraph(entries: &[SampleEntry]) -> Vec<u8> {
    let mut root = FlameNode::default();
    for entry in entries {
        root.total = root.total.saturating_add(entry.count);
        let mut node = root.children.entry(entry.thread.clone()).or_default();
        node.total = node.total.saturating_add(entry.count);
        // Entries are leaf-to-root; flamegraphs grow bottom-up from root to leaf.
        for sym in entry.frames.iter().rev() {
            node = node.children.entry(sym.name.clone()).or_default();
            node.total = node.total.saturating_add(entry.count);
        }
    }

    const WIDTH: f64 = 1200.0;
    const MARGIN_X: f64 = 10.0;
    const HEADER_H: f64 = 48.0;
    const FOOTER_H: f64 = 24.0;
    const FRAME_H: f64 = 16.0;
    const MIN_RECT_W: f64 = 0.25;

    let levels = root.max_depth() + 1;
    let height = HEADER_H + FOOTER_H + (levels as f64) * FRAME_H;
    let usable_w = WIDTH - 2.0 * MARGIN_X;

    let mut svg = String::with_capacity(4096);
    let _ = writeln!(
        svg,
        r##"<?xml version="1.0" standalone="no"?>
<!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" "http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd">
<svg version="1.1" width="{WIDTH}" height="{height:.0}" viewBox="0 0 {WIDTH} {height:.0}" xmlns="http://www.w3.org/2000/svg">
<style>
  text {{ font-family: monospace; font-size: 11px; fill: #111; }}
  .title {{ font-size: 16px; font-weight: bold; }}
  g.f:hover rect {{ stroke: #111; stroke-width: 0.5; }}
</style>
<rect width="100%" height="100%" fill="#fafafa"/>
<text class="title" x="{mid:.0}" y="28" text-anchor="middle">cladefsd CPU Flamegraph ({total} samples)</text>"##,
        mid = WIDTH / 2.0,
        total = root.total,
    );

    if root.total == 0 {
        let _ = writeln!(
            svg,
            r#"<text x="{mid:.0}" y="{y:.0}" text-anchor="middle">No samples collected</text>"#,
            mid = WIDTH / 2.0,
            y = HEADER_H + FRAME_H,
        );
        svg.push_str("</svg>\n");
        return svg.into_bytes();
    }

    struct RenderCtx<'a> {
        svg: &'a mut String,
        total: u64,
        base_y: f64,
        usable_w: f64,
    }

    fn emit_node(ctx: &mut RenderCtx<'_>, name: &str, node: &FlameNode, depth: usize, x: f64) {
        let frac = (node.total as f64) / (ctx.total as f64);
        let w = frac * ctx.usable_w;
        if w < MIN_RECT_W {
            return;
        }
        let y = ctx.base_y - ((depth + 1) as f64) * FRAME_H;
        let (r, g, b) = flame_color(name);
        let pct = frac * 100.0;
        let escaped_title = xml_escape(name);
        let _ = write!(
            ctx.svg,
            r#"<g class="f"><title>{escaped_title} ({count} samples, {pct:.2}%)</title><rect x="{x:.2}" y="{y:.2}" width="{w:.2}" height="{h:.1}" fill="rgb({r},{g},{b})" rx="1"/>"#,
            count = node.total,
            h = FRAME_H - 1.0,
        );
        // Approximate character width for 11px monospace (~6.6px) with 6px padding.
        let max_chars = ((w - 6.0) / 6.6).floor() as isize;
        if max_chars >= 3 {
            let label = truncate_label(name, max_chars as usize);
            let escaped_label = xml_escape(&label);
            let _ = write!(
                ctx.svg,
                r#"<text x="{tx:.2}" y="{ty:.2}">{escaped_label}</text>"#,
                tx = x + 3.0,
                ty = y + FRAME_H - 4.0,
            );
        }
        ctx.svg.push_str("</g>\n");

        let mut child_x = x;
        for (child_name, child) in &node.children {
            let child_w = ((child.total as f64) / (ctx.total as f64)) * ctx.usable_w;
            emit_node(ctx, child_name, child, depth + 1, child_x);
            child_x += child_w;
        }
    }

    let mut ctx =
        RenderCtx { svg: &mut svg, total: root.total, base_y: height - FOOTER_H, usable_w };
    emit_node(&mut ctx, "all", &root, 0, MARGIN_X);
    svg.push_str("</svg>\n");
    svg.into_bytes()
}

fn flame_color(name: &str) -> (u8, u8, u8) {
    // FNV-1a 32-bit hash for deterministic warm palette colors per symbol name.
    let mut hash: u32 = 2_166_136_261;
    for byte in name.as_bytes() {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(16_777_619);
    }
    let r = 205 + (hash % 50) as u8;
    let g = 80 + ((hash >> 8) % 130) as u8;
    let b = 30 + ((hash >> 16) % 45) as u8;
    (r, g, b)
}

fn truncate_label(name: &str, max_chars: usize) -> String {
    let mut chars = name.chars();
    let prefix: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_none() {
        return prefix;
    }
    if max_chars <= 2 {
        return prefix;
    }
    let mut out: String = name.chars().take(max_chars - 2).collect();
    out.push_str("..");
    out
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            // Strip ASCII control characters disallowed in XML 1.0.
            c if c.is_control() && c != '\t' && c != '\n' && c != '\r' => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_timing() -> ProfileTiming {
        ProfileTiming {
            frequency: 100,
            start_time: SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000),
            duration: Duration::from_secs(5),
        }
    }

    fn frame(name: &str, file: &str, lineno: u32) -> FrameSymbol {
        FrameSymbol {
            name: name.to_owned(),
            sys_name: name.to_owned(),
            filename: file.to_owned(),
            lineno,
        }
    }

    #[test]
    fn encode_pprof_roundtrips_with_deduped_strings_and_locations() {
        let entries = vec![
            SampleEntry {
                frames: vec![frame("leaf", "leaf.rs", 10), frame("shared", "mid.rs", 20)],
                thread: "worker-1".to_owned(),
                count: 3,
            },
            SampleEntry {
                frames: vec![frame("leaf", "leaf.rs", 12), frame("shared", "mid.rs", 20)],
                thread: "worker-1".to_owned(),
                count: 2,
            },
        ];
        let encoded = encode_pprof(&entries, sample_timing()).encode_to_vec();
        let decoded = proto::Profile::decode(encoded.as_slice()).unwrap();

        assert_eq!(decoded.string_table[0], "");
        assert_eq!(decoded.sample_type.len(), 2);
        assert_eq!(decoded.period, 10_000_000);
        assert_eq!(decoded.duration_nanos, 5_000_000_000);
        assert_eq!(decoded.time_nanos, 1_700_000_000_000_000_000);
        // Two distinct functions (`leaf`, `shared`), three distinct locations (`leaf:10`,
        // `leaf:12`, `shared:20`).
        assert_eq!(decoded.function.len(), 2);
        assert_eq!(decoded.location.len(), 3);
        assert_eq!(decoded.sample.len(), 2);
        assert_eq!(decoded.sample[0].value, vec![3, 30_000_000]);
        assert_eq!(decoded.sample[1].value, vec![2, 20_000_000]);
        // Both samples share the same root location_id for `shared:20`.
        assert_eq!(decoded.sample[0].location_id[1], decoded.sample[1].location_id[1]);
        // Distinct line numbers in `leaf` produce distinct locations pointing to one function.
        assert_ne!(decoded.sample[0].location_id[0], decoded.sample[1].location_id[0]);
        let loc0 =
            decoded.location.iter().find(|l| l.id == decoded.sample[0].location_id[0]).unwrap();
        let loc1 =
            decoded.location.iter().find(|l| l.id == decoded.sample[1].location_id[0]).unwrap();
        assert_eq!(loc0.line[0].function_id, loc1.line[0].function_id);
        assert_eq!(loc0.line[0].line, 10);
        assert_eq!(loc1.line[0].line, 12);
    }

    #[test]
    fn render_flamegraph_escapes_rust_generics_and_handles_empty_reports() {
        let empty = String::from_utf8(render_flamegraph(&[])).unwrap();
        assert!(empty.contains("<svg "));
        assert!(empty.contains("No samples collected"));
        assert!(empty.ends_with("</svg>\n"));

        let entries = vec![
            SampleEntry {
                frames: vec![
                    frame("Foo<Bar<&'static str>>", "foo.rs", 1),
                    frame("root", "main.rs", 1),
                ],
                thread: "t\"&0".to_owned(),
                count: 4,
            },
            SampleEntry {
                frames: vec![frame("baz", "baz.rs", 1), frame("root", "main.rs", 1)],
                thread: "t\"&0".to_owned(),
                count: 6,
            },
        ];
        let svg = String::from_utf8(render_flamegraph(&entries)).unwrap();
        assert!(svg.contains("(10 samples)"));
        assert!(svg.contains("Foo&lt;Bar&lt;&amp;&apos;static str&gt;&gt; (4 samples, 40.00%)"));
        assert!(svg.contains("t&quot;&amp;0 (10 samples, 100.00%)"));
        assert!(svg.contains("root (10 samples, 100.00%)"));
        assert!(svg.contains("baz (6 samples, 60.00%)"));
        assert!(!svg.contains("Foo<Bar"));
    }
}
