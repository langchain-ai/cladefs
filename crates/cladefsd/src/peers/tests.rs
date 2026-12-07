// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The daemon's peers over gRPC: parts served, refusals, and a peer out of reach. What
//! asking peers saves, and how it falls back, `crate::bucket::peers`' tests show, and two daemons
//! `tests/peers.rs`.

use super::*;
use std::sync::atomic::AtomicUsize;

fn noise(len: u64) -> Vec<u8> {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

fn holding(data: &[u8]) -> (Arc<RoutedBucket>, Location) {
    use bucket_cell::bucket::{Bucket as _, PutMode};
    use bucket_cell::object_bucket::ObjectBucket;
    let bucket =
        Arc::new(ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "").unrouted());
    let cell = layout::test_cell(1);
    let key = layout::flat::segment(cell, 1, 1);
    let extent = storage_device::ExtentId::new(1, 1);
    let contents = layout::Contents {
        extents: vec![(extent, 0, data.len() as u64)],
        ..layout::Contents::default()
    };
    let footer = layout::Chain::new(cell, 1, 0, 0).close(contents);
    let object = layout::Segment { data: data.to_vec(), footer }
        .encode(bucket_cell::testing::encrypting(cell));
    futures::executor::block_on(bucket.put(&key, object.into(), PutMode::Create)).unwrap();
    (bucket, Location { key: key.into(), offset: 0, len: data.len() as u64 })
}

fn gets(bucket: &RoutedBucket) -> u64 {
    use bucket_cell::object_bucket::Request;
    let stats = bucket.stats();
    stats.requests(Request::Get) + stats.requests(Request::GetRange)
}
use bucket_cell::cache::Cache;
use bucket_cell::layout::{self, Location};
use bucket_cell::object_bucket::RoutedBucket;
use std::time::Instant;

const URL: &str = "memory:///peers";

/// A daemon's peer server on the loopback, serving the parts of `bucket`, named [`URL`], kept in a
/// cache in `dir`: its address. Of no region, as a bucket of no number yet is.
fn serving(bucket: &Arc<RoutedBucket>, dir: &std::path::Path) -> String {
    serving_in(bucket, dir, None)
}

/// [`serving`], of `region` and `site` (TASK-633.4).
fn serving_in_site(
    bucket: &Arc<RoutedBucket>,
    dir: &std::path::Path,
    region: Option<Region>,
    site: &str,
) -> String {
    serving_by(Daemon::process().clone(), bucket, dir, region, site)
}

/// [`serving_in_site`], by `daemon`'s peer server.
fn serving_by(
    daemon: Arc<Daemon>,
    bucket: &Arc<RoutedBucket>,
    dir: &std::path::Path,
    region: Option<Region>,
    site: &str,
) -> String {
    let cache = Arc::new(Cache::open(dir, u64::MAX).unwrap());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let serving = cladefs_core::bucket::serving_peers(bucket.clone(), cache).unwrap();
    let server = Server { daemon, bucket: URL.to_owned(), region, site: site.to_owned(), serving };
    // On a runtime of its own, as the daemon serves its peers (`super::super::run::service`).
    let serving = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    std::thread::spawn(move || serving.block_on(serve(listener, server, None)));
    address
}

/// [`serving`], of `region` (TASK-633.4).
fn serving_in(bucket: &Arc<RoutedBucket>, dir: &std::path::Path, region: Option<Region>) -> String {
    serving_in_site(bucket, dir, region, "")
}

/// Asks the peer at `address`, as the host whose bucket is at `url`, of no region, for `asked`.
fn ask(address: &str, url: &str, asked: Asked) -> Result<Option<Vec<u8>>, Refusal> {
    ask_as(address, (url, None), asked)
}

/// [`ask`], as a host of `region` and `site`.
fn ask_as_site(
    address: &str,
    (url, region, site): (&str, Option<Region>, &str),
    asked: Asked,
) -> Result<Option<Vec<u8>>, Refusal> {
    let runtime = cladefs_core::bucket::bucket_runtime().unwrap();
    runtime.block_on(link(Daemon::process(), address, (url, region, site)).get(asked))
}

/// [`ask`], as a host of `region` (TASK-633.4).
fn ask_as(
    address: &str,
    (url, region): (&str, Option<Region>),
    asked: Asked,
) -> Result<Option<Vec<u8>>, Refusal> {
    ask_as_site(address, (url, region, ""), asked)
}

/// Part `part` of the object at `location`'s key in `bucket`, asked for by its key and number, and
/// its stored bytes.
fn asked(bucket: &RoutedBucket, location: &Location, part: u64) -> (Asked, Vec<u8>) {
    let object = cladefs_core::bucket::bucket_runtime().unwrap().block_on(async {
        use bucket_cell::bucket::Bucket as _;
        bucket.get(&location.key).await.unwrap().bytes
    });
    let parts = extent_frame::Parts::of(&object, &extent_frame::NoKeys).unwrap();
    let stored = parts.part(part).unwrap().stored;
    let bytes = object[stored.range().start as usize..stored.range().end as usize].to_vec();
    (Asked { key: location.key.to_string(), part, ahead: false }, bytes)
}

/// A part is served as stored, fetched from the bucket once, its object's tail and itself, and
/// then from the host's memory.
#[test]
fn peers_are_served_parts_over_grpc() {
    let (bucket, location) = holding(&noise(3 * layout::PART));
    let dir = tempfile::tempdir().unwrap();
    let address = serving(&bucket, dir.path());
    let (asked, bytes) = asked(&bucket, &location, 1);
    let before = gets(&bucket);
    assert_eq!(ask(&address, URL, asked.clone()), Ok(Some(bytes.clone())));
    assert_eq!(gets(&bucket) - before, 2, "its tail and the part");
    assert_eq!(ask(&address, URL, asked), Ok(Some(bytes)));
    assert_eq!(gets(&bucket) - before, 2, "fetched again");
    assert_eq!(Daemon::process().peers_served.parts.load(Ordering::Relaxed), 2);
}

/// A part the object holds not, past its end, isn't there to give: NOT_FOUND, no failure.
#[test]
fn parts_the_object_holds_not_are_not_found() {
    let (bucket, location) = holding(&noise(2 * layout::PART));
    let dir = tempfile::tempdir().unwrap();
    let address = serving(&bucket, dir.path());
    let past = Asked { key: location.key.to_string(), part: 5, ahead: false };
    assert_eq!(ask(&address, URL, past), Ok(None));
    assert_eq!(Daemon::process().peers_served.missing.load(Ordering::Relaxed), 1);
}

/// Peers asking for what is not served, or of another bucket, are refused: failures, which put
/// the peer down for the asker.
#[test]
fn peers_asking_wrongly_are_refused() {
    let (bucket, location) = holding(&noise(layout::PART));
    let dir = tempfile::tempdir().unwrap();
    let address = serving(&bucket, dir.path());
    let (asked, _) = asked(&bucket, &location, 0);
    let refused = |url: &str, asked: Asked| ask(&address, url, asked).unwrap_err();

    let head = layout::head(layout::test_cell(1));
    let not_served = Asked { key: head.clone(), ..asked.clone() };
    let invalid = format!("InvalidArgument: {head}: no parts served");
    assert_eq!(refused(URL, not_served), Refusal::Failed(invalid));
    let other = "memory:///other";
    // Neither bucket's URL said (board 8437).
    let foreign = "asked of a bucket not this host's".to_owned();
    assert_eq!(refused(other, asked), Refusal::Foreign(foreign));
}

/// TASK-633.4: a host of one region serves hosts of its region, and refuses those of another, or of
/// another system of buckets, as foreign, whatever their buckets' URLs.
#[test]
fn peers_of_another_region_are_refused_as_foreign() {
    let (bucket, location) = holding(&noise(layout::PART));
    let dir = tempfile::tempdir().unwrap();
    let east = Region { home: 2, root: 7 };
    let address = serving_in(&bucket, dir.path(), Some(east));
    let (asked, bytes) = asked(&bucket, &location, 0);
    assert_eq!(ask_as(&address, (URL, Some(east)), asked.clone()), Ok(Some(bytes)));
    let west = Region { home: 3, root: 7 };
    let refused = ask_as(&address, (URL, Some(west)), asked.clone());
    assert!(matches!(refused, Err(Refusal::Foreign(_))), "{refused:?}");
    let elsewhere = Region { home: 2, root: 8 };
    let refused = ask_as(&address, (URL, Some(elsewhere)), asked);
    assert!(matches!(refused, Err(Refusal::Foreign(_))), "{refused:?}");
}

/// A `GetPart` whose home is past a u16, what no region's home can be, is refused as meaningless
/// (board 14354), whatever its root and bucket's URL: never taken for no region's, which the URL
/// alone would admit, as it was for homes of this region's root that wrap to this region's home.
/// Homes at a u16's edge are a region's like any other.
#[test]
fn homes_past_a_u16_are_refused() {
    let (bucket, location) = holding(&noise(layout::PART));
    let dir = tempfile::tempdir().unwrap();
    let east = Region { home: 2, root: 7 };
    let address = serving_in(&bucket, dir.path(), Some(east));
    let (asked, _) = asked(&bucket, &location, 0);
    let runtime = cladefs_core::bucket::bucket_runtime().unwrap();
    let answer = |home: u32, root: u64| {
        let channel = channel_on_with_prune(Daemon::process(), &address, false).unwrap();
        let mut client = client(&channel);
        let Asked { key, part, ahead } = asked.clone();
        let request = GetPartRequest {
            bucket: URL.to_owned(),
            key,
            part,
            home,
            root,
            ahead,
            site: String::new(),
        };
        runtime.block_on(client.get_part(request)).map(drop).map_err(|status| status.code())
    };
    let past = u32::from(u16::MAX) + 1;
    let answers = [
        answer(2, 7),
        answer(u32::from(u16::MAX), 7),
        answer(past, 7),
        answer(past + 2, 7),
        answer(u32::MAX, 7),
        answer(past, 0),
    ];
    assert_eq!(
        answers,
        [
            Ok(()),
            Err(Code::FailedPrecondition),
            Err(Code::InvalidArgument),
            Err(Code::InvalidArgument),
            Err(Code::InvalidArgument),
            Err(Code::InvalidArgument),
        ]
    );
}

/// A peer out of reach fails within the time to connect, not the request's deadline.
#[test]
fn a_peer_out_of_reach_fails_fast() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    drop(listener);
    let (bucket, location) = holding(&noise(layout::PART));
    let (asked, _) = asked(&bucket, &location, 0);
    let began = Instant::now();
    let Err(Refusal::Failed(failed)) = ask(&address, URL, asked) else { panic!("not failed") };
    assert!(failed.starts_with("Unavailable: "), "{failed}");
    assert!(began.elapsed() < CONNECT * 2, "took {:?}", began.elapsed());
}

/// Peers are named `HOST:PORT`, nothing more.
#[test]
fn peers_are_named_host_and_port() {
    for address in ["10.0.0.1:7070", "host-a.internal:7070", "[::1]:7070"] {
        assert_eq!(check_address(address), Ok(()), "{address}");
    }
    for address in ["10.0.0.1", "http://10.0.0.1:7070", "10.0.0.1:7070/x", "", ":7070"] {
        assert!(check_address(address).is_err(), "{address:?} taken");
    }
}

/// cladefs: `work`, failing the test if it takes more than 30 s.
async fn within(work: impl std::future::Future<Output = ()>) {
    tokio::time::timeout(Duration::from_secs(30), work).await.expect("a peer call hung");
}

/// cladefs: a peer served as [`counted_peer`] serves it, and its accepted-connection count.
struct Served {
    address: String,
    /// The connections it accepted.
    accepted: Arc<AtomicUsize>,
}

/// cladefs: a daemon's peer server on the loopback, of the bucket [`URL`], counting accepted
/// connections (board 8575).
fn counted_peer(dir: &std::path::Path, bucket: Arc<RoutedBucket>) -> Served {
    use futures::StreamExt as _;
    let cache = Arc::new(Cache::open(&dir.join("cache"), u64::MAX).unwrap());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let serving = cladefs_core::bucket::serving_peers(bucket, cache).unwrap();
    let server = Server {
        daemon: Daemon::process().clone(),
        bucket: URL.to_owned(),
        region: None,
        site: String::new(),
        serving,
    };
    let accepted = Arc::<AtomicUsize>::default();
    let accepting = accepted.clone();
    // On a runtime of its own, as the daemon serves its peers (`super::super::run::service`), as
    // `serve` serves them, each connection it accepts counted.
    let serving = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    std::thread::spawn(move || {
        serving.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            let incoming = tonic::transport::server::TcpIncoming::from(listener)
                .with_nodelay(Some(true))
                .inspect(move |_| {
                    accepting.fetch_add(1, Ordering::Relaxed);
                });
            serve_on(admitting(incoming, Arc::default()), server).await
        })
    });
    Served { address, accepted }
}

/// Doc-28 (board 10054): rolling-upgrade format compatibility for `MigratePrepare`: receiver reads
/// sender's write versions.
#[test]
fn formats_within_supported_range_are_accepted_and_outside_refused() {
    let build_a_member = SupportedFormats {
        cell_directory: formats::Format { name: "cell directory", oldest: 18, current: 18 },
        cell_records: formats::Format { name: "cell records", oldest: 1, current: 1 },
        extent_frame: formats::Format { name: "extent frame", oldest: 3, current: 3 },
        bucket_layout: formats::Format { name: "bucket layout", oldest: 31, current: 31 },
    };
    let build_b_member = SupportedFormats {
        cell_directory: formats::Format { name: "cell directory", oldest: 18, current: 19 },
        cell_records: formats::Format { name: "cell records", oldest: 1, current: 2 },
        extent_frame: formats::Format { name: "extent frame", oldest: 3, current: 4 },
        bucket_layout: formats::Format { name: "bucket layout", oldest: 31, current: 32 },
    };
    let build_a = proto::Formats {
        cell_directory: 18,
        cell_records: 1,
        extent_frame: 3,
        bucket_layout: 31,
        cell_directory_oldest: 18,
        cell_records_oldest: 1,
        extent_frame_oldest: 3,
        bucket_layout_oldest: 31,
    };
    let build_b = proto::Formats {
        cell_directory: 19,
        cell_records: 2,
        extent_frame: 4,
        bucket_layout: 32,
        cell_directory_oldest: 18,
        cell_records_oldest: 1,
        extent_frame_oldest: 3,
        bucket_layout_oldest: 31,
    };

    // Build A -> Build B: accepted for Migration.
    build_b_member.check_migration(0x7, Some(build_a)).unwrap();

    // Build B -> Build A: refused for Migration.
    assert_eq!(
        build_a_member.check_migration(0x7, Some(build_b)).unwrap_err().code(),
        Code::FailedPrecondition
    );

    // Same-build B <-> B: accepted.
    build_b_member.check_migration(0x7, Some(build_b)).unwrap();

    for bad in [
        proto::Formats { cell_directory: 17, ..build_a },
        proto::Formats { cell_directory: 20, ..build_b },
        proto::Formats { cell_records: 0, ..build_a },
        proto::Formats { cell_records: 3, ..build_b },
        proto::Formats { extent_frame: 2, ..build_a },
        proto::Formats { extent_frame: 5, ..build_b },
        proto::Formats { bucket_layout: 33, ..build_b },
    ] {
        assert_eq!(
            build_b_member.check_migration(0x7, Some(bad)).unwrap_err().code(),
            Code::FailedPrecondition
        );
    }
}

/// board 8573: an accept that fails as the host may get over (EMFILE, as with every descriptor
/// open) is tried again after `ACCEPT_AGAIN`, not at once, over and over, and the connections
/// after it served; one gone before it was accepted is passed over at once; one of the listener's
/// own (EBADF) ends them, noted, as the daemon then stops saying why.
#[tokio::test]
async fn accepts_failing_are_tried_again_after_a_pause() {
    use futures::StreamExt as _;
    use std::io::{Error, ErrorKind};
    let failing = |errno| Err::<u32, _>(Error::from_raw_os_error(errno));
    let failed = Arc::new(std::sync::OnceLock::new());
    let start = tokio::time::Instant::now();
    let incoming = futures::stream::iter([failing(libc::EMFILE), failing(libc::ENFILE), Ok(1)]);
    let mut accepted = Box::pin(crate::run::accepting("a peer's", incoming, failed.clone()));
    assert_eq!(accepted.next().await.unwrap().unwrap(), 1);
    let waited = start.elapsed();
    assert!(waited >= 2 * crate::server::ACCEPT_AGAIN, "{waited:?}");

    let start = tokio::time::Instant::now();
    let aborted = Err(Error::from(ErrorKind::ConnectionAborted));
    let incoming = futures::stream::iter([aborted, Ok(2), failing(libc::EBADF), Ok(3)]);
    let mut accepted = Box::pin(crate::run::accepting("a peer's", incoming, failed.clone()));
    assert_eq!(accepted.next().await.unwrap().unwrap(), 2);
    let waited = start.elapsed();
    assert!(waited < crate::server::ACCEPT_AGAIN, "{waited:?}");
    assert!(accepted.next().await.is_none());
    assert_eq!(failed.get().unwrap().raw_os_error(), Some(libc::EBADF));
}

/// board 8573: the peer service goes on serving after an accept failed as the host may get over,
/// and ends, saying why, once accepting fails for good, so that the daemon stops saying so (it
/// passed every failure over, at once, again and again, a dead listener's included).
#[test]
fn peers_are_served_after_accepts_fail() {
    use futures::StreamExt as _;
    let (bucket, location) = holding(&noise(layout::PART));
    let (part_asked, expected_bytes) = asked(&bucket, &location, 0);
    let serve_with = |first: std::io::Error| {
        let dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(Cache::open(&dir.path().join("cache"), u64::MAX).unwrap());
        let serving = cladefs_core::bucket::serving_peers(bucket.clone(), cache).unwrap();
        let server = Server {
            daemon: Daemon::process().clone(),
            bucket: URL.to_owned(),
            region: None,
            site: String::new(),
            serving,
        };
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let served = std::thread::spawn(move || {
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let incoming = futures::stream::iter([Err(first)])
                    .chain(tonic::transport::server::TcpIncoming::from(listener));
                let served = serve_on(admitting(Box::pin(incoming), Arc::default()), server).await;
                drop(dir);
                served
            })
        });
        (address, served)
    };
    let (address, _served) = serve_with(std::io::Error::from_raw_os_error(libc::EMFILE));
    assert_eq!(ask(&address, URL, part_asked), Ok(Some(expected_bytes)));
    let (_, served) = serve_with(std::io::Error::from_raw_os_error(libc::EBADF));
    let ended = served.join().unwrap().unwrap_err();
    assert_eq!(ended.raw_os_error(), Some(libc::EBADF), "{ended}");
}

/// cladefs: the tests' peer credentials, known to all, never a host's (`tests/peer-tls`): the
/// hosts' CA's, and another's.
fn fixtures(other: bool) -> std::path::PathBuf {
    // cladefs: the fixtures stayed in crates/cladefs as crates/cladefs split (board 13065).
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../cladefs/tests/peer-tls");
    if other { dir.join("other") } else { dir }
}

/// cladefs: a client of the peer at `address`: in the clear without `tls`.
fn client_of(address: &str, tls: Option<tonic::transport::ClientTlsConfig>) -> PeerClient<Channel> {
    let endpoint = match tls {
        None => Endpoint::from_shared(format!("http://{address}")).unwrap(),
        Some(tls) => {
            let endpoint = Endpoint::from_shared(format!("https://{address}")).unwrap();
            endpoint.tls_config(tls).unwrap()
        }
    };
    PeerClient::new(endpoint.connect_timeout(CONNECT).timeout(DEADLINE).connect_lazy())
}

/// cladefs: every call of the peer service asked by `client`, by its name, each's answer.
async fn every_call(client: &mut PeerClient<Channel>) -> Vec<(&'static str, Result<(), Status>)> {
    vec![
        ("GetPart", client.get_part(GetPartRequest::default()).await.map(drop)),
        (
            "MigratePrepare",
            client.migrate_prepare(proto::MigratePrepareRequest::default()).await.map(drop),
        ),
        (
            "MigrateFile",
            client
                .migrate_file(futures::stream::iter([proto::MigrateFileRequest::default()]))
                .await
                .map(drop),
        ),
        (
            "MigrateHandOver",
            client.migrate_hand_over(proto::MigrateHandOverRequest::default()).await.map(drop),
        ),
        (
            "MigrateAbort",
            client.migrate_abort(proto::MigrateAbortRequest::default()).await.map(drop),
        ),
        (
            "MigrateRenew",
            client.migrate_renew(proto::MigrateRenewRequest::default()).await.map(drop),
        ),
        (
            "MigrateRelease",
            client.migrate_release(proto::MigrateReleaseRequest::default()).await.map(drop),
        ),
    ]
}

/// board 8437: the peer service and its clients authenticate each other by mutual TLS before any
/// call is served: a client in the clear, one of no certificate, and one whose certificate another
/// CA signed are refused every call; and a client refuses a service whose certificate another CA
/// signed. A host's credentials are served.
#[test]
fn peers_unauthenticated_are_refused_every_call() {
    use tonic::transport::{Certificate, ClientTlsConfig, Identity};
    let (bucket, location) = holding(&noise(layout::PART));
    let (part_asked, expected_bytes) = asked(&bucket, &location, 0);
    let dir = tempfile::tempdir().unwrap();
    let served = counted_peer(dir.path(), bucket);
    let read = |dir: std::path::PathBuf, name: &str| std::fs::read(dir.join(name)).unwrap();
    let ca = |other| Certificate::from_pem(read(fixtures(other), "ca.crt"));
    let identity = |other| {
        Identity::from_pem(read(fixtures(other), "peer.crt"), read(fixtures(other), "peer.key"))
    };
    let tls = || ClientTlsConfig::new().domain_name(PEER_NAME);
    let clients = [
        ("in the clear", None),
        ("of no certificate", Some(tls().ca_certificate(ca(false)))),
        ("of another CA", Some(tls().ca_certificate(ca(false)).identity(identity(true)))),
        ("trusting another CA", Some(tls().ca_certificate(ca(true)).identity(identity(true)))),
    ];
    let runtime = cladefs_core::bucket::bucket_runtime().unwrap();
    let _entered = runtime.enter();
    // Every call's answer, by its client, as its transport ends it: a client in the clear speaks
    // HTTP/2 to a TLS service, one the service refuses at its handshake's end finds its
    // connection closed as it sends (Unknown, or Cancelled as the race goes), and one refusing the
    // service fails its handshake (Unavailable). None is the service's own answer to the call,
    // which would be FAILED_PRECONDITION, INVALID_ARGUMENT or NOT_FOUND here.
    let transport = [Code::Unknown, Code::Cancelled, Code::Unavailable];
    let (mut answered, mut expected) = (Vec::new(), Vec::new());
    for (whose, config) in clients {
        let mut client = client_of(&served.address, config);
        let answers = runtime.block_on(within_answers(every_call(&mut client)));
        for (call, answer) in answers {
            let code = answer.map_err(|status| status.code()).err();
            answered.push((whose, call, code.filter(|code| transport.contains(code)).is_some()));
            expected.push((whose, call, true));
        }
    }
    assert_eq!(answered, expected, "true: refused by its transport");
    let parts = &Daemon::process().peers_served;
    assert_eq!(parts.parts.load(Ordering::Relaxed) + parts.missing.load(Ordering::Relaxed), 0);
    assert_eq!(ask(&served.address, URL, part_asked), Ok(Some(expected_bytes)));
}

/// `[peers].insecure_disable_mtls`: a daemon so set, holding no credentials, serves its peers in
/// the clear and asks them in the clear; a host of mTLS and it can't speak, either way round.
#[test]
fn peers_without_mtls_serve_and_ask_in_the_clear() {
    let (bucket, location) = holding(&noise(layout::PART));
    let (part_asked, expected_bytes) = asked(&bucket, &location, 0);
    let runtime = cladefs_core::bucket::bucket_runtime().unwrap();
    let plaintext = Daemon::new();
    plaintext.peer_insecure_disable_mtls.set(true).unwrap();
    let _ = plaintext.peer_channels.set(Channels::new(runtime.clone()));
    assert!(matches!(security_on(&plaintext), Ok(Security::Plaintext)));
    let (plain_dir, mtls_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let plain_address = serving_by(plaintext.clone(), &bucket, plain_dir.path(), None, "");
    let mtls_address = serving(&bucket, mtls_dir.path());
    let _entered = runtime.enter();
    let ask_by = |daemon: &Daemon, address: &str| {
        runtime.block_on(link(daemon, address, (URL, None, "")).get(part_asked.clone()))
    };

    // In the clear, both sides.
    assert_eq!(ask_by(&plaintext, &plain_address), Ok(Some(expected_bytes.clone())));
    // A client in the clear, as any on the network may be, is answered by the service itself:
    // GetPart's refusal of a bucket not its own, not its transport's.
    let mut client = client_of(&plain_address, None);
    let answered = runtime.block_on(within_answers(client.get_part(GetPartRequest::default())));
    let code = answered.map(drop).map_err(|status| status.code());
    assert_eq!(code, Err(Code::FailedPrecondition));
    // An mTLS host asking it, and it asking an mTLS host, fail at their transports.
    for (daemon, address) in [(Daemon::process(), &plain_address), (&plaintext, &mtls_address)] {
        let answer = ask_by(daemon, address);
        assert!(matches!(answer, Err(Refusal::Failed(_))), "{address}: {answer:?}");
    }
}

/// cladefs: `answers`, failing the test if they take more than 30 s.
async fn within_answers<T>(answers: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(30), answers).await.expect("a call hung")
}

/// board 8437: each call's message past what it needs is refused before it is decoded whole
/// (OUT_OF_RANGE), its own limit, not the service's one of 64 MiB; one within its call's limit is
/// taken.
#[test]
fn messages_past_what_their_calls_need_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let served = counted_peer(dir.path(), holding(&noise(1)).0);
    let runtime = cladefs_core::bucket::bucket_runtime().unwrap();
    let (mut client, _channel) = super::client_on(Daemon::process(), &served.address).unwrap();
    runtime.block_on(within(async move {
        let refused = client
            .get_part(GetPartRequest {
                bucket: URL.to_owned(),
                key: "x".repeat(SMALL_MOST),
                part: 0,
                ..GetPartRequest::default()
            })
            .await
            .unwrap_err();
        assert_eq!(refused.code(), Code::OutOfRange, "{refused:?}");
        // Within SMALL_MOST: decoded and refused by the handler as not a served part key.
        let decoded = client
            .get_part(GetPartRequest {
                bucket: URL.to_owned(),
                key: "not-a-segment".to_owned(),
                part: 0,
                ..GetPartRequest::default()
            })
            .await
            .unwrap_err();
        assert_eq!(decoded.code(), Code::InvalidArgument, "{decoded:?}");
    }));
}

/// board 8437: the peer service holds at most `PEER_CONNECTIONS_MOST` connections of a peer's
/// address: the next is closed at once, those held kept.
#[test]
fn peers_connections_past_their_most_are_closed() {
    use std::io::Read as _;
    let dir = tempfile::tempdir().unwrap();
    let served = counted_peer(dir.path(), holding(&noise(1)).0);
    let held: Vec<std::net::TcpStream> = (0..PEER_CONNECTIONS_MOST)
        .map(|_| std::net::TcpStream::connect(&served.address).unwrap())
        .collect();
    let mut past = std::net::TcpStream::connect(&served.address).unwrap();
    past.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut byte = [0; 1];
    assert_eq!(past.read(&mut byte).unwrap(), 0, "the connection past the most kept");
    let mut first = &held[0];
    first.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
    let kept = first.read(&mut byte).unwrap_err();
    assert_eq!(kept.kind(), std::io::ErrorKind::WouldBlock, "{kept}");
}

/// cladefs: the value of the series `series`, as the daemon's metrics render it now.
fn metric(series: &str) -> Option<u64> {
    let metrics = crate::metrics::render();
    let line = metrics.lines().find_map(|line| line.strip_prefix(series)?.strip_prefix(' '));
    line.map(|value| value.parse().unwrap())
}

/// board 8569, board 8565: a call a host makes of a peer within a span sends its trace's context
/// (W3C's `traceparent`), and the peer's span of the call is a child of the caller's, on its
/// trace: a span of each side, the client's a child of the span it was made in. Each side counts
/// it in its gRPC metrics, by method, a failure as failed. Before, no call carried context, every
/// span the peer made beginning a trace of its own, and no call was counted.
#[test]
fn peer_calls_carry_their_trace_and_are_counted_on_both_sides() {
    use opentelemetry::trace::{SpanKind, TraceContextExt as _};
    use opentelemetry_sdk::trace::{InMemorySpanExporter, Sampler, SimpleSpanProcessor};
    let (bucket, location) = holding(&noise(layout::PART));
    let (part_asked, expected_bytes) = asked(&bucket, &location, 0);
    let dir = tempfile::tempdir().unwrap();
    let address = serving(&bucket, dir.path());
    // Once the peer serves, its bucket made: the in-memory exporter exports as each span ends,
    // which the bucket's making, on futures' executor, may not.
    let exporter = InMemorySpanExporter::default();
    let processor = SimpleSpanProcessor::new(exporter.clone());
    crate::otel::install(Sampler::AlwaysOn, processor);
    let runtime = cladefs_core::bucket::bucket_runtime().unwrap();
    let (mut client, _channel) = super::client_on(Daemon::process(), &address).unwrap();
    let asking_within = bucket_cell::trace::Span::start("a peer's work");
    let caller = asking_within.context().unwrap().span().span_context().clone();
    let ok_req = GetPartRequest {
        bucket: URL.to_owned(),
        key: part_asked.key,
        part: part_asked.part,
        ..GetPartRequest::default()
    };
    let got = runtime.block_on(asking_within.around(client.get_part(ok_req))).unwrap().into_inner();
    assert_eq!(got.bytes, expected_bytes);
    let bad_req = proto::MigratePrepareRequest::default();
    runtime.block_on(asking_within.around(client.migrate_prepare(bad_req))).unwrap_err();
    drop(asking_within);

    let name = "cladefs.peer.v1.Peer/GetPart";
    let deadline = Instant::now() + Duration::from_secs(30);
    let spans = loop {
        let spans = exporter.get_finished_spans().unwrap();
        if spans.iter().filter(|span| span.name == name).count() == 2 {
            break spans;
        }
        assert!(
            Instant::now() < deadline,
            "{:?}",
            spans.iter().map(|span| &span.name).collect::<Vec<_>>()
        );
        std::thread::yield_now();
    };
    let of = |kind: SpanKind| {
        spans.iter().find(|span| span.name == name && span.span_kind == kind).unwrap()
    };
    let (made, served) = (of(SpanKind::Client), of(SpanKind::Server));
    assert_eq!(made.span_context.trace_id(), caller.trace_id());
    assert_eq!(made.parent_span_id, caller.span_id());
    assert_eq!(
        served.span_context.trace_id(),
        caller.trace_id(),
        "the peer's span on the caller's trace"
    );
    assert_eq!(served.parent_span_id, made.span_context.span_id());
    assert!(served.parent_span_is_remote);

    let labels = |method: &str| format!("{{service=\"cladefs.peer.v1.Peer\",method=\"{method}\"}}");
    for side in ["server", "client"] {
        let counted = |family: &str, method: &str| {
            metric(&format!("cladefsd_grpc_{side}_{family}{}", labels(method)))
        };
        let deadline = Instant::now() + Duration::from_secs(30);
        while counted("calls_total", "MigratePrepare") != Some(1) {
            assert!(
                Instant::now() < deadline,
                "{side}: {:?}",
                counted("calls_total", "MigratePrepare")
            );
            std::thread::yield_now();
        }
        assert_eq!(counted("calls_total", "GetPart"), Some(1), "{side}");
        assert_eq!(counted("errors_total", "GetPart"), Some(0), "{side}");
        assert_eq!(counted("errors_total", "MigratePrepare"), Some(1), "{side}");
        assert_eq!(counted("calls_total", "MigrateAbort"), Some(0), "{side}: there from the start");
        assert_eq!(counted("calls_total", "unknown"), Some(0), "{side}");
    }
}

/// hotbed review 80, board 8569: what serving a peer's call hands to the bucket runtime goes on the
/// call's trace: a part fetched cold for a peer, its bucket requests' spans on the trace of the
/// asker's span, as the served call's span is. Before, the fetch was spawned with no context, its
/// spans each a trace of its own.
#[test]
fn a_parts_bucket_requests_for_a_peer_are_on_its_trace() {
    use opentelemetry::trace::{SpanKind, TraceContextExt as _};
    use opentelemetry_sdk::trace::{InMemorySpanExporter, Sampler, SimpleSpanProcessor};
    let (bucket, location) = holding(&noise(3 * layout::PART));
    let dir = tempfile::tempdir().unwrap();
    let address = serving(&bucket, dir.path());
    let (asked, bytes) = asked(&bucket, &location, 1);
    // Once the bucket is made, on futures' executor, where the in-memory exporter may not export.
    let exporter = InMemorySpanExporter::default();
    let processor = SimpleSpanProcessor::new(exporter.clone());
    crate::otel::install(Sampler::AlwaysOn, processor);
    let asking = bucket_cell::trace::Span::start("a fetcher's read");
    let trace = asking.context().unwrap().span().span_context().trace_id();
    let runtime = cladefs_core::bucket::bucket_runtime().unwrap();
    let link = link(Daemon::process(), &address, (URL, None, ""));
    assert_eq!(runtime.block_on(asking.around(link.get(asked))), Ok(Some(bytes)));
    drop(asking);
    let deadline = Instant::now() + Duration::from_secs(30);
    let served = loop {
        let spans = exporter.get_finished_spans().unwrap();
        let served = spans.iter().find(|span| {
            span.name == "cladefs.peer.v1.Peer/GetPart" && span.span_kind == SpanKind::Server
        });
        if let Some(served) = served {
            break (served.clone(), spans);
        }
        assert!(Instant::now() < deadline, "no span of the served call");
        std::thread::yield_now();
    };
    let (served, spans) = served;
    assert_eq!(served.span_context.trace_id(), trace);
    let fetched: Vec<_> = spans.iter().filter(|span| span.name.starts_with("bucket.get")).collect();
    assert_eq!(fetched.len(), 2, "its tail and the part: {spans:?}");
    for span in fetched {
        assert_eq!(span.span_context.trace_id(), trace, "{} on a trace of its own", span.name);
    }
}

/// board 11659, board 11713: more than `PEER_CONNECTIONS_MOST` (16) concurrent migration/peer
/// clients, plus `GetPart` links, all multiplex over one pooled HTTP/2 connection per peer on
/// `Daemon::peer_channels` instead of exhausting the peer connection limit.
#[test]
fn concurrent_peer_and_migration_clients_exceeding_connection_limit_share_one_connection() {
    let dir = tempfile::tempdir().unwrap();
    let (bucket, location) = holding(&noise(3 * layout::PART));
    let served = counted_peer(dir.path(), bucket.clone());
    let (part_asked, expected_bytes) = asked(&bucket, &location, 1);
    let runtime = cladefs_core::bucket::bucket_runtime().unwrap();
    let daemon = Daemon::new();
    let count = PEER_CONNECTIONS_MOST + 8;
    let clients: Vec<_> =
        (0..count).map(|_| super::client_on(&daemon, &served.address).unwrap()).collect();
    let part_link = link(&daemon, &served.address, (URL, None, ""));
    runtime.block_on(within(async {
        let mut handles = Vec::with_capacity(count);
        for (mut client, _channel) in clients {
            let key = part_asked.key.clone();
            let part = part_asked.part;
            handles.push(tokio::spawn(async move {
                client
                    .get_part(GetPartRequest {
                        bucket: URL.to_owned(),
                        key,
                        part,
                        ..GetPartRequest::default()
                    })
                    .await
                    .unwrap()
                    .into_inner()
                    .bytes
            }));
        }
        assert_eq!(part_link.get(part_asked).await, Ok(Some(expected_bytes.clone())));
        for handle in handles {
            assert_eq!(handle.await.unwrap(), expected_bytes);
        }
    }));
    assert_eq!(
        served.accepted.load(Ordering::Relaxed),
        1,
        "GetPart and {count} concurrent migration/peer clients should share one HTTP/2 connection"
    );
}

/// Hotbed review 140 finding 520: a racing `SetPeers` RPC completing after the events poller has
/// already installed a newer generation must not overwrite the daemon's peer list with the stale
/// generation.
#[test]
fn set_generation_ignores_stale_peer_list() {
    struct NoopLink;
    impl Link for NoopLink {
        fn get(&self, _asked: Asked) -> BoxFuture<'static, Result<Option<Vec<u8>>, Refusal>> {
            Box::pin(std::future::ready(Ok(None)))
        }
    }

    let daemon = Daemon::new();
    let bucket =
        Arc::new(RoutedBucket::unrouted(Arc::new(bucket_cell::object_bucket::ObjectBucket::new(
            Arc::new(object_store::memory::InMemory::new()),
            "peers-gen-test",
        ))));
    let peers = cladefs_core::bucket::peers::Peers::new("127.0.0.1:9000", |_| Arc::new(NoopLink));
    cladefs_core::bucket::ask_peers_on(&daemon.host, bucket, peers.clone()).unwrap();

    assert_eq!(
        super::set_generation_on(&daemon, 1, 2, vec!["127.0.0.1:9002".into()]),
        Ok(super::ApplyGeneration::Applied),
        "generation 2 should apply"
    );
    assert_eq!(
        super::set_generation_on(&daemon, 1, 1, vec!["127.0.0.1:9001".into()]),
        Ok(super::ApplyGeneration::Stale),
        "stale generation 1 must be ignored"
    );
    assert_eq!(peers.addresses(), vec!["127.0.0.1:9000".to_owned(), "127.0.0.1:9002".to_owned()]);
    assert_eq!(
        super::set_generation_on(&daemon, 1, 3, vec!["127.0.0.1:9003".into()]),
        Ok(super::ApplyGeneration::Applied),
        "newer generation 3 should apply"
    );
    assert_eq!(peers.addresses(), vec!["127.0.0.1:9000".to_owned(), "127.0.0.1:9003".to_owned()]);
}

/// In-memory `ObjectStore` wrapper that can hold reads until released, tracking active waiters
/// with a drop guard so cancellation is observable immediately (review 460 #2920, #2922, #2923).
#[derive(Debug)]
struct GatedStore {
    memory: object_store::memory::InMemory,
    held: tokio::sync::watch::Sender<bool>,
    waiting: Arc<AtomicUsize>,
}

impl std::fmt::Display for GatedStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GatedStore")
    }
}

impl GatedStore {
    fn new() -> Self {
        let (held, _) = tokio::sync::watch::channel(false);
        Self {
            memory: object_store::memory::InMemory::new(),
            held,
            waiting: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn hold(&self, held: bool) {
        self.held.send_replace(held);
    }

    fn waiting(&self) -> usize {
        self.waiting.load(Ordering::Acquire)
    }
}

#[async_trait::async_trait]
impl object_store::ObjectStore for GatedStore {
    async fn put_opts(
        &self,
        location: &object_store::path::Path,
        payload: object_store::PutPayload,
        opts: object_store::PutOptions,
    ) -> object_store::Result<object_store::PutResult> {
        self.memory.put_opts(location, payload, opts).await
    }

    async fn put_multipart_opts(
        &self,
        location: &object_store::path::Path,
        opts: object_store::PutMultipartOptions,
    ) -> object_store::Result<Box<dyn object_store::MultipartUpload>> {
        self.memory.put_multipart_opts(location, opts).await
    }

    async fn get_opts(
        &self,
        location: &object_store::path::Path,
        options: object_store::GetOptions,
    ) -> object_store::Result<object_store::GetResult> {
        struct WaitGuard(Arc<AtomicUsize>);
        impl Drop for WaitGuard {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::AcqRel);
            }
        }
        if *self.held.borrow() {
            let mut held = self.held.subscribe();
            self.waiting.fetch_add(1, Ordering::AcqRel);
            let _guard = WaitGuard(Arc::clone(&self.waiting));
            let _ = held.wait_for(|held| !*held).await;
        }
        self.memory.get_opts(location, options).await
    }

    fn delete_stream(
        &self,
        locations: futures::stream::BoxStream<
            'static,
            object_store::Result<object_store::path::Path>,
        >,
    ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::path::Path>> {
        self.memory.delete_stream(locations)
    }

    fn list(
        &self,
        prefix: Option<&object_store::path::Path>,
    ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::ObjectMeta>> {
        self.memory.list(prefix)
    }

    async fn list_with_delimiter(
        &self,
        prefix: Option<&object_store::path::Path>,
    ) -> object_store::Result<object_store::ListResult> {
        self.memory.list_with_delimiter(prefix).await
    }

    async fn copy_opts(
        &self,
        from: &object_store::path::Path,
        to: &object_store::path::Path,
        options: object_store::CopyOptions,
    ) -> object_store::Result<()> {
        self.memory.copy_opts(from, to, options).await
    }
}

fn holding_gated(data: &[u8]) -> (Arc<GatedStore>, Arc<RoutedBucket>, Location) {
    use bucket_cell::bucket::{Bucket as _, PutMode};
    use bucket_cell::object_bucket::ObjectBucket;
    let store = Arc::new(GatedStore::new());
    let bucket = Arc::new(ObjectBucket::new(store.clone(), "").unrouted());
    let cell = layout::test_cell(1);
    let key = layout::flat::segment(cell, 1, 1);
    let extent = storage_device::ExtentId::new(1, 1);
    let contents = layout::Contents {
        extents: vec![(extent, 0, data.len() as u64)],
        ..layout::Contents::default()
    };
    let footer = layout::Chain::new(cell, 1, 0, 0).close(contents);
    let object = layout::Segment { data: data.to_vec(), footer }
        .encode(bucket_cell::testing::encrypting(cell));
    futures::executor::block_on(bucket.put(&key, object.into(), PutMode::Create)).unwrap();
    (store, bucket, Location { key: key.into(), offset: 0, len: data.len() as u64 })
}

/// Board 5380, review 460 #2920, #2922:
/// - Cancelling a client `GetPart` RPC cancels the server-side fetch and releases `peers_work`.
/// - `drain_daemon` unbinds the peer TCP listener immediately (`accepting == 0` and new connects
///   fail) even while a real HTTP/2 `GetPart` RPC is in flight, refuses new RPCs on existing
///   connections, and completes once the in-flight RPC finishes.
#[test]
fn drain_stops_peer_server_and_waits_for_in_flight_peer_rpcs() {
    let daemon = Daemon::new();
    let dir = tempfile::tempdir().unwrap();
    let (store, bucket, location) = holding_gated(&noise(3 * layout::PART));
    let (part0, bytes0) = asked(&bucket, &location, 0);
    let (part1, _) = asked(&bucket, &location, 1);
    let (part2, bytes2) = asked(&bucket, &location, 2);
    let cache = Arc::new(Cache::open(&dir.path().join("cache"), u64::MAX).unwrap());
    let serving = cladefs_core::bucket::serving_peers_on(&daemon.host, bucket, cache).unwrap();
    let server = Server {
        daemon: Arc::clone(&daemon),
        bucket: URL.to_owned(),
        region: None,
        site: String::new(),
        serving,
    };
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap().to_string();

    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let served = runtime.spawn(async move {
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        let incoming = tonic::transport::server::TcpIncoming::from(listener);
        serve_on(admitting(incoming, Arc::default()), server).await
    });

    // Warm the server and object tail with part 0 before holding bucket reads.
    assert_eq!(ask(&address, URL, part0.clone()), Ok(Some(bytes0)));

    let mut existing = runtime.block_on(async {
        PeerClient::new(endpoint_on(&daemon, &address).unwrap().connect().await.unwrap())
    });

    // Review 460 #2922: cancelling a `GetPart` RPC cancels the backend fetch and releases
    // `peers_work` instead of detaching it.
    store.hold(true);
    let mut cancel_client = existing.clone();
    let cancel_req = GetPartRequest {
        bucket: URL.to_owned(),
        key: part1.key.clone(),
        part: part1.part,
        ..GetPartRequest::default()
    };
    let cancelled_rpc = runtime.spawn(async move { cancel_client.get_part(cancel_req).await });
    let deadline = Instant::now() + Duration::from_secs(5);
    while store.waiting() == 0 {
        assert!(Instant::now() < deadline, "cancelled GetPart never reached bucket store");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(daemon.peers_work.count(), 1);
    cancelled_rpc.abort();
    let deadline = Instant::now() + Duration::from_secs(5);
    while store.waiting() > 0 || daemon.peers_work.count() > 0 {
        assert!(
            Instant::now() < deadline,
            "cancelled GetPart kept waiting={} peers_work={}",
            store.waiting(),
            daemon.peers_work.count()
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    // Review 460 #2920: start a real HTTP/2 `GetPart` for part 2 and begin draining while it is
    // blocked inside the bucket store.
    let mut active_client = existing.clone();
    let active_req = GetPartRequest {
        bucket: URL.to_owned(),
        key: part2.key.clone(),
        part: part2.part,
        ..GetPartRequest::default()
    };
    let in_flight = runtime.spawn(async move { active_client.get_part(active_req).await });
    let deadline = Instant::now() + Duration::from_secs(5);
    while store.waiting() == 0 {
        assert!(Instant::now() < deadline, "in-flight GetPart never reached bucket store");
        std::thread::sleep(Duration::from_millis(10));
    }

    // A short-timeout drain must wait on the in-flight HTTP/2 peer RPC and report
    // `Left { peers: 1, accepting: 0, .. }`.
    let timed_out = runtime
        .block_on(crate::drain::drain_daemon(&daemon, std::time::Duration::from_millis(150)))
        .expect_err("drain must not finish while a peer RPC is in flight");
    assert_eq!(timed_out.peers, 1, "expected 1 in-flight peer RPC left: {timed_out}");
    assert_eq!(
        timed_out.accepting, 0,
        "peer listener must stop accepting immediately while RPC is active: {timed_out}"
    );

    // New TCP connections to the peer listener must be refused immediately WHILE the HTTP/2 RPC is
    // still active.
    assert!(
        std::net::TcpStream::connect(&address).is_err(),
        "peer listener must unbind immediately during drain even with an active HTTP/2 RPC"
    );

    // An RPC sent over the already-open HTTP/2 connection must fail with UNAVAILABLE (or
    // transport error once GOAWAY closes the connection).
    let refused = runtime.block_on(existing.get_part(GetPartRequest {
        bucket: URL.to_owned(),
        key: part0.key.clone(),
        part: part0.part,
        ..GetPartRequest::default()
    }));
    let err = refused.expect_err("peer RPC after drain started must be refused");
    assert!(
        matches!(
            err.code(),
            tonic::Code::Unavailable | tonic::Code::Unknown | tonic::Code::Cancelled
        ),
        "unexpected status after drain: {err:?}"
    );

    // Releasing the bucket read while draining concurrently must flush the full HTTP/2 response
    // before `drain_daemon` reports success (review 463 #2954). Both `serve_on_with` and the
    // active HTTP/2 connection hold `daemon.peer_transport` guards until descriptor drop (review
    // 559 #3598).
    assert_eq!(
        daemon.peer_transport.count(),
        2,
        "peer transport (server + active connection) must remain tracked until HTTP/2 shutdown completes"
    );
    let draining_daemon = Arc::clone(&daemon);
    let drain_task = runtime.spawn(async move {
        crate::drain::drain_daemon(&draining_daemon, std::time::Duration::from_secs(5)).await
    });
    store.hold(false);
    runtime
        .block_on(drain_task)
        .unwrap()
        .expect("drain must complete once in-flight peer RPC and HTTP/2 flush finish");
    assert_eq!(
        daemon.peer_transport.count(),
        0,
        "peer transport must be drained before drain_daemon returns Ok(())"
    );
    let reply = runtime.block_on(in_flight).unwrap().unwrap().into_inner();
    assert_eq!(reply.bytes, bytes2);
    runtime.block_on(served).unwrap().expect("serve_on must exit Ok(()) on graceful drain");
}

/// Review 463 #2953: `start_on` must track the pre-bound listener in `accepting_work` before its
/// asynchronous `region()` bucket lookup, and interrupt startup to close the listener promptly
/// when `drain_daemon` begins during that lookup.
#[test]
fn start_on_interrupts_region_lookup_and_closes_listener_on_drain() {
    use bucket_cell::object_bucket::ObjectBucket;

    let daemon = Daemon::new();
    let mut cfg = cladefs_config::Config::default();
    cfg.bucket.url = Some(URL.to_owned());
    cfg.daemon.token = Some(1);
    daemon.host.configure(&cfg).unwrap();

    let store = Arc::new(GatedStore::new());
    let bucket = Arc::new(ObjectBucket::new(store.clone(), "").unrouted());
    crate::storage::use_bucket_on(&daemon, bucket);
    let dir = tempfile::tempdir().unwrap();
    crate::storage::open_part_cache_with(&daemon, &[dir.path().to_path_buf()], u64::MAX).unwrap();

    // Hold bucket reads so `cladefs_core::bucket::peers::region(&*bucket).await` blocks inside
    // `start_on`.
    store.hold(true);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();

    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let start_daemon = Arc::clone(&daemon);
    let start_addr = address.clone();
    let starting = runtime.spawn(async move {
        start_on(&start_daemon, &start_addr, listener, Vec::<String>::new()).await
    });

    let deadline = Instant::now() + Duration::from_secs(5);
    while store.waiting() == 0 {
        assert!(Instant::now() < deadline, "start_on never reached bucket region() lookup");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        daemon.accepting_work.count(),
        1,
        "pre-bound listener must be registered in accepting_work during region() lookup"
    );

    // Drain while `region()` is still blocked in the bucket store: `start_on` must interrupt
    // startup, close the bound listener, and let `drain_daemon` succeed cleanly.
    runtime
        .block_on(crate::drain::drain_daemon(&daemon, Duration::from_secs(5)))
        .expect("drain must succeed by interrupting start_on during region() lookup");
    assert_eq!(daemon.accepting_work.count(), 0);
    assert!(
        std::net::TcpStream::connect(&address).is_err(),
        "listener bound before start_on must be closed once drain completes"
    );
    runtime
        .block_on(async { tokio::time::timeout(Duration::from_secs(3), starting).await })
        .expect("start_on hung after drain interrupted region() lookup")
        .unwrap()
        .expect("start_on should exit Ok(()) when interrupted by drain");
    store.hold(false);
}

/// Review 460 #2923: a fatal accept error (e.g. `EBADF`) must return from `serve_on` promptly
/// even while an HTTP/2 RPC is still active on an existing connection.
#[test]
fn fatal_accept_error_returns_immediately_with_active_rpc() {
    let daemon = Daemon::new();
    let dir = tempfile::tempdir().unwrap();
    let (store, bucket, location) = holding_gated(&noise(2 * layout::PART));
    let (part0, bytes0) = asked(&bucket, &location, 0);
    let (part1, _) = asked(&bucket, &location, 1);
    let cache = Arc::new(Cache::open(&dir.path().join("cache"), u64::MAX).unwrap());
    let serving = cladefs_core::bucket::serving_peers_on(&daemon.host, bucket, cache).unwrap();
    let server = Server {
        daemon: Arc::clone(&daemon),
        bucket: URL.to_owned(),
        region: None,
        site: String::new(),
        serving,
    };
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap().to_string();

    let (fail_tx, fail_rx) = tokio::sync::oneshot::channel::<()>();
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let served = runtime.spawn(async move {
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        let tcp = tonic::transport::server::TcpIncoming::from(listener);
        let fatal = futures::stream::once(async move {
            let _ = fail_rx.await;
            Err(std::io::Error::from_raw_os_error(libc::EBADF))
        });
        let incoming = futures::stream::select(tcp, fatal);
        serve_on(admitting(Box::pin(incoming), Arc::default()), server).await
    });

    // Establish an HTTP/2 connection and warm the tail with part 0.
    let mut client = runtime.block_on(async {
        PeerClient::new(endpoint_on(&daemon, &address).unwrap().connect().await.unwrap())
    });
    let reply = runtime
        .block_on(client.get_part(GetPartRequest {
            bucket: URL.to_owned(),
            key: part0.key.clone(),
            part: part0.part,
            ..GetPartRequest::default()
        }))
        .unwrap()
        .into_inner();
    assert_eq!(reply.bytes, bytes0);

    // Block part 1 in the bucket store so an HTTP/2 RPC stays active on the existing connection.
    store.hold(true);
    let _in_flight = runtime.spawn(async move {
        let _ = client
            .get_part(GetPartRequest {
                bucket: URL.to_owned(),
                key: part1.key,
                part: part1.part,
                ..GetPartRequest::default()
            })
            .await;
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    while store.waiting() == 0 {
        assert!(Instant::now() < deadline, "active GetPart never reached bucket store");
        std::thread::sleep(Duration::from_millis(10));
    }

    // Trigger fatal EBADF on the listener while the RPC is still blocked. `serve_on` must report
    // EBADF immediately without waiting for the blocked RPC to finish.
    fail_tx.send(()).unwrap();
    let err = runtime
        .block_on(async { tokio::time::timeout(Duration::from_secs(3), served).await })
        .expect("serve_on hung on fatal accept error while an RPC was active")
        .unwrap()
        .expect_err("serve_on must return Err on fatal accept error");
    assert_eq!(err.raw_os_error(), Some(libc::EBADF), "{err}");
    store.hold(false);
}

/// Board 15860: a partitioned or unresponsive peer holding an open TCP connection to the peer
/// listener (never reading/ACKing HTTP/2 GOAWAY or closing) must not wedge `daemon.peer_transport`
/// for the full drain bound once all in-flight peer RPCs have finished.
#[test]
fn drain_completes_within_grace_when_peer_stalls_after_goaway() {
    let daemon = Daemon::new();
    let dir = tempfile::tempdir().unwrap();
    let (_store, bucket, _location) = holding_gated(&noise(layout::PART));
    let cache = Arc::new(Cache::open(&dir.path().join("cache"), u64::MAX).unwrap());
    let serving = cladefs_core::bucket::serving_peers_on(&daemon.host, bucket, cache).unwrap();
    let server = Server {
        daemon: Arc::clone(&daemon),
        bucket: URL.to_owned(),
        region: None,
        site: String::new(),
        serving,
    };
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap().to_string();

    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let served = runtime.spawn(async move {
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        let incoming = tonic::transport::server::TcpIncoming::from(listener);
        serve_on(admitting(incoming, Arc::default()), server).await
    });

    // Open a raw TCP socket that completes the TCP handshake but never completes TLS/HTTP2 or
    // closes on server shutdown — simulating a partitioned/crashed peer whose TCP socket stays
    // open while `serve_with_incoming_shutdown` tries to drain it.
    let stalled_socket = std::net::TcpStream::connect(&address).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while daemon.peer_transport.count() == 0 {
        assert!(Instant::now() < deadline, "peer server never registered peer_transport");
        std::thread::sleep(Duration::from_millis(10));
    }
    // Give the accept loop a moment to hand the socket to tonic's TLS handshake / H2 driver.
    std::thread::sleep(Duration::from_millis(50));

    let began = Instant::now();
    runtime
        .block_on(crate::drain::drain_daemon(&daemon, Duration::from_secs(5)))
        .expect("board 15860: drain must complete within grace despite stalled peer socket");
    assert!(
        began.elapsed() < Duration::from_secs(4),
        "board 15860: drain took {:?}, expected within transport grace window",
        began.elapsed()
    );
    assert_eq!(daemon.peer_transport.count(), 0);
    runtime
        .block_on(async { tokio::time::timeout(Duration::from_secs(2), served).await })
        .expect("serve_on hung after drain completed")
        .unwrap()
        .expect("serve_on should return Ok(()) on bounded drain exit");
    // Review 558 #3590: verify the server actually closed the stalled peer's OS socket descriptor
    // before reporting `peer_transport` drained (reading from the peer side must see EOF/reset).
    let mut stalled_socket = stalled_socket;
    stalled_socket.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut probe = [0u8; 1];
    match std::io::Read::read(&mut stalled_socket, &mut probe) {
        Ok(0) => {}
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
            ) => {}
        other => panic!("stalled peer socket stayed open after drain completed: {other:?}"),
    }
    drop(stalled_socket);
}

/// Peers of another site sharing the same bucket are refused as foreign, without leaking the
/// server's own site name.
#[test]
fn peers_of_another_site_are_refused_as_foreign() {
    let (bucket, location) = holding(&noise(layout::PART));
    let dir = tempfile::tempdir().unwrap();
    let east = Region { home: 2, root: 7 };
    let address = serving_in_site(&bucket, dir.path(), Some(east), "home-lan");
    let (asked, bytes) = asked(&bucket, &location, 0);
    assert_eq!(
        ask_as_site(&address, (URL, Some(east), "home-lan"), asked.clone()),
        Ok(Some(bytes))
    );
    let refused = ask_as_site(&address, (URL, Some(east), "vultr-cdg"), asked.clone());
    match refused {
        Err(Refusal::Foreign(msg)) => {
            assert!(msg.contains("vultr-cdg"), "{msg}");
            assert!(!msg.contains("home-lan"), "server site must not leak: {msg}");
        }
        other => panic!("expected Foreign refusal, got {other:?}"),
    }
    let unscoped = ask_as_site(&address, (URL, Some(east), ""), asked);
    assert!(matches!(unscoped, Err(Refusal::Foreign(_))), "{unscoped:?}");
}

/// Topology-aware `SetPeers` filters endpoints to this daemon's site, validates malformed sites
/// and mixed legacy/structured requests, and switches peer governance to `Scoped` so legacy
/// unscoped bucket `events` updates cannot clobber site-scoped peers.
#[test]
fn scoped_set_peers_filters_by_site_and_blocks_legacy_events_clobber() {
    use crate::control::proto::PeerEndpoint;

    struct NoopLink;
    impl Link for NoopLink {
        fn get(&self, _asked: Asked) -> BoxFuture<'static, Result<Option<Vec<u8>>, Refusal>> {
            Box::pin(std::future::ready(Ok(None)))
        }
    }

    let daemon = Daemon::new();
    let _ = daemon.peer_site.set("vultr-cdg".to_owned());
    let bucket =
        Arc::new(RoutedBucket::unrouted(Arc::new(bucket_cell::object_bucket::ObjectBucket::new(
            Arc::new(object_store::memory::InMemory::new()),
            "peers-site-test",
        ))));
    let peers = cladefs_core::bucket::peers::Peers::new("10.1.0.19:9185", |_| Arc::new(NoopLink));
    cladefs_core::bucket::ask_peers_on(&daemon.host, bucket, peers.clone()).unwrap();

    // Mixed legacy `addresses` + structured `peers` is refused.
    assert_eq!(
        super::resolve_set_peers(
            &daemon,
            vec!["10.1.0.20:9185".into()],
            vec![PeerEndpoint { address: "10.1.0.20:9185".into(), site: "vultr-cdg".into() }],
            true,
        ),
        Err(cladefs_core::Errno::EINVAL)
    );
    // Invalid site characters or length > 64 are refused.
    assert_eq!(
        super::resolve_set_peers(
            &daemon,
            Vec::new(),
            vec![PeerEndpoint { address: "10.1.0.20:9185".into(), site: "bad/site".into() }],
            true,
        ),
        Err(cladefs_core::Errno::EINVAL)
    );
    assert_eq!(
        super::resolve_set_peers(
            &daemon,
            Vec::new(),
            vec![PeerEndpoint { address: "10.1.0.20:9185".into(), site: "a".repeat(65) }],
            true,
        ),
        Err(cladefs_core::Errno::EINVAL)
    );

    // Fleet-wide broadcast filters strictly to `"vultr-cdg"` and does not publish to global events.
    let (filtered, publish) = super::resolve_set_peers(
        &daemon,
        Vec::new(),
        vec![
            PeerEndpoint { address: "100.73.156.10:9185".into(), site: "home-lan".into() },
            PeerEndpoint { address: "100.73.156.11:9185".into(), site: "home-lan".into() },
            PeerEndpoint { address: "10.1.0.19:9185".into(), site: "vultr-cdg".into() },
            PeerEndpoint { address: "10.1.0.20:9185".into(), site: "vultr-cdg".into() },
        ],
        true,
    )
    .unwrap();
    assert!(!publish, "site-scoped SetPeers must not overwrite global unscoped events");
    assert_eq!(filtered, vec!["10.1.0.19:9185".to_owned(), "10.1.0.20:9185".to_owned()]);
    super::set_local_on(&daemon, filtered).unwrap();
    assert_eq!(peers.addresses(), vec!["10.1.0.19:9185".to_owned(), "10.1.0.20:9185".to_owned()]);

    // Legacy unscoped `events` update must be ignored once scoped peers are installed.
    assert!(super::is_scoped_governed(&daemon));
    assert_eq!(
        super::set_generation_on(&daemon, 1, 99, vec!["100.73.156.10:9185".into()]),
        Ok(super::ApplyGeneration::Scoped)
    );
    assert_eq!(peers.addresses(), vec!["10.1.0.19:9185".to_owned(), "10.1.0.20:9185".to_owned()]);

    // Dedicated `SetScopedPeers` resolution filters cleanly and clears when empty.
    let cleared = super::resolve_scoped_peers(&daemon, Vec::new()).unwrap();
    assert!(cleared.is_empty());
    super::set_local_on(&daemon, cleared).unwrap();
    assert_eq!(peers.addresses(), vec!["10.1.0.19:9185".to_owned()]);

    // Overlong site validation diagnostic must not echo unbounded input (review 517 #3321).
    let overlong_err = super::check_site(&"z".repeat(4096)).unwrap_err();
    assert!(overlong_err.len() < 128, "error echoed unbounded site: {overlong_err}");
}

/// Board 15981 / review 558 #3590/#3594 / review 559 #3598: `ActivityTrackedIo` advances
/// `TransportActivity` monotonically on forward reads/writes, lingers in `poll_shutdown` during
/// drain until EOF so closing never emits a Linux TCP RST under in-flight HTTP/2 responses, drops
/// its underlying descriptor immediately when `ForceClose` fires, and holds `daemon.peer_transport`
/// strictly until after descriptor drop.
#[cfg(not(madsim))]
#[test]
fn drain_lingering_shutdown_tracks_activity_and_honors_force_close() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    struct DropTrackedIo {
        inner: tokio::io::DuplexStream,
        dropped: Arc<AtomicBool>,
        peer_transport_on_drop: Arc<std::sync::atomic::AtomicUsize>,
        daemon: Arc<Daemon>,
    }

    impl Drop for DropTrackedIo {
        fn drop(&mut self) {
            self.peer_transport_on_drop
                .store(self.daemon.peer_transport.count(), Ordering::Release);
            self.dropped.store(true, Ordering::Release);
        }
    }

    impl tokio::io::AsyncRead for DropTrackedIo {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl tokio::io::AsyncWrite for DropTrackedIo {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let daemon = Daemon::new();
        let activity = Arc::new(super::TransportActivity::new());
        let force_close = Arc::new(super::ForceClose::new());

        let (mut peer, server) = tokio::io::duplex(64);
        let mut tracked = super::ActivityTrackedIo {
            inner: Some(server),
            activity: Arc::clone(&activity),
            daemon: Arc::clone(&daemon),
            force_close: Arc::clone(&force_close),
            close_listener: None,
            shutdown_sent: false,
            _transport: daemon.peer_transport.track(),
        };
        assert_eq!(daemon.peer_transport.count(), 1);

        // Compare monotonic progress markers captured before and after I/O rather than upper
        // bounds on wall-clock elapsed time so scheduler pauses cannot flake the test (#3594).
        let before_write = activity.last_ms();
        tokio::time::sleep(Duration::from_millis(15)).await;
        tracked.write_all(b"hello").await.unwrap();
        let after_write = activity.last_ms();
        assert!(after_write > before_write, "write_all must advance TransportActivity");
        let mut buf = [0u8; 5];
        peer.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");

        tokio::time::sleep(Duration::from_millis(15)).await;
        peer.write_all(b"world").await.unwrap();
        tracked.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"world");
        let after_read = activity.last_ms();
        assert!(after_read > after_write, "read_exact must advance TransportActivity");

        // During drain, `poll_shutdown` sends EOF to the peer and lingers draining incoming peer
        // bytes (e.g. HTTP/2 WINDOW_UPDATE) until the peer closes its half, preventing a Linux
        // TCP RST from aborting unread response bytes (board 15981).
        daemon.draining.send_replace(true);
        let mut shutdown_fut = std::pin::pin!(tracked.shutdown());
        assert!(
            tokio::time::timeout(Duration::from_millis(30), &mut shutdown_fut).await.is_err(),
            "poll_shutdown must linger while peer half is still open during drain"
        );
        peer.write_all(b"window-update").await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(30), &mut shutdown_fut).await.is_err(),
            "poll_shutdown must drain incoming peer bytes without closing early"
        );
        drop(peer);
        tokio::time::timeout(Duration::from_secs(1), shutdown_fut)
            .await
            .expect("poll_shutdown must finish once peer sends EOF")
            .unwrap();
        drop(tracked);
        assert_eq!(daemon.peer_transport.count(), 0);

        // When a peer keeps its sending half open past the drain grace, `ForceClose::trigger`
        // wakes `poll_shutdown` and actually drops the underlying stream (closing the descriptor,
        // not merely sending SHUT_WR), while `daemon.peer_transport` remains non-zero until after
        // descriptor drop (review 558 #3590, review 559 #3598).
        let (mut peer2, server2) = tokio::io::duplex(64);
        let dropped2 = Arc::new(AtomicBool::new(false));
        let count_at_drop2 = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut tracked2 = super::ActivityTrackedIo {
            inner: Some(DropTrackedIo {
                inner: server2,
                dropped: Arc::clone(&dropped2),
                peer_transport_on_drop: Arc::clone(&count_at_drop2),
                daemon: Arc::clone(&daemon),
            }),
            activity: Arc::clone(&activity),
            daemon: Arc::clone(&daemon),
            force_close: Arc::clone(&force_close),
            close_listener: None,
            shutdown_sent: false,
            _transport: daemon.peer_transport.track(),
        };
        assert_eq!(daemon.peer_transport.count(), 1);
        let mut shutdown_fut2 = std::pin::pin!(tracked2.shutdown());
        assert!(
            tokio::time::timeout(Duration::from_millis(30), &mut shutdown_fut2).await.is_err(),
            "second poll_shutdown must linger while peer2 stays open"
        );
        assert!(
            !dropped2.load(Ordering::Acquire),
            "descriptor must remain open while lingering before ForceClose"
        );
        force_close.trigger();
        tokio::time::timeout(Duration::from_secs(1), shutdown_fut2)
            .await
            .expect("ForceClose must wake lingering poll_shutdown immediately")
            .unwrap();
        assert!(
            dropped2.load(Ordering::Acquire),
            "ForceClose must drop the underlying descriptor, not merely send SHUT_WR"
        );
        assert_eq!(
            count_at_drop2.load(Ordering::Acquire),
            1,
            "daemon.peer_transport must still be held when the descriptor drops"
        );
        assert!(
            peer2.write_all(b"after-force-close").await.is_err(),
            "writing to peer2 must fail once ForceClose drops the server descriptor"
        );
        assert_eq!(
            daemon.peer_transport.count(),
            1,
            "daemon.peer_transport must stay non-zero until ActivityTrackedIo drops"
        );
        drop(tracked2);
        assert_eq!(daemon.peer_transport.count(), 0);

        // Dropping an active `ActivityTrackedIo` directly (e.g. when a cancelled connection task
        // exits) must also drop the descriptor strictly before releasing `daemon.peer_transport`.
        let (_peer3, server3) = tokio::io::duplex(64);
        let dropped3 = Arc::new(AtomicBool::new(false));
        let count_at_drop3 = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let tracked3 = super::ActivityTrackedIo {
            inner: Some(DropTrackedIo {
                inner: server3,
                dropped: Arc::clone(&dropped3),
                peer_transport_on_drop: Arc::clone(&count_at_drop3),
                daemon: Arc::clone(&daemon),
            }),
            activity: Arc::clone(&activity),
            daemon: Arc::clone(&daemon),
            force_close: Arc::clone(&force_close),
            close_listener: None,
            shutdown_sent: false,
            _transport: daemon.peer_transport.track(),
        };
        drop(tracked3);
        assert!(dropped3.load(Ordering::Acquire));
        assert_eq!(
            count_at_drop3.load(Ordering::Acquire),
            1,
            "struct field drop order must close inner before decrementing daemon.peer_transport"
        );
        assert_eq!(daemon.peer_transport.count(), 0);
    });
}

/// Board 15986: a single-incarnation `CasChannel` must NEVER silently reconnect to a replacement
/// daemon listening on the same `SocketAddr` after the original TCP + mTLS connection closes.
/// Even with no `SetPeers` update and no intervening failed RPC, the next payload-bearing call on
/// the original `CasChannel` must fail before delivering any bytes to the replacement daemon, and
/// a fresh incarnation must start unverified so `CasLocate` detects the replacement's site.
#[cfg(not(madsim))]
#[test]
fn cas_channel_one_shot_forbids_silent_reconnect_to_replacement_daemon() {
    struct FakeCasPeer {
        site: String,
        locates: Arc<AtomicUsize>,
        announces: Arc<AtomicUsize>,
    }

    #[tonic::async_trait]
    impl proto::peer_server::Peer for FakeCasPeer {
        type CasReadStream = crate::cas::peer::CasReadStream;

        async fn cas_read(
            &self,
            _: Request<proto::CasReadRequest>,
        ) -> Result<Response<Self::CasReadStream>, Status> {
            Err(Status::unimplemented("not used"))
        }

        async fn cas_locate(
            &self,
            _: Request<proto::CasLocateRequest>,
        ) -> Result<Response<proto::CasLocateResponse>, Status> {
            self.locates.fetch_add(1, Ordering::AcqRel);
            Ok(Response::new(proto::CasLocateResponse {
                locations: Vec::new(),
                site: self.site.clone(),
            }))
        }

        async fn cas_announce(
            &self,
            _: Request<proto::CasAnnounceRequest>,
        ) -> Result<Response<proto::CasAnnounceResponse>, Status> {
            self.announces.fetch_add(1, Ordering::AcqRel);
            Ok(Response::new(proto::CasAnnounceResponse {}))
        }

        async fn cas_get_action(
            &self,
            _: Request<proto::CasGetActionRequest>,
        ) -> Result<Response<proto::CasGetActionResponse>, Status> {
            Err(Status::unimplemented("not used"))
        }

        async fn cas_put_action(
            &self,
            _: Request<proto::CasPutActionRequest>,
        ) -> Result<Response<proto::CasPutActionResponse>, Status> {
            Err(Status::unimplemented("not used"))
        }

        async fn migrate_prepare(
            &self,
            _: Request<proto::MigratePrepareRequest>,
        ) -> Result<Response<proto::MigratePrepareResponse>, Status> {
            Err(Status::unimplemented("not used"))
        }

        async fn migrate_file(
            &self,
            _: Request<tonic::Streaming<proto::MigrateFileRequest>>,
        ) -> Result<Response<proto::MigrateFileResponse>, Status> {
            Err(Status::unimplemented("not used"))
        }

        async fn migrate_hand_over(
            &self,
            _: Request<proto::MigrateHandOverRequest>,
        ) -> Result<Response<proto::MigrateHandOverResponse>, Status> {
            Err(Status::unimplemented("not used"))
        }

        async fn migrate_abort(
            &self,
            _: Request<proto::MigrateAbortRequest>,
        ) -> Result<Response<proto::MigrateAbortResponse>, Status> {
            Err(Status::unimplemented("not used"))
        }

        async fn migrate_renew(
            &self,
            _: Request<proto::MigrateRenewRequest>,
        ) -> Result<Response<proto::MigrateRenewResponse>, Status> {
            Err(Status::unimplemented("not used"))
        }

        async fn migrate_release(
            &self,
            _: Request<proto::MigrateReleaseRequest>,
        ) -> Result<Response<proto::MigrateReleaseResponse>, Status> {
            Err(Status::unimplemented("not used"))
        }

        async fn get_part(
            &self,
            _: Request<GetPartRequest>,
        ) -> Result<Response<GetPartResponse>, Status> {
            Err(Status::unimplemented("not used"))
        }
    }

    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let daemon = Daemon::new();
        let _ = daemon.peer_channels.set(super::Channels::new(rt.handle().clone()));
        let Security::Mtls(credentials) = super::security_on(&daemon).expect("test credentials")
        else {
            panic!("the tests' peers authenticate by mTLS");
        };

        let spawn_peer = |listener: std::net::TcpListener, site: &str| {
            let locates = Arc::new(AtomicUsize::new(0));
            let announces = Arc::new(AtomicUsize::new(0));
            let svc = FakeCasPeer {
                site: site.to_owned(),
                locates: Arc::clone(&locates),
                announces: Arc::clone(&announces),
            };
            let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
            let server_tls = credentials.server.clone();
            listener.set_nonblocking(true).unwrap();
            let handle = tokio::spawn(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let incoming = tonic::transport::server::TcpIncoming::from(listener);
                tonic::transport::Server::builder()
                    .tls_config(server_tls)
                    .unwrap()
                    .add_service(PeerServer::new(svc))
                    .serve_with_incoming_shutdown(incoming, async move {
                        let _ = stop_rx.await;
                    })
                    .await
                    .unwrap();
            });
            (locates, announces, stop_tx, handle)
        };

        // 1. Boot scoped peer A ("site-a") on an ephemeral loopback port.
        let listener_a = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let sock_addr = listener_a.local_addr().unwrap();
        let address = sock_addr.to_string();
        let (locates_a, _announces_a, stop_a, handle_a) = spawn_peer(listener_a, "site-a");

        // 2. Establish CasChannel incarnation 1 and verify site via CasLocate on real mTLS TCP,
        //    also exercising concurrent first-use coalescing onto the single connection.
        let ch1 = super::cas_channel_on(&daemon, &address).unwrap();
        let inc1 = ch1.incarnation();
        let epoch1 = ch1.verify_epoch();
        let (c1, c2) = tokio::join!(ch1.client(&daemon), ch1.client(&daemon));
        let mut c1 = c1.expect("first CasChannel client must connect over mTLS");
        let mut c2 = c2.expect("concurrent CasChannel client must coalesce onto same connection");
        let (r1, r2) = tokio::join!(
            c1.cas_locate(proto::CasLocateRequest::default()),
            c2.cas_locate(proto::CasLocateRequest::default()),
        );
        assert_eq!(r1.unwrap().into_inner().site, "site-a");
        assert_eq!(r2.unwrap().into_inner().site, "site-a");
        assert_eq!(locates_a.load(Ordering::Acquire), 2);
        ch1.mark_site_verified(1, epoch1);
        assert!(ch1.is_site_verified(1));

        // 3. Shut down server A and immediately bind legacy unscoped replacement server B ("") on
        //    the exact same SocketAddr with the same mTLS credentials — no SetPeers, no failed RPC.
        let _ = stop_a.send(());
        tokio::time::timeout(Duration::from_secs(5), handle_a)
            .await
            .expect("server A did not shut down")
            .unwrap();
        let listener_b = std::net::TcpListener::bind(sock_addr).unwrap();
        let (locates_b, announces_b, stop_b, handle_b) = spawn_peer(listener_b, "");

        // 4. Send an inline payload CasAnnounce on the original CasChannel incarnation 1. It MUST
        //    fail rather than silently reconnecting to server B, and server B MUST see zero calls.
        let payload_req = proto::CasAnnounceRequest {
            asker: None,
            locations: vec![proto::CasLocation {
                digest: vec![0xAB; 32],
                size: 4,
                peers: Vec::new(),
                pack: None,
                data: b"priv".to_vec(),
                has_data: true,
            }],
        };
        let mut c_after = ch1.client(&daemon).await.expect("cached channel handle before drop");
        let err = c_after
            .cas_announce(payload_req.clone())
            .await
            .expect_err("CasChannel must refuse silent reconnect to replacement daemon");
        assert_eq!(
            announces_b.load(Ordering::Acquire),
            0,
            "replacement daemon B must NEVER receive payload from old CasChannel (err={err})"
        );
        // A second attempt on ch1 must also fail and mark ch1 dead (even if the first failure
        // observed EOF on the closed H2 stream before hyper invoked the one-shot connector).
        let _ = c_after.cas_announce(payload_req).await;
        assert_eq!(
            announces_b.load(Ordering::Acquire),
            0,
            "replacement daemon B must STILL receive zero payloads on repeated ch1 calls"
        );
        assert!(
            ch1.is_dead() || ch1.client(&daemon).await.is_err(),
            "old CasChannel must be dead after attempting reconnect"
        );

        // 5. Evicting incarnation 1 yields a fresh unverified incarnation 2 whose CasLocate
        //    reaches server B and reveals its mismatched legacy site ("").
        super::evict_cas_channel_on(&daemon, &address, inc1);
        assert!(ch1.is_dead());
        assert!(!ch1.is_site_verified(1));
        let ch2 = super::cas_channel_on(&daemon, &address).unwrap();
        assert!(ch2.incarnation() > inc1);
        assert!(!ch2.is_site_verified(1), "fresh incarnation must start unverified");
        let mut c_fresh = ch2.client(&daemon).await.expect("fresh incarnation connects to B");
        let loc_b = c_fresh.cas_locate(proto::CasLocateRequest::default()).await.unwrap();
        assert_eq!(loc_b.into_inner().site, "");
        assert_eq!(locates_b.load(Ordering::Acquire), 1);

        let _ = stop_b.send(());
        let _ = tokio::time::timeout(Duration::from_secs(5), handle_b).await;
    });
}
