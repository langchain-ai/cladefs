// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The daemon's peers over gRPC: parts served, refusals, and a peer out of reach. What
//! asking peers saves, and how it falls back, `crate::bucket::peers`' tests show, and two daemons
//! `tests/peers.rs`.

use super::*;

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
    let extent = extent_device::ExtentId::new(1, 1);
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

/// cladefs: a peer served as [`counted_peer`] serves it.
struct Served {
    address: String,
}

/// cladefs: a daemon's peer server on the loopback, of the bucket [`URL`].
fn counted_peer(dir: &std::path::Path, bucket: Arc<RoutedBucket>) -> Served {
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
    // On a runtime of its own, as the daemon serves its peers (`super::super::run::service`).
    let serving = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    std::thread::spawn(move || {
        serving.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            let incoming =
                tonic::transport::server::TcpIncoming::from(listener).with_nodelay(Some(true));
            serve_on(admitting(incoming, Arc::default()), server).await
        })
    });
    Served { address }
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
