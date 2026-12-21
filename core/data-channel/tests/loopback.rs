//! A requestor endpoint serving files from memory and an ExeUnit
//! `DataEndpoint`, both on 127.0.0.1, direct connections only.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use futures::future::BoxFuture;
use futures::FutureExt;
use sha3::{Digest, Sha3_256};

use ya_data_channel::admission::{Admission, AdmissionKind, Admissions};
use ya_data_channel::client::{
    Addresses, ClientConfig, DataEndpoint, DataError, GetStream, Grant, OpenError, RangeConfig,
};
use ya_data_channel::golem_p2p::{
    Endpoint, Identities, InMemorySigner, NodeId, TransportMode, VerifiedRecord,
};
use ya_data_channel::proto::{codes, ErrorCode, PREAMBLE};
use ya_data_channel::server::{serve_admitted, BackendError, FileBackend, Limits, Server};

#[derive(Default)]
struct Files {
    files: HashMap<String, Bytes>,
    /// Bytes read so far.
    read: Arc<AtomicU64>,
    /// Reads at or past this offset fail.
    fail_from: Option<u64>,
}

impl Files {
    fn new(files: HashMap<String, Bytes>) -> Files {
        Files {
            files,
            ..Default::default()
        }
    }
}

impl FileBackend for Files {
    fn metadata(&self, _: NodeId, name: &str) -> BoxFuture<'static, Result<u64, BackendError>> {
        let r = self.files.get(name).map(|f| f.len() as u64);
        async move { r.ok_or(BackendError::NotFound) }.boxed()
    }

    fn read(
        &self,
        _: NodeId,
        name: &str,
        offset: u64,
        len: u32,
    ) -> BoxFuture<'static, Result<Bytes, BackendError>> {
        if self.fail_from.is_some_and(|at| offset + len as u64 > at) {
            return async { Err(BackendError::Io("disk error".into())) }.boxed();
        }
        let r = self.files.get(name).and_then(|f| {
            let (o, n) = (offset as usize, len as usize);
            (o + n <= f.len()).then(|| f.slice(o..o + n))
        });
        if let Some(data) = &r {
            self.read.fetch_add(data.len() as u64, Ordering::SeqCst);
        }
        async move { r.ok_or_else(|| BackendError::Io("out of range".into())) }.boxed()
    }
}

fn loopback() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

fn content(len: usize, seed: u8) -> Bytes {
    Bytes::from(
        (0..len)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
            .collect::<Vec<_>>(),
    )
}

fn sha3(data: &[u8]) -> String {
    hex::encode(Sha3_256::digest(data))
}

/// The requestor's yagna, reduced to its data stream handling.
struct Requestor {
    ep: Endpoint,
    /// The agreement's identity.
    r: NodeId,
    /// Its default identity, the host of gftp URLs.
    r0: NodeId,
    admissions: Arc<Admissions>,
}

impl Requestor {
    async fn start(files: HashMap<String, Bytes>) -> Requestor {
        Self::with_backend(Files::new(files)).await
    }

    async fn with_backend(files: Files) -> Requestor {
        let signer = InMemorySigner::new();
        let (r0, r) = (signer.generate(), signer.generate());
        let ep = Endpoint::builder(signer, Identities::with_aliases(r0, [r]))
            .transport_mode(TransportMode::DirectOnly)
            .bind_addr(loopback())
            .bind()
            .await
            .unwrap();
        let admissions = Arc::new(Admissions::default());
        let server = Arc::new(Server::new(Arc::new(files), Limits::default()));
        let (accept_ep, adm) = (ep.clone(), admissions.clone());
        tokio::spawn(async move {
            while let Some(incoming) = accept_ep.accept().await {
                let (server, adm, ids) = (server.clone(), adm.clone(), accept_ep.identities());
                tokio::spawn(async move {
                    let conn = incoming.connection().clone();
                    let peer = incoming.peer().clone();
                    let (mut send, mut recv) = incoming.into_streams();
                    let mut prefix = [0u8; 4];
                    if recv.read_exact(&mut prefix).await.is_err() || prefix != PREAMBLE {
                        let _ = send.reset(codes::PROTOCOL);
                        return;
                    }
                    serve_admitted(&server, &adm, &conn, &peer, send, recv, &ids).await;
                });
            }
        });
        Requestor {
            ep,
            r,
            r0,
            admissions,
        }
    }

    /// What the activity and net services do after checking a voucher.
    fn admit(&self, record_e: &[u8]) -> Grant {
        let record = VerifiedRecord::verify(record_e).unwrap();
        let now = SystemTime::now();
        let until = now + Duration::from_secs(600);
        self.admissions
            .admit(
                Admission {
                    kind: AdmissionKind::Files,
                    activity_id: "activity".into(),
                    requestor: self.r,
                    provider: NodeId::from_bytes([7; 20]),
                    subject: record.default_id(),
                    endpoint: record.endpoint_id(),
                    until,
                },
                now,
                Instant::now(),
            )
            .unwrap();
        self.grant()
    }

    fn grant(&self) -> Grant {
        Grant {
            requestor: self.r,
            record: self.ep.local_record().to_bytes().to_vec(),
            admitted_until: (SystemTime::now() + Duration::from_secs(600))
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            max_streams: 16,
        }
    }
}

fn exe_unit(peer: NodeId) -> DataEndpoint {
    DataEndpoint::start(ClientConfig {
        relays: vec![],
        relay_ca_pem: None,
        transport: TransportMode::DirectOnly,
        bind_addr: Some(loopback()),
        addresses: Addresses::All,
        peer,
    })
    .unwrap()
}

async fn read_all(mut get: GetStream) -> Result<Vec<u8>, DataError> {
    let mut out = Vec::new();
    while let Some(chunk) = get.rx.recv().await {
        out.extend_from_slice(&chunk?);
    }
    Ok(out)
}

async fn within<F: std::future::Future<Output = ()>>(f: F) {
    tokio::time::timeout(Duration::from_secs(60), f)
        .await
        .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn download_over_the_data_channel() {
    within(async {
        let file = content(5 * 1024 * 1024 + 17, 1);
        let name = sha3(&file);
        let req = Requestor::start(HashMap::from([(name.clone(), file.clone())])).await;
        let eu = exe_unit(req.r);
        let grant = req.admit(&eu.local_record().await.unwrap());
        let session = eu.connect_to(grant).await.unwrap();
        assert!(session.serves(req.r0) && session.serves(req.r));
        assert!(!session.serves(NodeId::from_bytes([1; 20])));

        // Whole file, checked against the URL hash, on the default identity.
        let get = session
            .get(req.r0, name.clone(), 0, Some(name.clone()))
            .await
            .unwrap();
        assert_eq!(
            (get.size, get.offset, get.length),
            (file.len() as u64, 0, file.len() as u64)
        );
        assert_eq!(read_all(get).await.unwrap(), file);

        // A range; the URL hash does not apply.
        let get = session
            .get(req.r, name.clone(), 1_000_000, Some(name.clone()))
            .await
            .unwrap();
        assert_eq!(get.length, file.len() as u64 - 1_000_000);
        assert_eq!(read_all(get).await.unwrap(), &file[1_000_000..]);

        // Several at once on one connection.
        let gets = (0..4).map(|_| session.get(req.r0, name.clone(), 0, None));
        for get in futures::future::join_all(gets).await {
            assert_eq!(read_all(get.unwrap()).await.unwrap(), file);
        }
        assert_eq!(req.ep.connections().len(), 1);
        eu.close().await;
    })
    .await;
}

/// R2: a published file whose content changed fails on the data path.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn url_hash_mismatch_fails_the_download() {
    within(async {
        let file = content(300_000, 2);
        let url_hash = sha3(b"the file as it was published");
        let req = Requestor::start(HashMap::from([(url_hash.clone(), file)])).await;
        let eu = exe_unit(req.r);
        let session = eu
            .connect_to(req.admit(&eu.local_record().await.unwrap()))
            .await
            .unwrap();
        let get = session
            .get(req.r0, url_hash.clone(), 0, Some(url_hash))
            .await
            .unwrap();
        match read_all(get).await {
            Err(DataError::Integrity(msg)) => assert!(msg.contains("does not match"), "{msg}"),
            other => panic!("expected an integrity error, got {other:?}"),
        }
        eu.close().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_before_accept() {
    within(async {
        let req = Requestor::start(HashMap::new()).await;
        let eu = exe_unit(req.r);
        let record = eu.local_record().await.unwrap();

        // Not admitted: the stream is reset with NOT_ADMITTED.
        let session = eu.connect_to(req.grant()).await.unwrap();
        let err = session.get(req.r0, "abc".into(), 0, None).await.err();
        assert!(matches!(err, Some(OpenError::NotAdmitted)), "{err:?}");

        // Admitted, but no such file.
        req.admit(&record);
        let err = session.get(req.r0, "abc".into(), 0, None).await.err();
        assert!(
            matches!(&err, Some(OpenError::Refused(e)) if e.code == ErrorCode::NotFound),
            "{err:?}"
        );
        // A node that is not the requestor's.
        let err = session
            .get(NodeId::from_bytes([1; 20]), "abc".into(), 0, None)
            .await
            .err();
        assert!(matches!(err, Some(OpenError::Refused(_))), "{err:?}");
        eu.close().await;
    })
    .await;
}

/// A grant whose record does not list the agreement's requestor is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grant_of_another_node() {
    within(async {
        let req = Requestor::start(HashMap::new()).await;
        let other = Requestor::start(HashMap::new()).await;
        let eu = exe_unit(req.r);
        let mut grant = other.grant();
        assert!(eu.connect_to(grant.clone()).await.is_err());
        grant.requestor = req.r;
        assert!(eu.connect_to(grant).await.is_err());
        eu.close().await;
    })
    .await;
}

/// The ExeUnit's endpoint drops connections of anyone but the requestor.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exe_unit_talks_only_to_the_requestor() {
    within(async {
        let req = Requestor::start(HashMap::new()).await;
        let stranger = Requestor::start(HashMap::new()).await;
        let eu = exe_unit(req.r);
        let record = VerifiedRecord::verify(&eu.local_record().await.unwrap()).unwrap();
        stranger.ep.record_store().insert(&record);
        if let Ok(conn) = stranger.ep.connect(record.default_id()).await {
            tokio::time::timeout(Duration::from_secs(10), conn.closed())
                .await
                .expect("the stranger's connection was not closed");
        }
        eu.close().await;
    })
    .await;
}

/// Dropping a download resets its stream; the requestor's stream slot is
/// freed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_mid_transfer() {
    within(async {
        let file = content(64 * 1024 * 1024, 3);
        let req = Requestor::start(HashMap::from([("big".to_string(), file)])).await;
        let eu = exe_unit(req.r);
        let record = VerifiedRecord::verify(&eu.local_record().await.unwrap()).unwrap();
        let session = eu.connect_to(req.admit(record.to_bytes())).await.unwrap();
        for _ in 0..20 {
            let mut get = session.get(req.r0, "big".into(), 0, None).await.unwrap();
            get.rx.recv().await.unwrap().unwrap();
            drop(get);
        }
        // All 16 slots of the endpoint are free again.
        all_slots_free(&req, &record).await;
        eu.close().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn throughput_64_mib() {
    within(async {
        let file = content(64 * 1024 * 1024, 4);
        let name = sha3(&file);
        let req = Requestor::start(HashMap::from([(name.clone(), file.clone())])).await;
        let eu = exe_unit(req.r);
        let session = eu
            .connect_to(req.admit(&eu.local_record().await.unwrap()))
            .await
            .unwrap();
        let started = Instant::now();
        let get = session
            .get(req.r0, name.clone(), 0, Some(name))
            .await
            .unwrap();
        let got = read_all(get).await.unwrap();
        let secs = started.elapsed().as_secs_f64();
        assert_eq!(got.len(), file.len());
        eprintln!(
            "64 MiB over loopback in {:.2} s ({:.0} MB/s)",
            secs,
            file.len() as f64 / secs / 1e6
        );
        eu.close().await;
    })
    .await;
}

const MIB: u64 = 1024 * 1024;

fn ranges(streams: usize, piece: u64) -> RangeConfig {
    RangeConfig { streams, piece }
}

/// Waits until all of the endpoint's stream slots at the requestor are free.
async fn all_slots_free(req: &Requestor, record: &VerifiedRecord) {
    let adm = req
        .admissions
        .get(&record.endpoint_id(), Instant::now())
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let permits: Vec<_> = (0..16).map_while(|_| adm.try_stream()).collect();
        if permits.len() == 16 {
            return;
        }
        assert!(Instant::now() < deadline, "stream slots not released");
        drop(permits);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// A large file as ranges on parallel streams: in order, checked against
/// the URL hash, on one connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ranges_over_the_data_channel() {
    within(async {
        let file = content(20 * MIB as usize + 17, 5);
        let name = sha3(&file);
        let req = Requestor::start(HashMap::from([(name.clone(), file.clone())])).await;
        let eu = exe_unit(req.r);
        let session = eu
            .connect_to(req.admit(&eu.local_record().await.unwrap()))
            .await
            .unwrap();
        for k in [2, 4, 8] {
            let get = session
                .get_ranges(req.r0, name.clone(), 0, Some(name.clone()), ranges(k, MIB))
                .await
                .unwrap();
            assert_eq!(
                (get.size, get.offset, get.length),
                (file.len() as u64, 0, file.len() as u64)
            );
            assert_eq!(read_all(get).await.unwrap(), file, "{k} streams");
        }
        // From an offset.
        let get = session
            .get_ranges(
                req.r,
                name.clone(),
                3 * MIB + 1,
                Some(name.clone()),
                ranges(4, MIB),
            )
            .await
            .unwrap();
        assert_eq!(read_all(get).await.unwrap(), &file[3 * MIB as usize + 1..]);
        // A file of one piece.
        let get = session
            .get_ranges(req.r0, name.clone(), 0, Some(name), ranges(4, 64 * MIB))
            .await
            .unwrap();
        assert_eq!(read_all(get).await.unwrap(), file);
        assert_eq!(req.ep.connections().len(), 1);
        eu.close().await;
    })
    .await;
}

/// The consumer stops reading: no more than `streams` pieces are read from
/// the requestor's files.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ranges_bounded_memory_with_a_slow_consumer() {
    within(async {
        let file = content(64 * MIB as usize, 6);
        let name = sha3(&file);
        let read = Arc::new(AtomicU64::new(0));
        let req = Requestor::with_backend(Files {
            files: HashMap::from([(name.clone(), file.clone())]),
            read: read.clone(),
            fail_from: None,
        })
        .await;
        let eu = exe_unit(req.r);
        let session = eu
            .connect_to(req.admit(&eu.local_record().await.unwrap()))
            .await
            .unwrap();
        let cfg = ranges(4, 2 * MIB);
        let mut get = session
            .get_ranges(req.r0, name.clone(), 0, Some(name), cfg)
            .await
            .unwrap();
        let mut out = get.rx.recv().await.unwrap().unwrap().to_vec();
        tokio::time::sleep(Duration::from_secs(2)).await;
        let stalled = read.load(Ordering::SeqCst);
        assert!(
            stalled <= cfg.memory_bound(),
            "{stalled} B read with the consumer stalled, bound {}",
            cfg.memory_bound()
        );
        // The pieces after the first were read ahead.
        assert!(stalled > cfg.piece, "{stalled} B read ahead");
        while let Some(chunk) = get.rx.recv().await {
            out.extend_from_slice(&chunk.unwrap());
            // Slow consumer: the read-ahead stays bounded.
            let ahead = read.load(Ordering::SeqCst) - out.len() as u64;
            assert!(
                ahead <= cfg.memory_bound(),
                "{ahead} B ahead of the consumer"
            );
        }
        assert_eq!(out, file);
        eu.close().await;
    })
    .await;
}

/// A range that fails at the requestor fails the download; the streams of
/// the other ranges are released.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ranges_a_failing_range_fails_the_download() {
    within(async {
        let file = content(16 * MIB as usize, 7);
        let name = sha3(&file);
        let req = Requestor::with_backend(Files {
            files: HashMap::from([(name.clone(), file)]),
            read: Default::default(),
            fail_from: Some(9 * MIB + 100),
        })
        .await;
        let eu = exe_unit(req.r);
        let record = VerifiedRecord::verify(&eu.local_record().await.unwrap()).unwrap();
        let session = eu.connect_to(req.admit(record.to_bytes())).await.unwrap();
        let get = session
            .get_ranges(req.r0, name.clone(), 0, Some(name), ranges(4, MIB))
            .await
            .unwrap();
        let mut got = 0u64;
        let mut get = get;
        let err = loop {
            match get.rx.recv().await {
                Some(Ok(chunk)) => got += chunk.len() as u64,
                Some(Err(e)) => break e,
                None => panic!("the download ended without an error"),
            }
        };
        assert!(matches!(err, DataError::Transfer(_)), "{err:?}");
        assert!(got <= 9 * MIB + 100, "{got} B handed on");
        assert!(get.rx.recv().await.is_none(), "nothing after the error");
        all_slots_free(&req, &record).await;
        eu.close().await;
    })
    .await;
}

/// R2 with ranges: a published file whose content changed fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ranges_url_hash_mismatch_fails_the_download() {
    within(async {
        let file = content(6 * MIB as usize + 3, 8);
        let url_hash = sha3(b"the file as it was published");
        let req = Requestor::start(HashMap::from([(url_hash.clone(), file)])).await;
        let eu = exe_unit(req.r);
        let session = eu
            .connect_to(req.admit(&eu.local_record().await.unwrap()))
            .await
            .unwrap();
        let get = session
            .get_ranges(req.r0, url_hash.clone(), 0, Some(url_hash), ranges(4, MIB))
            .await
            .unwrap();
        match read_all(get).await {
            Err(DataError::Integrity(msg)) => assert!(msg.contains("does not match"), "{msg}"),
            other => panic!(
                "expected an integrity error, got {:?}",
                other.map(|v| v.len())
            ),
        }
        eu.close().await;
    })
    .await;
}

/// Dropping a download of ranges resets all its streams.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ranges_cancel_mid_transfer() {
    within(async {
        let file = content(64 * MIB as usize, 9);
        let req = Requestor::start(HashMap::from([("big".to_string(), file)])).await;
        let eu = exe_unit(req.r);
        let record = VerifiedRecord::verify(&eu.local_record().await.unwrap()).unwrap();
        let session = eu.connect_to(req.admit(record.to_bytes())).await.unwrap();
        for _ in 0..5 {
            let mut get = session
                .get_ranges(req.r0, "big".into(), 0, None, ranges(8, MIB))
                .await
                .unwrap();
            get.rx.recv().await.unwrap().unwrap();
            drop(get);
        }
        all_slots_free(&req, &record).await;
        eu.close().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn throughput_64_mib_ranges() {
    within(async {
        let file = content(64 * 1024 * 1024, 4);
        let name = sha3(&file);
        let req = Requestor::start(HashMap::from([(name.clone(), file.clone())])).await;
        let eu = exe_unit(req.r);
        let session = eu
            .connect_to(req.admit(&eu.local_record().await.unwrap()))
            .await
            .unwrap();
        let started = Instant::now();
        let get = session
            .get_ranges(req.r0, name.clone(), 0, Some(name), RangeConfig::default())
            .await
            .unwrap();
        let got = read_all(get).await.unwrap();
        let secs = started.elapsed().as_secs_f64();
        assert_eq!(got.len(), file.len());
        eprintln!(
            "64 MiB as ranges over loopback in {:.2} s ({:.0} MB/s)",
            secs,
            file.len() as f64 / secs / 1e6
        );
        eu.close().await;
    })
    .await;
}
