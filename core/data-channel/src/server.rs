//! The acceptor of data streams: a requestor serves `Get` from the files
//! gftp published, through a [`FileBackend`]. Not used by this yagna.
//! Generic over the byte streams so it is tested without golem-p2p or yagna.
//!
//! The caller has read and checked the preamble and found the admission; it
//! applies the returned [`Outcome`] to the QUIC stream (finish or reset).

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures::future::BoxFuture;
use futures::{stream, StreamExt};
use sha3::{Digest, Sha3_256};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Semaphore;
use tokio::time::timeout;

use golem_p2p::iroh::endpoint::VarInt;
use golem_p2p::{Connection, NodeId, RecvStream, SendStream, VerifiedRecord};

use crate::admission::{AdmissionKind, AdmissionRef, Admissions};
use crate::proto::{
    codes, read_frame, valid_name, write_frame, Accept, End, ErrorCode, ErrorFrame, Frame,
    FrameError, Open,
};

#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
pub enum BackendError {
    /// No such published file (gftp: no handler bound for the name).
    #[error("not found")]
    NotFound,
    #[error("{0}")]
    Io(String),
    #[error("{0}")]
    Internal(String),
}

impl BackendError {
    fn code(&self) -> ErrorCode {
        match self {
            BackendError::NotFound => ErrorCode::NotFound,
            BackendError::Io(_) => ErrorCode::Io,
            BackendError::Internal(_) => ErrorCode::Internal,
        }
    }
}

/// The files a node serves; for gftp, over the local GSB, called as
/// `caller` (the agreement's provider, as gftp over GSB would see it).
/// Reads only.
pub trait FileBackend: Send + Sync + 'static {
    /// Size of the published file `name`.
    fn metadata(&self, caller: NodeId, name: &str)
        -> BoxFuture<'static, Result<u64, BackendError>>;
    /// Exactly `len` bytes at `offset`, or an error.
    fn read(
        &self,
        caller: NodeId,
        name: &str,
        offset: u64,
        len: u32,
    ) -> BoxFuture<'static, Result<Bytes, BackendError>>;
}

#[derive(Clone, Debug)]
pub struct Limits {
    /// For the `OPEN` frame after the stream arrived.
    pub open_timeout: Duration,
    /// For each backend call and each frame written.
    pub progress_timeout: Duration,
    /// Bytes per backend read and per `DATA` frame.
    pub chunk_size: u32,
    /// Backend reads in flight per stream.
    pub pipeline: usize,
    /// Bytes read from the backend and not yet written, across all streams.
    pub buffer_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            open_timeout: Duration::from_secs(10),
            progress_timeout: Duration::from_secs(60),
            chunk_size: crate::proto::DEFAULT_DATA_FRAME as u32,
            pipeline: 8,
            buffer_bytes: 64 * 1024 * 1024,
        }
    }
}

/// What the caller does with the QUIC stream after [`Server::serve`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Finish the send side.
    Finished,
    /// Reset the send side and stop the receive side with this code.
    Reset(VarInt),
}

pub struct Server {
    backend: Arc<dyn FileBackend>,
    limits: Limits,
    /// One permit per `chunk_size` bytes of `buffer_bytes`.
    chunks: Arc<Semaphore>,
}

/// How a `Get` ended, for the log.
enum Served {
    Done { bytes: u64 },
    Refused(ErrorFrame),
    Aborted(VarInt, &'static str),
}

impl Server {
    pub fn new(backend: Arc<dyn FileBackend>, limits: Limits) -> Self {
        let permits = (limits.buffer_bytes / limits.chunk_size.max(1) as usize).max(1);
        Server {
            backend,
            limits,
            chunks: Arc::new(Semaphore::new(permits)),
        }
    }

    /// Serves one data stream of an admitted endpoint, after the preamble.
    /// `local_ids` are the identities this node serves files for.
    pub async fn serve<R, W>(
        &self,
        recv: &mut R,
        send: &mut W,
        admission: &AdmissionRef,
        local_ids: &[NodeId],
    ) -> Outcome
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let a = &admission.admission;
        let served = match admission.try_stream() {
            None => Served::Refused(ErrorFrame::new(ErrorCode::Busy, "too many data streams")),
            Some(_permit) => self.serve_open(recv, send, a.provider, local_ids).await,
        };
        let refusal = match served {
            Served::Done { bytes } => {
                log::debug!(
                    "Data channel: served {} B to {} (activity {})",
                    bytes,
                    a.subject,
                    a.activity_id
                );
                return Outcome::Finished;
            }
            Served::Aborted(code, why) => {
                log::debug!(
                    "Data channel: stream of {} (activity {}) aborted: {}",
                    a.subject,
                    a.activity_id,
                    why
                );
                return Outcome::Reset(code);
            }
            Served::Refused(e) => e,
        };
        log::debug!(
            "Data channel: refused a stream of {} (activity {}): {}",
            a.subject,
            a.activity_id,
            refusal
        );
        self.write(send, &Frame::Error(refusal)).await
    }

    async fn write<W: AsyncWrite + Unpin>(&self, send: &mut W, frame: &Frame) -> Outcome {
        match timeout(self.limits.progress_timeout, write_frame(send, frame)).await {
            Ok(Ok(())) => Outcome::Finished,
            Ok(Err(_)) => Outcome::Reset(codes::CANCELLED),
            Err(_) => Outcome::Reset(codes::TIMED_OUT),
        }
    }

    async fn serve_open<R, W>(
        &self,
        recv: &mut R,
        send: &mut W,
        caller: NodeId,
        local_ids: &[NodeId],
    ) -> Served
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let open = match timeout(self.limits.open_timeout, read_frame(recv)).await {
            Err(_) => return Served::Aborted(codes::TIMED_OUT, "no OPEN in time"),
            Ok(Ok(Some(Frame::Open(open)))) => open,
            Ok(Err(FrameError::UnsupportedOp(op))) => {
                return Served::Refused(ErrorFrame::new(
                    ErrorCode::Unsupported,
                    format!("unsupported request {op:?}"),
                ))
            }
            Ok(Ok(_)) => return Served::Aborted(codes::PROTOCOL, "first frame is not OPEN"),
            Ok(Err(_)) => return Served::Aborted(codes::PROTOCOL, "bad OPEN frame"),
        };
        match open {
            Open::Get {
                node,
                name,
                offset,
                length,
            } => {
                if !local_ids.contains(&node) {
                    return Served::Refused(ErrorFrame::new(
                        ErrorCode::NotFound,
                        format!("{node} is not served here"),
                    ));
                }
                if !valid_name(&name) {
                    return Served::Refused(ErrorFrame::new(ErrorCode::BadRequest, "invalid name"));
                }
                self.get(send, caller, name, offset, length).await
            }
            Open::Put { .. } => Served::Refused(ErrorFrame::new(
                ErrorCode::Unsupported,
                "uploads are not served over the data channel",
            )),
        }
    }

    async fn get<W: AsyncWrite + Unpin>(
        &self,
        send: &mut W,
        caller: NodeId,
        name: String,
        offset: u64,
        length: Option<u64>,
    ) -> Served {
        let progress = self.limits.progress_timeout;
        let size = match timeout(progress, self.backend.metadata(caller, &name)).await {
            Err(_) => return Served::Refused(ErrorFrame::new(ErrorCode::Timeout, "metadata")),
            Ok(Err(e)) => return Served::Refused(ErrorFrame::new(e.code(), e.to_string())),
            Ok(Ok(size)) => size,
        };
        if offset > size {
            return Served::Refused(ErrorFrame::new(
                ErrorCode::BadRequest,
                format!("offset {offset} is beyond the file size {size}"),
            ));
        }
        let length = length.map_or(size - offset, |l| l.min(size - offset));
        let accept = Frame::Accept(Accept {
            size: Some(size),
            offset,
            length: Some(length),
        });
        match self.write(send, &accept).await {
            Outcome::Finished => {}
            Outcome::Reset(code) => return Served::Aborted(code, "writing ACCEPT"),
        }

        let chunk = self.limits.chunk_size as u64;
        let end = offset + length;
        let ranges = (0..)
            .map(move |i| offset + i * chunk)
            .take_while(move |o| *o < end)
            .map(move |o| (o, chunk.min(end - o)));
        let backend = self.backend.clone();
        let chunks = self.chunks.clone();
        // Reads run ahead of the writes by at most `pipeline` chunks, each
        // holding a permit of the global buffer until it is written.
        let mut reads = stream::iter(ranges)
            .map(move |(o, n)| {
                let read = backend.read(caller, &name, o, n as u32);
                let chunks = chunks.clone();
                async move {
                    let permit = chunks.acquire_owned().await.ok();
                    (permit, o, n, timeout(progress, read).await)
                }
            })
            .buffered(self.limits.pipeline.max(1));

        let mut hasher = Sha3_256::new();
        let mut sent = 0u64;
        while let Some((_permit, o, n, read)) = reads.next().await {
            let data = match read {
                Err(_) => return Served::Refused(ErrorFrame::new(ErrorCode::Timeout, "read")),
                Ok(Err(e)) => return Served::Refused(ErrorFrame::new(e.code(), e.to_string())),
                Ok(Ok(data)) => data,
            };
            if data.len() as u64 != n {
                return Served::Refused(ErrorFrame::new(
                    ErrorCode::Io,
                    format!("read {} B at {o} instead of {n} B", data.len()),
                ));
            }
            hasher.update(&data);
            match self.write(send, &Frame::Data(data)).await {
                Outcome::Finished => sent += n,
                Outcome::Reset(code) => return Served::Aborted(code, "writing DATA"),
            }
        }
        let end = Frame::End(End {
            bytes: sent,
            sha3_256: crate::hex_sha3(hasher),
        });
        match self.write(send, &end).await {
            Outcome::Finished => Served::Done { bytes: sent },
            Outcome::Reset(code) => Served::Aborted(code, "writing END"),
        }
    }
}

const DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

/// Serves a data stream whose preamble was read: the endpoint must be
/// admitted and its record must still list exactly the vouched identity.
/// `local_ids` are the identities of this node.
pub async fn serve_admitted(
    server: &Server,
    admissions: &Admissions,
    conn: &Connection,
    peer: &VerifiedRecord,
    mut send: SendStream,
    mut recv: RecvStream,
    local_ids: &[NodeId],
) {
    let endpoint = conn.remote_endpoint_id();
    let admission = match admissions.get(&endpoint, Instant::now()) {
        Some(admission) if admission.admission.kind == AdmissionKind::Files => admission,
        _ => {
            log::debug!(
                "Data channel: stream of {:?} refused, endpoint not admitted for files",
                peer.identities()
            );
            let _ = send.reset(codes::NOT_ADMITTED);
            let _ = recv.stop(codes::NOT_ADMITTED);
            return;
        }
    };
    // A record update must not add identities: golem-p2p would route our
    // own calls to them over this connection.
    if peer.identities() != [admission.admission.subject] {
        log::warn!(
            "Data channel: endpoint of {} now lists {:?}; admission dropped",
            admission.admission.subject,
            peer.identities()
        );
        admissions.remove(&endpoint);
        conn.close();
        return;
    }
    match server
        .serve(&mut recv, &mut send, &admission, local_ids)
        .await
    {
        Outcome::Finished => {
            let _ = send.finish();
            // Kept until the peer has read it, as golem-p2p's own replies.
            let _ = timeout(DRAIN_TIMEOUT, send.stopped()).await;
        }
        Outcome::Reset(code) => {
            let _ = send.reset(code);
            let _ = recv.stop(code);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admission::{Admission, STREAMS_PER_ENDPOINT};
    use crate::proto::{KIND_DATA, PREAMBLE};
    use futures::FutureExt;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Instant, SystemTime};
    use tokio::io::{AsyncWriteExt, DuplexStream};

    /// Files in memory; `gate` makes reads wait; reads are counted.
    #[derive(Default)]
    struct MemBackend {
        files: HashMap<String, Bytes>,
        gate: Option<Arc<Semaphore>>,
        issued: Arc<AtomicUsize>,
        in_flight: Arc<AtomicUsize>,
        max_in_flight: Arc<AtomicUsize>,
        stall_metadata: bool,
    }

    impl FileBackend for MemBackend {
        fn metadata(&self, _: NodeId, name: &str) -> BoxFuture<'static, Result<u64, BackendError>> {
            let r = self.files.get(name).map(|f| f.len() as u64);
            let stall = self.stall_metadata;
            async move {
                if stall {
                    futures::future::pending::<()>().await;
                }
                r.ok_or(BackendError::NotFound)
            }
            .boxed()
        }

        fn read(
            &self,
            _: NodeId,
            name: &str,
            offset: u64,
            len: u32,
        ) -> BoxFuture<'static, Result<Bytes, BackendError>> {
            let file = self.files.get(name).cloned();
            let gate = self.gate.clone();
            let in_flight = self.in_flight.clone();
            let max = self.max_in_flight.clone();
            self.issued.fetch_add(1, Ordering::SeqCst);
            async move {
                let n = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                max.fetch_max(n, Ordering::SeqCst);
                if let Some(gate) = gate {
                    gate.acquire().await.unwrap().forget();
                }
                in_flight.fetch_sub(1, Ordering::SeqCst);
                let file = file.ok_or(BackendError::NotFound)?;
                let (o, n) = (offset as usize, len as usize);
                if o + n > file.len() {
                    return Err(BackendError::Io("short".into()));
                }
                Ok(file.slice(o..o + n))
            }
            .boxed()
        }
    }

    fn me() -> NodeId {
        NodeId::from_bytes([0xaa; 20])
    }

    fn admission() -> AdmissionRef {
        let t = Admissions::default();
        let ep = golem_p2p::iroh::SecretKey::generate().public();
        let now = SystemTime::now();
        t.admit(
            Admission {
                kind: crate::admission::AdmissionKind::Files,
                activity_id: "act".into(),
                requestor: me(),
                provider: NodeId::from_bytes([2; 20]),
                subject: NodeId::from_bytes([3; 20]),
                endpoint: ep,
                until: now + Duration::from_secs(600),
            },
            now,
            Instant::now(),
        )
        .unwrap();
        t.get(&ep, Instant::now()).unwrap()
    }

    fn file(len: usize) -> Bytes {
        Bytes::from((0..len).map(|i| (i * 7 % 251) as u8).collect::<Vec<_>>())
    }

    fn sha3(data: &[u8]) -> String {
        hex::encode(Sha3_256::digest(data))
    }

    /// The opener's half of a stream: requests, then reads the answer.
    struct Opener {
        tx: DuplexStream,
        rx: DuplexStream,
    }

    /// Connects a server to an opener with `window` bytes of buffer per
    /// direction, as a QUIC stream window would.
    fn serve_in_background(
        server: Arc<Server>,
        admission: AdmissionRef,
        window: usize,
    ) -> (Opener, tokio::task::JoinHandle<Outcome>) {
        let (client_tx, mut server_rx) = tokio::io::duplex(window);
        let (mut server_tx, client_rx) = tokio::io::duplex(window);
        let task = tokio::spawn(async move {
            let outcome = server
                .serve(&mut server_rx, &mut server_tx, &admission, &[me()])
                .await;
            if outcome == Outcome::Finished {
                server_tx.shutdown().await.unwrap();
            }
            outcome
        });
        (
            Opener {
                tx: client_tx,
                rx: client_rx,
            },
            task,
        )
    }

    impl Opener {
        async fn open(&mut self, open: Open) {
            write_frame(&mut self.tx, &Frame::Open(open)).await.unwrap();
            self.tx.shutdown().await.unwrap();
        }

        async fn frames(&mut self) -> Vec<Frame> {
            let mut out = Vec::new();
            while let Some(f) = read_frame(&mut self.rx).await.unwrap() {
                out.push(f);
            }
            out
        }
    }

    fn get(name: &str, offset: u64, length: Option<u64>) -> Open {
        Open::Get {
            node: me(),
            name: name.into(),
            offset,
            length,
        }
    }

    fn server(backend: MemBackend, limits: Limits) -> Arc<Server> {
        Arc::new(Server::new(Arc::new(backend), limits))
    }

    fn backend_with(name: &str, data: Bytes) -> MemBackend {
        let mut b = MemBackend::default();
        b.files.insert(name.into(), data);
        b
    }

    /// ACCEPT, the DATA bytes joined, END.
    fn split(frames: Vec<Frame>) -> (Accept, Vec<u8>, End) {
        let mut it = frames.into_iter();
        let accept = match it.next() {
            Some(Frame::Accept(a)) => a,
            other => panic!("expected ACCEPT, got {other:?}"),
        };
        let mut data = Vec::new();
        for f in it {
            match f {
                Frame::Data(d) => data.extend_from_slice(&d),
                Frame::End(end) => return (accept, data, end),
                other => panic!("unexpected {other:?}"),
            }
        }
        panic!("no END");
    }

    #[tokio::test]
    async fn get_whole_file() {
        let data = file(1_000_000);
        let s = server(backend_with("abc", data.clone()), Limits::default());
        let (mut o, task) = serve_in_background(s, admission(), 1 << 20);
        o.open(get("abc", 0, None)).await;
        let (accept, got, end) = split(o.frames().await);
        assert_eq!(
            accept,
            Accept {
                size: Some(1_000_000),
                offset: 0,
                length: Some(1_000_000)
            }
        );
        assert_eq!(got, data);
        assert_eq!(end.bytes, 1_000_000);
        assert_eq!(end.sha3_256, sha3(&data));
        assert_eq!(task.await.unwrap(), Outcome::Finished);
    }

    #[tokio::test]
    async fn get_range_and_empty_tail() {
        let data = file(700_000);
        let s = server(backend_with("abc", data.clone()), Limits::default());
        let (mut o, _) = serve_in_background(s.clone(), admission(), 1 << 20);
        o.open(get("abc", 300_000, Some(300_001))).await;
        let (accept, got, end) = split(o.frames().await);
        assert_eq!(accept.offset, 300_000);
        assert_eq!(accept.length, Some(300_001));
        assert_eq!(got, &data[300_000..600_001]);
        assert_eq!(end.sha3_256, sha3(&data[300_000..600_001]));

        // A length past the end is clipped.
        let (mut o, _) = serve_in_background(s.clone(), admission(), 1 << 20);
        o.open(get("abc", 600_000, Some(1 << 30))).await;
        let (accept, got, _) = split(o.frames().await);
        assert_eq!(accept.length, Some(100_000));
        assert_eq!(got, &data[600_000..]);

        // At the end: no DATA, END of nothing.
        let (mut o, _) = serve_in_background(s, admission(), 1 << 20);
        o.open(get("abc", 700_000, None)).await;
        let (accept, got, end) = split(o.frames().await);
        assert_eq!(accept.length, Some(0));
        assert!(got.is_empty());
        assert_eq!(end.sha3_256, sha3(b""));
    }

    async fn error_of(s: Arc<Server>, open: Open) -> ErrorFrame {
        let (mut o, task) = serve_in_background(s, admission(), 1 << 20);
        o.open(open).await;
        let frames = o.frames().await;
        assert_eq!(task.await.unwrap(), Outcome::Finished);
        match &frames[..] {
            [Frame::Error(e)] => e.clone(),
            other => panic!("expected one ERROR, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn refusals() {
        let s = server(backend_with("abc", file(10)), Limits::default());
        let e = error_of(s.clone(), get("abc", 11, None)).await;
        assert_eq!(e.code, ErrorCode::BadRequest);
        let e = error_of(s.clone(), get("nope", 0, None)).await;
        assert_eq!(e.code, ErrorCode::NotFound);
        let e = error_of(s.clone(), get("../etc", 0, None)).await;
        assert_eq!(e.code, ErrorCode::BadRequest);
        let other = Open::Get {
            node: NodeId::from_bytes([9; 20]),
            name: "abc".into(),
            offset: 0,
            length: None,
        };
        assert_eq!(error_of(s.clone(), other).await.code, ErrorCode::NotFound);
        let put = Open::Put {
            node: me(),
            name: "abc".into(),
            size: Some(1),
        };
        assert_eq!(error_of(s, put).await.code, ErrorCode::Unsupported);
    }

    #[tokio::test]
    async fn unknown_request_and_bad_frames() {
        let s = server(backend_with("abc", file(10)), Limits::default());

        // An op of a later version: ERROR unsupported.
        let (mut o, task) = serve_in_background(s.clone(), admission(), 1 << 20);
        let payload = br#"{"op":"batch-events"}"#;
        let mut raw = ((payload.len() + 1) as u32).to_be_bytes().to_vec();
        raw.push(crate::proto::KIND_OPEN);
        raw.extend_from_slice(payload);
        o.tx.write_all(&raw).await.unwrap();
        o.tx.shutdown().await.unwrap();
        assert!(matches!(
            &o.frames().await[..],
            [Frame::Error(ErrorFrame {
                code: ErrorCode::Unsupported,
                ..
            })]
        ));
        assert_eq!(task.await.unwrap(), Outcome::Finished);

        // First frame not OPEN, unknown kind, a second preamble, nothing.
        for bytes in [
            vec![0, 0, 0, 2, KIND_DATA, b'x'],
            vec![0, 0, 0, 1, 0x09],
            PREAMBLE.to_vec(),
            vec![],
        ] {
            let (mut o, task) = serve_in_background(s.clone(), admission(), 1 << 20);
            o.tx.write_all(&bytes).await.unwrap();
            o.tx.shutdown().await.unwrap();
            assert_eq!(task.await.unwrap(), Outcome::Reset(codes::PROTOCOL));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn open_timeout() {
        let s = server(backend_with("abc", file(10)), Limits::default());
        let (_o, task) = serve_in_background(s, admission(), 1 << 20);
        assert_eq!(task.await.unwrap(), Outcome::Reset(codes::TIMED_OUT));
    }

    #[tokio::test(start_paused = true)]
    async fn backend_timeout() {
        let mut b = backend_with("abc", file(10));
        b.stall_metadata = true;
        let s = server(b, Limits::default());
        let e = error_of(s, get("abc", 0, None)).await;
        assert_eq!(e.code, ErrorCode::Timeout);
    }

    /// A reader that stops reading: the server stops writing, no more reads
    /// than the pipeline are issued, and after the progress timeout the
    /// stream is reset.
    #[tokio::test(start_paused = true)]
    async fn backpressure_and_progress_timeout() {
        let b = backend_with("abc", file(64 * 1024 * 1024));
        let issued = b.issued.clone();
        let limits = Limits {
            chunk_size: 64 * 1024,
            ..Limits::default()
        };
        let s = server(b, limits.clone());
        let window = 256 * 1024;
        let (mut o, task) = serve_in_background(s, admission(), window);
        o.open(get("abc", 0, None)).await;
        // Read only the ACCEPT, then nothing.
        assert!(matches!(
            read_frame(&mut o.rx).await.unwrap(),
            Some(Frame::Accept(_))
        ));
        tokio::time::sleep(Duration::from_secs(1)).await;
        // About a window of frames sent, plus the pipeline read ahead: not
        // the 1024 chunks of the file.
        let chunks = window / limits.chunk_size as usize;
        let n = issued.load(Ordering::SeqCst);
        assert!(n <= chunks + limits.pipeline + 2, "{n} reads issued");
        assert_eq!(
            task.await.unwrap(),
            Outcome::Reset(codes::TIMED_OUT),
            "progress timeout"
        );
    }

    /// The pipeline keeps several reads in flight against a slow backend.
    #[tokio::test]
    async fn reads_are_pipelined() {
        let mut b = backend_with("abc", file(4 * 1024 * 1024));
        let gate = Arc::new(Semaphore::new(0));
        b.gate = Some(gate.clone());
        let max = b.max_in_flight.clone();
        let s = server(b, Limits::default());
        let (mut o, task) = serve_in_background(s, admission(), 8 << 20);
        o.open(get("abc", 0, None)).await;
        while max.load(Ordering::SeqCst) < 8 {
            tokio::task::yield_now().await;
        }
        gate.add_permits(1000);
        let (_, got, _) = split(o.frames().await);
        assert_eq!(got.len(), 4 * 1024 * 1024);
        assert_eq!(max.load(Ordering::SeqCst), 8);
        assert_eq!(task.await.unwrap(), Outcome::Finished);
    }

    #[tokio::test]
    async fn stream_cap() {
        let mut b = backend_with("abc", file(10));
        b.stall_metadata = true;
        let s = server(b, Limits::default());
        let a = admission();
        let mut held = Vec::new();
        for _ in 0..STREAMS_PER_ENDPOINT {
            let (mut o, task) = serve_in_background(s.clone(), a.clone(), 1 << 20);
            o.open(get("abc", 0, None)).await;
            held.push((o, task));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        let (mut o, task) = serve_in_background(s, a, 1 << 20);
        assert!(matches!(
            &o.frames().await[..],
            [Frame::Error(ErrorFrame {
                code: ErrorCode::Busy,
                ..
            })]
        ));
        assert_eq!(task.await.unwrap(), Outcome::Finished);
    }

    #[tokio::test]
    async fn file_changed_under_the_server() {
        let mut b = backend_with("abc", file(10));
        // Metadata says 1 MB, reads find 10 B.
        b.files.insert("big".into(), file(10));
        struct Lying(MemBackend);
        impl FileBackend for Lying {
            fn metadata(
                &self,
                _: NodeId,
                _: &str,
            ) -> BoxFuture<'static, Result<u64, BackendError>> {
                async { Ok(1_000_000) }.boxed()
            }
            fn read(
                &self,
                c: NodeId,
                n: &str,
                o: u64,
                l: u32,
            ) -> BoxFuture<'static, Result<Bytes, BackendError>> {
                self.0.read(c, n, o, l)
            }
        }
        let s = Arc::new(Server::new(Arc::new(Lying(b)), Limits::default()));
        let (mut o, _) = serve_in_background(s, admission(), 1 << 20);
        o.open(get("big", 0, None)).await;
        let frames = o.frames().await;
        assert!(matches!(frames.first(), Some(Frame::Accept(_))));
        assert!(matches!(
            frames.last(),
            Some(Frame::Error(ErrorFrame {
                code: ErrorCode::Io,
                ..
            }))
        ));
    }
}
