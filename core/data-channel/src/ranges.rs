//! A download as byte ranges on parallel streams, delivered in order.
//!
//! One QUIC stream carries at most its receive window (1.25 MB) per round
//! trip, about 34 MB/s at 37 ms. A file larger than one piece is therefore
//! read as pieces of `piece` bytes, each a `Get` with `offset`/`length` on a
//! stream of its own, at most `streams` of them at a time:
//!
//! * a piece takes one of `streams` slots before it is opened and gives it
//!   back only after its last byte was handed on, so at most `streams`
//!   pieces are held at once and memory stays below `streams × piece` bytes
//!   however slow the consumer is;
//! * the pieces after the one being handed on are read into memory as they
//!   arrive, so that their streams keep moving;
//! * each piece is checked against its own `END` (byte count and SHA3-256),
//!   and the whole download, when it starts at 0, against the hash in the
//!   gftp URL;
//! * an error in any piece fails the download, and the streams of the other
//!   pieces are reset.
//!
//! The first piece is opened alone: its `ACCEPT` tells the file size. A file
//! that fits in one piece is a plain single-stream download.

use std::sync::Arc;

use bytes::Bytes;
use futures::future::BoxFuture;
use sha3::{Digest, Sha3_256};
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;

use crate::client::{DataError, GetStream, OpenError};
use crate::proto::DEFAULT_DATA_FRAME;

/// Streams of one download, and the size of its pieces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RangeConfig {
    /// Pieces open at a time (streams). 1: one stream for the whole file.
    pub streams: usize,
    /// Bytes per piece; files up to this size use one stream.
    pub piece: u64,
}

impl RangeConfig {
    /// Measured on a 33 ms path (gftp file, direct): 4 streams about twice
    /// one stream (63 against 30-32 MiB/s), 8 streams no faster than 4.
    pub const DEFAULT_STREAMS: usize = 4;
    /// Measured as above: 32 MiB files 1.5 times faster than on one stream;
    /// 4 MiB pieces no faster than 8 MiB ones.
    pub const DEFAULT_PIECE: u64 = 8 * 1024 * 1024;

    /// The most bytes a download holds in memory beyond its streams' QUIC
    /// windows.
    pub fn memory_bound(&self) -> u64 {
        self.streams.max(1) as u64 * self.piece
    }
}

impl Default for RangeConfig {
    fn default() -> Self {
        RangeConfig {
            streams: Self::DEFAULT_STREAMS,
            piece: Self::DEFAULT_PIECE,
        }
    }
}

/// Opens a `Get` of `length` bytes at `offset` and resolves after `ACCEPT`.
/// `buffer` is the capacity, in frames, of the returned stream's channel.
/// `url_hash` applies only if the range is the whole file.
pub(crate) trait OpenRange: Send + Sync + 'static {
    fn open(
        &self,
        offset: u64,
        length: u64,
        url_hash: Option<String>,
        buffer: usize,
    ) -> BoxFuture<'static, Result<GetStream, OpenError>>;
}

/// Frames of a piece, so that a whole piece fits in its channel when the
/// sender uses the default frame size (smaller frames only slow it down).
fn buffer_for(length: u64) -> usize {
    (length / DEFAULT_DATA_FRAME as u64).min(4096) as usize + 2
}

/// Aborts the opening of a piece that is dropped before it was used.
struct Opening(JoinHandle<Result<GetStream, OpenError>>);

impl Drop for Opening {
    fn drop(&mut self) {
        self.0.abort();
    }
}

enum PieceStream {
    Ready(GetStream),
    Opening(Opening),
}

struct Piece {
    offset: u64,
    length: u64,
    stream: PieceStream,
    /// Given back when the piece was handed on.
    slot: OwnedSemaphorePermit,
}

impl PieceStream {
    async fn accepted(self, offset: u64) -> Result<GetStream, DataError> {
        let stream = match self {
            PieceStream::Ready(stream) => Ok(stream),
            PieceStream::Opening(mut opening) => match (&mut opening.0).await {
                Ok(result) => result,
                Err(_) => Err(OpenError::Unavailable("data endpoint closed".into())),
            },
        };
        stream.map_err(|e| DataError::Transfer(format!("range at {offset}: {e}")))
    }
}

/// Downloads from `offset` to the end of the file as pieces (see the module
/// documentation). Resolves after the first piece's `ACCEPT`; errors before
/// it mean the requestor did not accept the download.
pub(crate) async fn get_ranges<O: OpenRange>(
    opener: O,
    offset: u64,
    url_hash: Option<String>,
    cfg: RangeConfig,
) -> Result<GetStream, OpenError> {
    let streams = cfg.streams.max(1);
    let piece = cfg.piece.max(1);
    let first = opener.open(offset, piece, url_hash.clone(), 2).await?;
    let size = first.size;
    let total = size - offset;
    if first.length >= total {
        // The whole rest of the file: a plain download (`open` applied the
        // URL hash if this is the whole file).
        return Ok(first);
    }
    if first.length != piece {
        return Err(OpenError::Unavailable(format!(
            "the requestor accepted {} B of a {piece} B range",
            first.length
        )));
    }
    let (tx, rx) = mpsc::channel(2);
    let url_hash = url_hash.filter(|_| offset == 0);
    tokio::spawn(assemble(
        Arc::new(opener),
        first,
        size,
        piece,
        streams,
        url_hash,
        tx,
    ));
    Ok(GetStream {
        size,
        offset,
        length: total,
        rx,
    })
}

async fn assemble<O: OpenRange>(
    opener: Arc<O>,
    first: GetStream,
    size: u64,
    piece: u64,
    streams: usize,
    url_hash: Option<String>,
    tx: mpsc::Sender<Result<Bytes, DataError>>,
) {
    let start = first.offset;
    let slots = Arc::new(Semaphore::new(streams));
    let (queue_tx, mut queue) = mpsc::channel::<Piece>(streams);
    let Ok(slot) = slots.clone().try_acquire_owned() else {
        return;
    };
    let first = Piece {
        offset: start,
        length: first.length,
        stream: PieceStream::Ready(first),
        slot,
    };
    if queue_tx.try_send(first).is_err() {
        return;
    }
    // Opens the other pieces in order, each as soon as a slot is free; the
    // openings run concurrently.
    let opening = {
        let slots = slots.clone();
        tokio::spawn(async move {
            let mut at = start + piece;
            while at < size {
                let length = piece.min(size - at);
                let Ok(slot) = slots.clone().acquire_owned().await else {
                    return;
                };
                let open = opener.open(at, length, None, buffer_for(length));
                let next = Piece {
                    offset: at,
                    length,
                    stream: PieceStream::Opening(Opening(tokio::spawn(open))),
                    slot,
                };
                if queue_tx.send(next).await.is_err() {
                    return;
                }
                at += length;
            }
        })
    };
    let result = tokio::select! {
        result = forward(&mut queue, &tx, start, size, url_hash) => result,
        _ = tx.closed() => Err(DataError::Transfer("cancelled".into())),
    };
    slots.close();
    opening.abort();
    // Dropping the queued pieces resets their streams.
    drop(queue);
    if let Err(e) = result {
        let _ = tx.send(Err(e)).await;
    }
}

/// Hands on the pieces in order; checks each piece's extent and byte count
/// (its stream checked `END`) and the whole file against `url_hash`.
async fn forward(
    queue: &mut mpsc::Receiver<Piece>,
    tx: &mpsc::Sender<Result<Bytes, DataError>>,
    start: u64,
    size: u64,
    url_hash: Option<String>,
) -> Result<(), DataError> {
    let mut whole = url_hash.as_ref().map(|_| Sha3_256::new());
    let mut at = start;
    while at < size {
        let Piece {
            offset,
            length,
            stream,
            slot,
        } = queue
            .recv()
            .await
            .ok_or_else(|| DataError::Transfer("data endpoint closed".into()))?;
        let mut stream = stream.accepted(offset).await?;
        if (stream.size, stream.offset, stream.length) != (size, offset, length) {
            return Err(DataError::Integrity(format!(
                "the requestor answered {} B at {} of a {} B file for the range of {length} B \
                 at {offset} of a {size} B file: the file changed after it was published",
                stream.length, stream.offset, stream.size
            )));
        }
        let mut got = 0u64;
        while let Some(chunk) = stream.rx.recv().await {
            let chunk = chunk?;
            got += chunk.len() as u64;
            if let Some(h) = &mut whole {
                h.update(&chunk);
            }
            tx.send(Ok(chunk))
                .await
                .map_err(|_| DataError::Transfer("cancelled".into()))?;
        }
        if got != length {
            return Err(DataError::Transfer(format!(
                "range at {offset}: {got} of {length} B"
            )));
        }
        at += length;
        // The next piece may be opened.
        drop(slot);
    }
    if let (Some(expected), Some(h)) = (url_hash, whole) {
        let sha3 = crate::hex_sha3(h);
        if !expected.eq_ignore_ascii_case(&sha3) {
            return Err(DataError::Integrity(format!(
                "content hash {sha3} does not match the hash in the URL: \
                 the file changed after it was published"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::FutureExt;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::Mutex;
    use std::time::Duration;

    /// Serves ranges of a file from memory, in frames of `frame` bytes,
    /// through channels as the client's streams do (the sender stops when
    /// the channel is full). Records what was opened and sent.
    #[derive(Clone)]
    struct Mem {
        file: Bytes,
        frame: usize,
        /// Bytes put into channels so far, over all pieces.
        sent: Arc<AtomicU64>,
        opened: Arc<Mutex<Vec<(u64, u64)>>>,
        /// Ranges currently being sent (not yet ended).
        open_now: Arc<AtomicUsize>,
        max_open: Arc<AtomicUsize>,
        /// A piece at this offset fails after half its bytes.
        fail_at: Option<u64>,
        /// A piece at this offset is refused at opening.
        refuse_at: Option<u64>,
        /// The size the requestor reports for pieces after the first.
        later_size: Option<u64>,
        /// Delay of each frame of the piece at offset 0.
        slow_first: Option<Duration>,
    }

    impl Mem {
        fn new(file: Bytes) -> Self {
            Mem {
                file,
                frame: DEFAULT_DATA_FRAME,
                sent: Default::default(),
                opened: Default::default(),
                open_now: Default::default(),
                max_open: Default::default(),
                fail_at: None,
                refuse_at: None,
                later_size: None,
                slow_first: None,
            }
        }
    }

    impl OpenRange for Mem {
        fn open(
            &self,
            offset: u64,
            length: u64,
            url_hash: Option<String>,
            buffer: usize,
        ) -> BoxFuture<'static, Result<GetStream, OpenError>> {
            let m = self.clone();
            async move {
                if m.refuse_at == Some(offset) {
                    return Err(OpenError::Busy);
                }
                m.opened.lock().unwrap().push((offset, length));
                let size = m.file.len() as u64;
                let length = length.min(size - offset);
                let reported = if offset > 0 {
                    m.later_size.unwrap_or(size)
                } else {
                    size
                };
                let data = m.file.slice(offset as usize..(offset + length) as usize);
                let (tx, rx) = mpsc::channel(buffer);
                let n = m.open_now.fetch_add(1, Ordering::SeqCst) + 1;
                m.max_open.fetch_max(n, Ordering::SeqCst);
                tokio::spawn(async move {
                    let whole = offset == 0 && length == size;
                    let mut sent = 0usize;
                    for chunk in data.chunks(m.frame) {
                        if m.fail_at == Some(offset) && sent >= data.len() / 2 {
                            let _ = tx.send(Err(DataError::Transfer("reset".into()))).await;
                            m.open_now.fetch_sub(1, Ordering::SeqCst);
                            return;
                        }
                        if let (0, Some(d)) = (offset, m.slow_first) {
                            tokio::time::sleep(d).await;
                        }
                        if tx.send(Ok(data.slice_ref(chunk))).await.is_err() {
                            m.open_now.fetch_sub(1, Ordering::SeqCst);
                            return;
                        }
                        sent += chunk.len();
                        m.sent.fetch_add(chunk.len() as u64, Ordering::SeqCst);
                    }
                    if let (true, Some(expected)) = (whole, url_hash) {
                        if expected != hex::encode(Sha3_256::digest(&data)) {
                            let _ = tx.send(Err(DataError::Integrity("URL".into()))).await;
                        }
                    }
                    m.open_now.fetch_sub(1, Ordering::SeqCst);
                });
                Ok(GetStream {
                    size: reported,
                    offset,
                    length,
                    rx,
                })
            }
            .boxed()
        }
    }

    fn content(len: usize) -> Bytes {
        Bytes::from(
            (0..len)
                .map(|i| (i % 251) as u8 ^ (i >> 12) as u8)
                .collect::<Vec<_>>(),
        )
    }

    fn sha3(data: &[u8]) -> String {
        hex::encode(Sha3_256::digest(data))
    }

    async fn read_all(mut get: GetStream) -> Result<Vec<u8>, DataError> {
        let mut out = Vec::new();
        while let Some(chunk) = get.rx.recv().await {
            out.extend_from_slice(&chunk?);
        }
        Ok(out)
    }

    const MIB: u64 = 1024 * 1024;

    fn cfg(streams: usize, piece: u64) -> RangeConfig {
        RangeConfig { streams, piece }
    }

    #[tokio::test]
    async fn pieces_in_order() {
        let file = content(10 * MIB as usize + 12345);
        let m = Mem::new(file.clone());
        let get = get_ranges(m.clone(), 0, Some(sha3(&file)), cfg(4, MIB))
            .await
            .unwrap();
        assert_eq!(
            (get.size, get.offset, get.length),
            (file.len() as u64, 0, file.len() as u64)
        );
        assert_eq!(read_all(get).await.unwrap(), file);
        let opened = m.opened.lock().unwrap().clone();
        assert_eq!(opened.len(), 11);
        assert_eq!(opened[0], (0, MIB));
        assert_eq!(opened[10], (10 * MIB, 12345));
        assert!(m.max_open.load(Ordering::SeqCst) <= 4);
        assert!(m.max_open.load(Ordering::SeqCst) >= 2, "pieces in parallel");

        // From an offset: no URL hash, the rest of the file.
        let get = get_ranges(m.clone(), 3 * MIB + 5, Some(sha3(b"x")), cfg(3, MIB))
            .await
            .unwrap();
        assert_eq!(get.length, file.len() as u64 - 3 * MIB - 5);
        assert_eq!(read_all(get).await.unwrap(), &file[3 * MIB as usize + 5..]);
    }

    /// The first piece is slow and the others are fast: they wait in memory,
    /// in order.
    #[tokio::test]
    async fn order_with_a_slow_first_piece() {
        let file = content(6 * MIB as usize);
        let mut m = Mem::new(file.clone());
        m.slow_first = Some(Duration::from_millis(5));
        let get = get_ranges(m, 0, Some(sha3(&file)), cfg(4, MIB))
            .await
            .unwrap();
        assert_eq!(read_all(get).await.unwrap(), file);
    }

    #[tokio::test]
    async fn small_file_is_one_stream() {
        let file = content(MIB as usize);
        let m = Mem::new(file.clone());
        let get = get_ranges(m.clone(), 0, Some(sha3(&file)), cfg(8, MIB))
            .await
            .unwrap();
        assert_eq!(read_all(get).await.unwrap(), file);
        assert_eq!(m.opened.lock().unwrap().clone(), vec![(0, MIB)]);
        // One stream applies the URL hash itself.
        let get = get_ranges(m, 0, Some(sha3(b"other")), cfg(8, MIB))
            .await
            .unwrap();
        assert!(matches!(read_all(get).await, Err(DataError::Integrity(_))));
    }

    /// A consumer that does not read: no more than `streams` pieces are
    /// fetched into memory.
    #[tokio::test]
    async fn bounded_memory_with_a_slow_consumer() {
        let file = content(64 * MIB as usize);
        let m = Mem::new(file.clone());
        let c = cfg(4, MIB);
        let mut get = get_ranges(m.clone(), 0, Some(sha3(&file)), c)
            .await
            .unwrap();
        // Take one frame, then stop reading for a while.
        let mut out = get.rx.recv().await.unwrap().unwrap().to_vec();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let sent = m.sent.load(Ordering::SeqCst);
        assert!(
            sent <= c.memory_bound() + 4 * m.frame as u64,
            "{sent} B fetched with the consumer stalled"
        );
        assert!(m.opened.lock().unwrap().len() <= c.streams);
        // Reading on gets all of it, in order.
        while let Some(chunk) = get.rx.recv().await {
            out.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(out, file);
        assert!(m.max_open.load(Ordering::SeqCst) <= c.streams);
    }

    #[tokio::test]
    async fn a_failing_range_fails_the_download() {
        let file = content(8 * MIB as usize);
        let mut m = Mem::new(file.clone());
        m.fail_at = Some(5 * MIB);
        let get = get_ranges(m.clone(), 0, Some(sha3(&file)), cfg(4, MIB))
            .await
            .unwrap();
        match read_all(get).await {
            Err(DataError::Transfer(msg)) => assert!(msg.contains("reset"), "{msg}"),
            other => panic!(
                "expected a transfer error, got {:?}",
                other.map(|v| v.len())
            ),
        }
        // The other pieces' streams were dropped.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(m.open_now.load(Ordering::SeqCst), 0);

        // A piece refused at opening, after the first was accepted.
        let mut m = Mem::new(file.clone());
        m.refuse_at = Some(2 * MIB);
        let get = get_ranges(m, 0, None, cfg(4, MIB)).await.unwrap();
        match read_all(get).await {
            Err(DataError::Transfer(msg)) => assert!(msg.contains("busy"), "{msg}"),
            other => panic!(
                "expected a transfer error, got {:?}",
                other.map(|v| v.len())
            ),
        }
    }

    #[tokio::test]
    async fn hash_mismatch_is_detected() {
        let file = content(5 * MIB as usize + 1);
        let m = Mem::new(file.clone());
        let get = get_ranges(m, 0, Some(sha3(b"as published")), cfg(4, MIB))
            .await
            .unwrap();
        match read_all(get).await {
            Err(DataError::Integrity(msg)) => assert!(msg.contains("does not match"), "{msg}"),
            other => panic!(
                "expected an integrity error, got {:?}",
                other.map(|v| v.len())
            ),
        }
    }

    #[tokio::test]
    async fn file_changed_between_pieces() {
        let file = content(5 * MIB as usize);
        let mut m = Mem::new(file);
        m.later_size = Some(6 * MIB);
        let get = get_ranges(m, 0, None, cfg(4, MIB)).await.unwrap();
        assert!(matches!(read_all(get).await, Err(DataError::Integrity(_))));
    }

    /// Dropping the download drops every piece.
    #[tokio::test]
    async fn cancel_drops_all_pieces() {
        let file = content(32 * MIB as usize);
        let m = Mem::new(file);
        let mut get = get_ranges(m.clone(), 0, None, cfg(4, MIB)).await.unwrap();
        get.rx.recv().await.unwrap().unwrap();
        drop(get);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(m.open_now.load(Ordering::SeqCst), 0);
        let opened = m.opened.lock().unwrap().len();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            m.opened.lock().unwrap().len(),
            opened,
            "no pieces opened after the cancel"
        );
    }
}
