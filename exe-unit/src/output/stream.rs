//! The events of one batch on their way to `StreamExecBatchResults` readers.
//!
//! A batch has one [`OutputStream`]: a bounded queue of events with a cursor
//! per reader. Events reach it through the batch's `EventSender`s
//! (`crate::message::EventSender`), which wait in [`StreamGate`] while the
//! queue is full, so a slow reader slows the command down instead of growing
//! memory:
//!
//! ```text
//! runtime output -> EventSender (waits while full) -> ExeUnit actor
//!   (capture buffers, OutputStream::push) -> StreamReader -> GSB reply sink
//! ```
//!
//! Nothing is dropped while a reader is attached. Before the first reader
//! attaches, events are kept from the start of the batch, so a reader that
//! connects after `exec` returned gets the whole batch. When the queue is full
//! and nobody reads it, writers wait up to [`READER_GRACE`] for a reader:
//!
//! - if none comes, the command is not held back any more; the first
//!   [`STREAM_BUFFER_BYTES`] stay for a late reader and the output after them
//!   is dropped from the stream;
//! - if the requestor polls `GetExecBatchResults` instead of streaming, the
//!   command is not held back at all and no output is kept for a stream.
//!
//! Dropped output is never dropped silently: a reader that attaches later gets
//! a notice on stderr saying how many bytes of which stream are missing. The
//! capture buffers (`GetExecBatchResults`) get all output either way.
//! `Started` and `Finished` events are never dropped.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use chrono::NaiveDateTime;
use futures::Stream;
use tokio::time::{Instant, Sleep};

use ya_client_model::activity::{CaptureFormat, CommandOutput, RuntimeEvent, RuntimeEventKind};

/// Output bytes a batch keeps for its readers before writers have to wait.
pub(crate) const STREAM_BUFFER_BYTES: usize = 4 * 1024 * 1024;
/// How long a full stream holds the command back while nobody reads it.
pub(crate) const READER_GRACE: Duration = Duration::from_secs(10);
/// Largest output payload of one event. Below 64 KiB a binary payload costs
/// 2 bytes per byte on the GSB (flexbuffers), from 64 KiB on 4.
pub(crate) const MAX_EVENT_OUTPUT: usize = u16::MAX as usize;

/// What an output event costs besides its payload (an estimate).
const EVENT_OVERHEAD: usize = 128;
/// What `Started`, `Finished` and `Progress` events cost (an estimate).
const CONTROL_EVENT_SIZE: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Fd {
    Stdout,
    Stderr,
}

impl Fd {
    fn name(self) -> &'static str {
        match self {
            Fd::Stdout => "stdout",
            Fd::Stderr => "stderr",
        }
    }
}

// Nearly all entries are events: boxing them would only add allocations.
#[allow(clippy::large_enum_variant)]
#[derive(Clone)]
enum Entry {
    Event {
        event: RuntimeEvent,
        size: usize,
    },
    /// Output dropped from the stream, reported to readers on stderr.
    Gap {
        index: usize,
        fd: Fd,
        dropped: u64,
    },
}

impl Entry {
    fn size(&self) -> usize {
        match self {
            Entry::Event { size, .. } => *size,
            Entry::Gap { .. } => EVENT_OVERHEAD,
        }
    }
}

struct ReaderState {
    cursor: u64,
    waker: Option<Waker>,
}

struct Shared {
    batch_id: String,
    /// Capture format of each command's stderr, for gap notices.
    stderr_formats: Vec<CaptureFormat>,
    bound: usize,
    grace: Duration,

    entries: VecDeque<Entry>,
    /// Sequence number of `entries[0]`.
    first_seq: u64,
    bytes: usize,

    readers: HashMap<u64, ReaderState>,
    next_reader: u64,
    writers: Vec<Waker>,

    /// Writers wait for a reader until then.
    grace_deadline: Option<Instant>,
    /// Nobody came within the grace period: keep what fits, drop the rest.
    gave_up: bool,
    /// The requestor polls for results: keep no output for a stream.
    polled: bool,
    /// The batch is being stopped: never hold writers back again.
    released: bool,
    /// Gap entries that still count dropped bytes, by sequence number.
    gaps: HashMap<(usize, Fd), u64>,
    closed: bool,
}

impl Shared {
    fn end_seq(&self) -> u64 {
        self.first_seq + self.entries.len() as u64
    }

    fn min_cursor(&self) -> Option<u64> {
        self.readers.values().map(|r| r.cursor).min()
    }

    fn holds_writers(&self) -> bool {
        let unread = self.readers.is_empty() && (self.gave_up || self.polled);
        !(self.closed || self.released || unread || self.bytes < self.bound)
    }

    fn drops_output(&self) -> bool {
        let full = self.bytes >= self.bound;
        let no_reader = self.readers.is_empty();
        (no_reader && self.polled) || (full && (self.released || (no_reader && self.gave_up)))
    }

    fn wake_readers(&mut self) {
        for reader in self.readers.values_mut() {
            if let Some(waker) = reader.waker.take() {
                waker.wake();
            }
        }
    }

    fn wake_writers(&mut self) {
        for waker in self.writers.drain(..) {
            waker.wake();
        }
    }

    fn register_writer(&mut self, waker: &Waker) {
        if !self.writers.iter().any(|w| w.will_wake(waker)) {
            self.writers.push(waker.clone());
        }
    }

    fn push_entry(&mut self, entry: Entry) {
        self.bytes += entry.size();
        self.entries.push_back(entry);
        self.wake_readers();
    }

    fn push_output(
        &mut self,
        batch_id: &str,
        index: usize,
        timestamp: NaiveDateTime,
        fd: Fd,
        output: CommandOutput,
    ) {
        let len = output_len(&output);
        if self.drops_output() {
            self.record_gap(index, fd, len as u64);
            return;
        }
        if self.append_to_last(index, fd, &output) {
            self.bytes += len;
            return;
        }
        let kind = match fd {
            Fd::Stdout => RuntimeEventKind::StdOut(output),
            Fd::Stderr => RuntimeEventKind::StdErr(output),
        };
        let event = RuntimeEvent {
            batch_id: batch_id.to_string(),
            index,
            timestamp,
            kind,
        };
        self.push_entry(Entry::Event {
            event,
            size: len + EVENT_OVERHEAD,
        });
    }

    /// Adds output to the last event if it is output of the same kind that no
    /// reader has taken yet, so a reader that lags gets fewer, larger events.
    fn append_to_last(&mut self, index: usize, fd: Fd, output: &CommandOutput) -> bool {
        let last_seq = match self.end_seq().checked_sub(1) {
            Some(seq) if seq >= self.first_seq && !self.entries.is_empty() => seq,
            _ => return false,
        };
        if self.readers.values().any(|r| r.cursor > last_seq) {
            return false;
        }
        let (event, size) = match self.entries.back_mut() {
            Some(Entry::Event { event, size }) if event.index == index => (event, size),
            _ => return false,
        };
        let last = match (&mut event.kind, fd) {
            (RuntimeEventKind::StdOut(last), Fd::Stdout) => last,
            (RuntimeEventKind::StdErr(last), Fd::Stderr) => last,
            _ => return false,
        };
        if output_len(last) + output_len(output) > MAX_EVENT_OUTPUT {
            return false;
        }
        match (last, output) {
            (CommandOutput::Bin(last), CommandOutput::Bin(more)) => last.extend_from_slice(more),
            (CommandOutput::Str(last), CommandOutput::Str(more)) => last.push_str(more),
            _ => return false,
        }
        *size += output_len(output);
        true
    }

    fn record_gap(&mut self, index: usize, fd: Fd, dropped: u64) {
        if let Some(seq) = self.gaps.get(&(index, fd)) {
            if let Some(pos) = seq.checked_sub(self.first_seq) {
                if let Some(Entry::Gap { dropped: total, .. }) = self.entries.get_mut(pos as usize)
                {
                    *total += dropped;
                    return;
                }
            }
        }
        let seq = self.end_seq();
        self.gaps.insert((index, fd), seq);
        self.push_entry(Entry::Gap { index, fd, dropped });
    }

    fn materialize(&mut self, seq: u64, entry: Entry) -> RuntimeEvent {
        match entry {
            Entry::Event { event, .. } => event,
            Entry::Gap { index, fd, dropped } => {
                // Once read, a notice is final; later drops get a new one.
                if self.gaps.get(&(index, fd)) == Some(&seq) {
                    self.gaps.remove(&(index, fd));
                }
                let notice = format!(
                    "\n[exe-unit] {} bytes of {} were dropped from this stream: \
                     nobody was reading it and its buffer ({} bytes) was full\n",
                    dropped,
                    fd.name(),
                    self.bound
                );
                let output = match self.stderr_formats.get(index) {
                    Some(CaptureFormat::Bin) => CommandOutput::Bin(notice.into_bytes()),
                    _ => CommandOutput::Str(notice),
                };
                RuntimeEvent::stderr(self.batch_id.clone(), index, output)
            }
        }
    }

    /// Next event for a reader. The event leaves the queue once every
    /// attached reader has taken it.
    fn take(&mut self, id: u64) -> Option<RuntimeEvent> {
        let seq = self.readers.get(&id)?.cursor;
        let pos = (seq - self.first_seq) as usize;
        if pos >= self.entries.len() {
            return None;
        }
        if let Some(reader) = self.readers.get_mut(&id) {
            reader.cursor += 1;
        }

        let entry = if pos == 0 && self.min_cursor() > Some(self.first_seq) {
            let entry = self.entries.pop_front()?;
            self.first_seq += 1;
            let held = self.holds_writers();
            self.bytes -= entry.size();
            if held && !self.holds_writers() {
                self.wake_writers();
            }
            entry
        } else {
            self.entries[pos].clone()
        };
        Some(self.materialize(seq, entry))
    }

    /// Removes events every attached reader has taken.
    fn trim(&mut self) {
        let min = match self.min_cursor() {
            Some(min) => min,
            None => return,
        };
        while self.first_seq < min {
            match self.entries.pop_front() {
                Some(entry) => {
                    self.bytes -= entry.size();
                    self.first_seq += 1;
                }
                None => break,
            }
        }
    }

    /// Replaces the output kept for a reader with gap notices.
    fn discard_output(&mut self) {
        let entries = std::mem::take(&mut self.entries);
        self.bytes = 0;
        self.gaps.clear();
        for entry in entries {
            match entry {
                Entry::Event { event, size } => match event.kind {
                    RuntimeEventKind::StdOut(out) => {
                        self.record_gap(event.index, Fd::Stdout, output_len(&out) as u64)
                    }
                    RuntimeEventKind::StdErr(out) => {
                        self.record_gap(event.index, Fd::Stderr, output_len(&out) as u64)
                    }
                    RuntimeEventKind::Progress(_) => (),
                    _ => self.push_entry(Entry::Event { event, size }),
                },
                Entry::Gap { index, fd, dropped } => self.record_gap(index, fd, dropped),
            }
        }
    }
}

/// The stream of a batch's events. Owned by the batch; closes when dropped.
pub(crate) struct OutputStream {
    shared: Arc<Mutex<Shared>>,
}

impl OutputStream {
    pub fn new(batch_id: String, stderr_formats: Vec<CaptureFormat>) -> Self {
        Self::with_limits(batch_id, stderr_formats, STREAM_BUFFER_BYTES, READER_GRACE)
    }

    pub fn with_limits(
        batch_id: String,
        stderr_formats: Vec<CaptureFormat>,
        bound: usize,
        grace: Duration,
    ) -> Self {
        let shared = Shared {
            batch_id,
            stderr_formats,
            bound,
            grace,
            entries: Default::default(),
            first_seq: 0,
            bytes: 0,
            readers: Default::default(),
            next_reader: 0,
            writers: Default::default(),
            grace_deadline: None,
            gave_up: false,
            polled: false,
            released: false,
            gaps: Default::default(),
            closed: false,
        };
        OutputStream {
            shared: Arc::new(Mutex::new(shared)),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Shared> {
        lock(&self.shared)
    }

    /// Handle for the writers of this batch's events.
    pub fn gate(&self) -> StreamGate {
        StreamGate {
            shared: self.shared.clone(),
        }
    }

    /// Appends an event. Never waits: writers wait in [`StreamGate`] before
    /// they hand over an event.
    pub fn push(&self, event: RuntimeEvent) {
        let mut shared = self.lock();
        if shared.closed {
            return;
        }
        let RuntimeEvent {
            batch_id,
            index,
            timestamp,
            kind,
        } = event;
        let (fd, output) = match kind {
            RuntimeEventKind::StdOut(output) => (Fd::Stdout, output),
            RuntimeEventKind::StdErr(output) => (Fd::Stderr, output),
            kind => {
                if matches!(kind, RuntimeEventKind::Progress(_)) && shared.drops_output() {
                    return;
                }
                let event = RuntimeEvent {
                    batch_id,
                    index,
                    timestamp,
                    kind,
                };
                shared.push_entry(Entry::Event {
                    event,
                    size: CONTROL_EVENT_SIZE,
                });
                return;
            }
        };
        for part in split_output(output, MAX_EVENT_OUTPUT) {
            shared.push_output(&batch_id, index, timestamp, fd, part);
        }
    }

    /// Attaches a reader. It starts at the oldest event still kept: the start
    /// of the batch if nobody has read it yet, otherwise where the slowest
    /// attached reader (or the last one that detached) stopped.
    pub fn reader(&self) -> StreamReader {
        let mut shared = self.lock();
        let id = shared.next_reader;
        shared.next_reader += 1;
        let cursor = shared.first_seq;
        shared.readers.insert(
            id,
            ReaderState {
                cursor,
                waker: None,
            },
        );
        shared.gave_up = false;
        shared.polled = false;
        shared.grace_deadline = None;
        shared.gaps.clear();
        StreamReader {
            shared: self.shared.clone(),
            id,
        }
    }

    /// The requestor polls for results instead of streaming them: unless a
    /// reader is attached, stop holding the command back and keep no output
    /// for a stream.
    pub fn expect_no_reader(&self) {
        let mut shared = self.lock();
        if !shared.readers.is_empty() || shared.closed || shared.polled {
            return;
        }
        log::debug!(
            "Results of batch {} are polled: its output is not kept for a stream",
            shared.batch_id
        );
        shared.polled = true;
        shared.grace_deadline = None;
        shared.discard_output();
        shared.wake_writers();
    }

    /// The batch is being stopped: never hold its writers back again.
    pub fn release(&self) {
        let mut shared = self.lock();
        shared.released = true;
        shared.wake_writers();
    }
}

impl Drop for OutputStream {
    fn drop(&mut self) {
        let mut shared = self.lock();
        shared.closed = true;
        shared.entries.clear();
        shared.bytes = 0;
        shared.wake_readers();
        shared.wake_writers();
    }
}

/// Lets the writers of a batch's events wait while its stream is full.
#[derive(Clone)]
pub(crate) struct StreamGate {
    shared: Arc<Mutex<Shared>>,
}

impl StreamGate {
    /// Ready when another event may be handed over. `timer` belongs to the
    /// caller and holds its wait for a reader.
    pub fn poll_writable(
        &self,
        cx: &mut Context<'_>,
        timer: &mut Option<Pin<Box<Sleep>>>,
    ) -> Poll<()> {
        let mut shared = lock(&self.shared);
        if !shared.holds_writers() {
            *timer = None;
            return Poll::Ready(());
        }

        if shared.readers.is_empty() {
            let deadline = match shared.grace_deadline {
                Some(deadline) => deadline,
                None => {
                    log::debug!(
                        "Output stream of batch {} is full: waiting up to {:?} for a reader",
                        shared.batch_id,
                        shared.grace
                    );
                    let deadline = Instant::now() + shared.grace;
                    shared.grace_deadline = Some(deadline);
                    deadline
                }
            };
            let sleep = timer.get_or_insert_with(|| Box::pin(tokio::time::sleep_until(deadline)));
            if sleep.deadline() != deadline {
                sleep.as_mut().reset(deadline);
            }
            if sleep.as_mut().poll(cx).is_ready() {
                log::warn!(
                    "Nobody reads the output stream of batch {}: output beyond {} bytes \
                     is not kept for a stream",
                    shared.batch_id,
                    shared.bound
                );
                *timer = None;
                shared.gave_up = true;
                shared.grace_deadline = None;
                shared.wake_writers();
                return Poll::Ready(());
            }
        } else {
            *timer = None;
        }

        shared.register_writer(cx.waker());
        Poll::Pending
    }
}

/// One reader of a batch's events. Ends when the batch is gone.
pub(crate) struct StreamReader {
    shared: Arc<Mutex<Shared>>,
    id: u64,
}

impl Stream for StreamReader {
    type Item = RuntimeEvent;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let mut shared = lock(&self.shared);
        if let Some(event) = shared.take(self.id) {
            return Poll::Ready(Some(event));
        }
        if shared.closed {
            return Poll::Ready(None);
        }
        if let Some(reader) = shared.readers.get_mut(&self.id) {
            reader.waker = Some(cx.waker().clone());
        }
        Poll::Pending
    }
}

impl Drop for StreamReader {
    fn drop(&mut self) {
        let mut shared = lock(&self.shared);
        shared.readers.remove(&self.id);
        shared.trim();
        // Writers held for this reader now wait for the next one, or not at all.
        shared.wake_writers();
    }
}

fn lock(shared: &Mutex<Shared>) -> MutexGuard<'_, Shared> {
    shared.lock().unwrap_or_else(|e| e.into_inner())
}

fn output_len(output: &CommandOutput) -> usize {
    match output {
        CommandOutput::Bin(bytes) => bytes.len(),
        CommandOutput::Str(string) => string.len(),
    }
}

/// Splits output into parts of at most `max` bytes, strings at character
/// boundaries.
fn split_output(output: CommandOutput, max: usize) -> Vec<CommandOutput> {
    match output {
        CommandOutput::Bin(bytes) if bytes.len() > max => bytes
            .chunks(max)
            .map(|chunk| CommandOutput::Bin(chunk.to_vec()))
            .collect(),
        CommandOutput::Str(string) if string.len() > max => {
            let mut parts = Vec::new();
            let mut rest = string.as_str();
            while !rest.is_empty() {
                let mut end = rest.len().min(max);
                while !rest.is_char_boundary(end) {
                    end -= 1;
                }
                let (part, tail) = rest.split_at(end);
                parts.push(CommandOutput::Str(part.to_string()));
                rest = tail;
            }
            parts
        }
        output => vec![output],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::future::poll_fn;
    use futures::{FutureExt, StreamExt};

    const BOUND: usize = 1000;
    const GRACE: Duration = Duration::from_millis(200);

    fn stream() -> OutputStream {
        OutputStream::with_limits("batch".into(), vec![CaptureFormat::Str], BOUND, GRACE)
    }

    fn started() -> RuntimeEvent {
        RuntimeEvent::started(
            "batch".into(),
            0,
            ya_client_model::activity::ExeScriptCommand::Terminate {},
        )
    }

    fn finished() -> RuntimeEvent {
        RuntimeEvent::finished("batch".into(), 0, 0, None)
    }

    fn stdout(bytes: &[u8]) -> RuntimeEvent {
        RuntimeEvent::stdout("batch".into(), 0, CommandOutput::Bin(bytes.to_vec()))
    }

    /// Output too large to be merged with its neighbours.
    fn chunk(i: u8) -> RuntimeEvent {
        stdout(&vec![i; MAX_EVENT_OUTPUT])
    }

    fn writable(gate: &StreamGate, timer: &mut Option<Pin<Box<Sleep>>>) -> bool {
        poll_fn(|cx| Poll::Ready(gate.poll_writable(cx, timer).is_ready()))
            .now_or_never()
            .unwrap()
    }

    async fn wait_writable(gate: &StreamGate, timer: &mut Option<Pin<Box<Sleep>>>) {
        poll_fn(|cx| gate.poll_writable(cx, timer)).await
    }

    fn next(reader: &mut StreamReader) -> Option<RuntimeEvent> {
        reader.next().now_or_never().flatten()
    }

    fn kind(event: &RuntimeEvent) -> String {
        match &event.kind {
            RuntimeEventKind::Started { .. } => "started".into(),
            RuntimeEventKind::Finished { .. } => "finished".into(),
            RuntimeEventKind::StdOut(out) => format!("stdout {}", output_len(out)),
            RuntimeEventKind::StdErr(CommandOutput::Str(s)) => format!("stderr {}", s.trim()),
            RuntimeEventKind::StdErr(out) => format!("stderr {}", output_len(out)),
            RuntimeEventKind::Progress(_) => "progress".into(),
        }
    }

    fn drain(reader: &mut StreamReader) -> Vec<String> {
        std::iter::from_fn(|| next(reader))
            .map(|e| kind(&e))
            .collect()
    }

    #[tokio::test]
    async fn writer_waits_while_reader_lags_and_nothing_is_lost() {
        let stream = stream();
        let gate = stream.gate();
        let mut timer = None;
        let mut reader = stream.reader();

        stream.push(chunk(1));
        assert!(
            !writable(&gate, &mut timer),
            "a full stream must hold writers"
        );
        assert!(timer.is_none(), "with a reader there is no deadline");
        stream.push(chunk(2));
        stream.push(chunk(3));

        for i in 1..=3u8 {
            let event = next(&mut reader).unwrap();
            assert_eq!(event.kind, chunk(i).kind);
        }
        assert!(writable(&gate, &mut timer));
        assert!(next(&mut reader).is_none());
    }

    #[tokio::test]
    async fn full_stream_without_reader_waits_for_grace_then_reports_gap() {
        let stream = stream();
        let gate = stream.gate();
        let mut timer = None;
        // The bound counts estimated event sizes: 512 for `Started`, 128 + output.
        stream.push(started());
        stream.push(stdout(&[b'a'; 200]));
        assert!(writable(&gate, &mut timer));
        stream.push(stdout(&[b'b'; 400]));

        let waited = std::time::Instant::now();
        assert!(!writable(&gate, &mut timer));
        wait_writable(&gate, &mut timer).await;
        assert!(waited.elapsed() >= GRACE);

        // Nobody came: the output that does not fit is dropped, `Finished` is not.
        stream.push(stdout(&[b'c'; 300]));
        stream.push(stdout(&[b'd'; 200]));
        stream.push(finished());
        assert!(writable(&gate, &mut timer));

        let mut reader = stream.reader();
        let expected = format!(
            "stderr [exe-unit] 500 bytes of stdout were dropped from this stream: \
             nobody was reading it and its buffer ({} bytes) was full",
            BOUND
        );
        assert_eq!(
            drain(&mut reader),
            vec![
                "started".into(),
                "stdout 600".into(),
                expected,
                "finished".to_string()
            ]
        );
    }

    #[tokio::test]
    async fn reader_within_grace_releases_writer() {
        let stream = stream();
        let gate = stream.gate();
        let mut timer = None;
        stream.push(chunk(1));
        assert!(!writable(&gate, &mut timer));
        assert!(timer.is_some());

        let mut reader = stream.reader();
        assert!(!writable(&gate, &mut timer));
        tokio::time::sleep(GRACE * 2).await;
        assert!(!writable(&gate, &mut timer), "the grace ends with a reader");
        next(&mut reader).unwrap();
        assert!(writable(&gate, &mut timer));
    }

    #[tokio::test]
    async fn polled_batch_keeps_no_output() {
        let stream = stream();
        let gate = stream.gate();
        let mut timer = None;
        stream.push(started());
        stream.push(stdout(&[b'a'; 300]));
        stream.expect_no_reader();
        stream.push(stdout(&[b'b'; 200]));
        stream.push(RuntimeEvent::stderr(
            "batch".into(),
            0,
            CommandOutput::Str("x".into()),
        ));
        stream.push(chunk(1));
        assert!(writable(&gate, &mut timer));
        stream.push(finished());

        let mut reader = stream.reader();
        let events = drain(&mut reader);
        assert_eq!(events.len(), 4, "{:?}", events);
        assert_eq!(events[0], "started");
        assert!(events[1].contains(&format!("{} bytes of stdout", 500 + MAX_EVENT_OUTPUT)));
        assert!(events[2].contains("1 bytes of stderr"));
        assert_eq!(events[3], "finished");
    }

    #[tokio::test]
    async fn release_stops_holding_writers() {
        let stream = stream();
        let gate = stream.gate();
        let mut timer = None;
        let mut reader = stream.reader();
        stream.push(chunk(1));
        assert!(!writable(&gate, &mut timer));

        stream.release();
        assert!(writable(&gate, &mut timer));
        stream.push(chunk(2));
        stream.push(finished());
        let events = drain(&mut reader);
        assert_eq!(events[0], format!("stdout {}", MAX_EVENT_OUTPUT));
        assert!(events[1].contains(&format!("{} bytes of stdout", MAX_EVENT_OUTPUT)));
        assert_eq!(events[2], "finished");
    }

    #[tokio::test]
    async fn every_reader_gets_every_event_and_the_slowest_paces_writers() {
        let stream = stream();
        let gate = stream.gate();
        let mut timer = None;
        let mut fast = stream.reader();
        let mut slow = stream.reader();
        stream.push(started());
        stream.push(chunk(1));
        stream.push(finished());

        assert_eq!(drain(&mut fast).len(), 3);
        assert!(!writable(&gate, &mut timer), "the slow reader has not read");
        assert_eq!(drain(&mut slow).len(), 3);
        assert!(writable(&gate, &mut timer));

        // A reader that attaches later starts where the others are.
        stream.push(stdout(b"late"));
        let mut late = stream.reader();
        assert_eq!(drain(&mut late), vec!["stdout 4".to_string()]);
        assert_eq!(drain(&mut fast), vec!["stdout 4".to_string()]);
    }

    #[tokio::test]
    async fn next_reader_resumes_where_the_last_one_stopped() {
        let stream = stream();
        let mut reader = stream.reader();
        stream.push(started());
        stream.push(chunk(1));
        stream.push(chunk(2));
        stream.push(finished());
        assert_eq!(next(&mut reader).map(|e| kind(&e)), Some("started".into()));
        assert!(next(&mut reader).is_some());
        drop(reader);

        let mut reader = stream.reader();
        let rest = drain(&mut reader);
        assert_eq!(
            rest,
            vec![format!("stdout {}", MAX_EVENT_OUTPUT), "finished".into()]
        );
    }

    #[tokio::test]
    async fn closed_stream_ends_readers_and_releases_writers() {
        let stream = stream();
        let gate = stream.gate();
        let mut timer = None;
        let mut reader = stream.reader();
        stream.push(chunk(1));
        assert!(!writable(&gate, &mut timer));

        drop(stream);
        assert!(writable(&gate, &mut timer));
        assert_eq!(reader.next().await, None);
    }

    #[tokio::test]
    async fn small_output_is_merged_and_large_output_split() {
        let stream = stream();
        stream.push(stdout(b"ab"));
        stream.push(stdout(b"cd"));
        stream.push(RuntimeEvent::stdout(
            "batch".into(),
            0,
            CommandOutput::Str("text".into()),
        ));
        stream.push(stdout(&vec![7; 2 * MAX_EVENT_OUTPUT + 1]));
        let mut reader = stream.reader();

        let first = next(&mut reader).unwrap();
        assert_eq!(first.kind, stdout(b"abcd").kind);
        assert_eq!(kind(&next(&mut reader).unwrap()), "stdout 4");
        let sizes: Vec<_> = drain(&mut reader);
        assert_eq!(
            sizes,
            vec![
                format!("stdout {}", MAX_EVENT_OUTPUT),
                format!("stdout {}", MAX_EVENT_OUTPUT),
                "stdout 1".to_string()
            ]
        );
    }

    #[test]
    fn strings_are_split_at_character_boundaries() {
        let text = "aé€😀".repeat(10);
        let parts = split_output(CommandOutput::Str(text.clone()), 7);
        let mut joined = String::new();
        for part in parts {
            match part {
                CommandOutput::Str(s) => {
                    assert!(s.len() <= 7 && !s.is_empty());
                    joined.push_str(&s);
                }
                CommandOutput::Bin(_) => panic!("binary part"),
            }
        }
        assert_eq!(joined, text);
    }
}
