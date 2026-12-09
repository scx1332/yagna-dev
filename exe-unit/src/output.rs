use std::pin::Pin;

use futures::future::poll_fn;
use futures::Sink;
use tokio::io::AsyncReadExt;
use ya_client_model::activity::{CaptureFormat, CaptureMode, CapturePart, CommandOutput};

use crate::message::{EventSender, RuntimeEvent};
use crate::output::stream::MAX_EVENT_OUTPUT;

pub(crate) mod stream;

const MAX_CAPTURE_BYTES: usize = 4 * 1024 * 1024;

/// Forwards the output of a process as events, reading only when the batch's
/// output stream takes more: a full stream leaves the pipe full and so holds
/// the process back.
pub(crate) async fn forward_output<F, R>(read: R, tx: &EventSender, f: F)
where
    F: Fn(Vec<u8>) -> RuntimeEvent + 'static,
    R: tokio::io::AsyncRead + 'static,
{
    let mut tx = tx.clone();
    let mut read = Box::pin(read);
    let mut buf = vec![0u8; MAX_EVENT_OUTPUT];
    loop {
        if poll_fn(|cx| Pin::new(&mut tx).poll_ready(cx))
            .await
            .is_err()
        {
            log::error!("Error forwarding output: the ExeUnit is gone");
            return;
        }
        let len = match read.read(&mut buf).await {
            Ok(0) => return,
            Ok(len) => len,
            Err(e) => {
                log::error!("Error reading output: {}", e);
                return;
            }
        };
        if Pin::new(&mut tx)
            .start_send(f(buf[..len].to_vec()))
            .is_err()
        {
            log::error!("Error forwarding output: the ExeUnit is gone");
            return;
        }
    }
}

pub(crate) struct CapturedOutput {
    pub stream: bool,
    stream_remaining: Option<usize>,
    pub format: CaptureFormat,
    head: CaptureBuffer,
    tail: CaptureBuffer,
    /// Start of a UTF-8 character split between two writes of a `Str` stream.
    partial: Vec<u8>,
}

impl CapturedOutput {
    pub fn all() -> Self {
        CapturedOutput {
            stream: true,
            stream_remaining: None,
            format: CaptureFormat::default(),
            head: CaptureBuffer::all(),
            tail: CaptureBuffer::discard(),
            partial: Vec::new(),
        }
    }

    pub fn discard() -> Self {
        CapturedOutput {
            stream: false,
            stream_remaining: None,
            format: CaptureFormat::default(),
            head: CaptureBuffer::discard(),
            tail: CaptureBuffer::discard(),
            partial: Vec::new(),
        }
    }

    pub fn output(&self) -> Option<CommandOutput> {
        let head = self.head.as_slice().unwrap_or(&[]);
        let tail = self.tail.as_slice().unwrap_or(&[]);
        let mut output = head.to_vec();
        output.extend_from_slice(tail);

        if output.is_empty() {
            None
        } else {
            match self.format {
                CaptureFormat::Bin => Some(CommandOutput::Bin(output)),
                CaptureFormat::Str => vec_to_string(output).map(CommandOutput::Str),
            }
        }
    }

    pub fn output_string(&self) -> Option<String> {
        self.output().and_then(|o| match o {
            CommandOutput::Bin(b) => vec_to_string(b),
            CommandOutput::Str(s) => Some(s),
        })
    }

    pub fn write<B: AsRef<[u8]> + ?Sized>(&mut self, bytes: &B) -> Option<CommandOutput> {
        let bytes = bytes.as_ref();
        let bytes_head = self.head.write(bytes);
        let bytes_tail = self.tail.write(bytes);
        let captured = bytes_head.or(bytes_tail);
        let output = if self.stream {
            let end_idx = match &mut self.stream_remaining {
                Some(remaining) => {
                    let end_idx = bytes.len().min(*remaining);
                    *remaining -= end_idx;
                    end_idx
                }
                None => bytes.len(),
            };
            (end_idx > 0).then_some(&bytes[..end_idx])
        } else {
            captured
        };

        match self.format {
            CaptureFormat::Str if self.stream => output
                .and_then(|b| self.stream_utf8(b))
                .map(CommandOutput::Str),
            CaptureFormat::Str => {
                output.map(|b| CommandOutput::Str(String::from_utf8_lossy(b).to_string()))
            }
            CaptureFormat::Bin => output.map(|b| CommandOutput::Bin(b.to_vec())),
        }
    }

    /// Converts streamed bytes to a string, keeping back the start of a
    /// character that the next write completes.
    fn stream_utf8(&mut self, bytes: &[u8]) -> Option<String> {
        let mut data = std::mem::take(&mut self.partial);
        data.extend_from_slice(bytes);
        let keep = incomplete_utf8_tail(&data);
        self.partial = data.split_off(data.len() - keep);
        if data.is_empty() {
            return None;
        }
        Some(
            String::from_utf8(data)
                .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()),
        )
    }

    /// Streamed output kept back by [`Self::write`]: the output has ended, so
    /// it is not completed any more.
    pub fn flush(&mut self) -> Option<CommandOutput> {
        if self.partial.is_empty() {
            return None;
        }
        let rest = std::mem::take(&mut self.partial);
        Some(CommandOutput::Str(
            String::from_utf8_lossy(&rest).into_owned(),
        ))
    }
}

/// Length of an incomplete UTF-8 character at the end of `data`.
fn incomplete_utf8_tail(data: &[u8]) -> usize {
    for back in 1..=data.len().min(3) {
        let byte = data[data.len() - back];
        if byte & 0xC0 == 0x80 {
            continue;
        }
        let width = match byte {
            0xC0..=0xDF => 2,
            0xE0..=0xEF => 3,
            0xF0..=0xF7 => 4,
            _ => 1,
        };
        return if width > back { back } else { 0 };
    }
    0
}

impl From<Option<CaptureMode>> for CapturedOutput {
    fn from(maybe_mode: Option<CaptureMode>) -> Self {
        let mode = match maybe_mode {
            Some(mode) => mode,
            None => return CapturedOutput::discard(),
        };
        match mode {
            CaptureMode::AtEnd { part, format } => {
                let (head, tail) = match part {
                    Some(CapturePart::Head(limit)) => {
                        (CaptureBuffer::capped(limit), CaptureBuffer::discard())
                    }
                    Some(CapturePart::Tail(limit)) => {
                        (CaptureBuffer::discard(), CaptureBuffer::ring(limit))
                    }
                    Some(CapturePart::HeadTail(limit)) => {
                        let limit = capture_limit(limit);
                        let head_limit = limit.div_ceil(2);
                        let tail_limit = limit - head_limit;
                        (
                            CaptureBuffer::capped(head_limit),
                            CaptureBuffer::ring(tail_limit),
                        )
                    }
                    None => (CaptureBuffer::all(), CaptureBuffer::discard()),
                };

                CapturedOutput {
                    stream: false,
                    stream_remaining: None,
                    format: format.unwrap_or_default(),
                    head,
                    tail,
                    partial: Vec::new(),
                }
            }
            CaptureMode::Stream { limit, format } => CapturedOutput {
                stream: true,
                stream_remaining: limit,
                format: format.unwrap_or_default(),
                head: match limit {
                    Some(limit) => CaptureBuffer::capped(limit),
                    None => CaptureBuffer::all(),
                },
                tail: CaptureBuffer::discard(),
                partial: Vec::new(),
            },
        }
    }
}

pub(crate) enum CaptureBuffer {
    Capped(Vec<u8>, usize),
    Ring(Vec<u8>, usize),
    Discard,
}

fn capture_limit(limit: usize) -> usize {
    limit.min(MAX_CAPTURE_BYTES)
}

impl CaptureBuffer {
    pub fn all() -> Self {
        CaptureBuffer::capped(MAX_CAPTURE_BYTES)
    }

    pub fn capped(limit: usize) -> Self {
        let limit = capture_limit(limit);
        if limit == 0 {
            return CaptureBuffer::Discard;
        }
        CaptureBuffer::Capped(Vec::new(), limit)
    }

    pub fn ring(limit: usize) -> Self {
        let limit = capture_limit(limit);
        if limit == 0 {
            return CaptureBuffer::Discard;
        }
        CaptureBuffer::Ring(Vec::new(), limit)
    }

    pub fn discard() -> Self {
        CaptureBuffer::Discard
    }
}

impl CaptureBuffer {
    pub fn as_slice(&self) -> Option<&[u8]> {
        match self {
            CaptureBuffer::Capped(vec, _) => Some(vec.as_slice()),
            CaptureBuffer::Ring(vec, _) => Some(vec.as_slice()),
            CaptureBuffer::Discard => None,
        }
    }

    pub fn write<'b, B: AsRef<[u8]> + ?Sized>(&mut self, bytes: &'b B) -> Option<&'b [u8]> {
        let bytes = bytes.as_ref();
        let sz = bytes.len();
        if sz == 0 {
            return None;
        }

        match self {
            CaptureBuffer::Capped(vec, limit) => {
                let end_idx = sz.min(*limit - vec.len());
                let slice = &bytes[..end_idx];

                if slice.is_empty() {
                    None
                } else {
                    vec.extend_from_slice(slice);
                    Some(slice)
                }
            }
            CaptureBuffer::Ring(vec, limit) => {
                let len = vec.len();
                let slice = if sz > *limit {
                    &bytes[sz - *limit..]
                } else {
                    bytes
                };

                let mut end_idx = len + slice.len();
                let shift = end_idx.saturating_sub(*limit);
                let start_idx = len - shift;
                end_idx -= shift;

                vec.rotate_left(shift);
                if len < end_idx {
                    vec.extend(std::iter::repeat_n(0, end_idx - len));
                }
                vec.as_mut_slice()[start_idx..end_idx].copy_from_slice(slice);
                Some(slice)
            }
            CaptureBuffer::Discard => None,
        }
    }
}

pub(crate) fn vec_to_string(vec: Vec<u8>) -> Option<String> {
    if vec.is_empty() {
        return None;
    }
    let string = match String::from_utf8(vec) {
        Ok(utf8) => utf8,
        Err(error) => error
            .as_bytes()
            .iter()
            .map(|&c| c as char)
            .collect::<String>(),
    };
    Some(string)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_buffer() {
        let mut buf = CaptureBuffer::capped(5);
        assert_eq!(buf.as_slice(), Some(&[][..]));
        buf.write(&[]);
        assert_eq!(buf.as_slice(), Some(&[][..]));

        buf.write(&[0]);
        assert_eq!(buf.as_slice(), Some(&[0][..]));
        buf.write(&[1]);
        assert_eq!(buf.as_slice(), Some(&[0, 1][..]));
        buf.write(&[2, 3, 4, 5, 6, 7, 8, 9, 10]);
        assert_eq!(buf.as_slice(), Some(&[0, 1, 2, 3, 4][..]));
        buf.write(&[11, 12, 13, 14, 15, 16]);
        assert_eq!(buf.as_slice(), Some(&[0, 1, 2, 3, 4][..]));
    }

    #[test]
    fn ring_buffer() {
        let mut buf = CaptureBuffer::ring(5);
        assert_eq!(buf.as_slice(), Some(&[][..]));
        buf.write(&[]);
        assert_eq!(buf.as_slice(), Some(&[][..]));

        buf.write(&[0]);
        assert_eq!(buf.as_slice(), Some(&[0][..]));
        buf.write(&[1, 2, 3, 4]);
        assert_eq!(buf.as_slice(), Some(&[0, 1, 2, 3, 4][..]));
        buf.write(&[5]);
        assert_eq!(buf.as_slice(), Some(&[1, 2, 3, 4, 5][..]));
        buf.write(&[0, 0, 0]);
        assert_eq!(buf.as_slice(), Some(&[4, 5, 0, 0, 0][..]));
        buf.write(&[6, 7, 8, 9, 10][..]);
        assert_eq!(buf.as_slice(), Some(&[6, 7, 8, 9, 10][..]));
        buf.write(&[6, 7, 8, 9, 10, 11, 12, 13, 14][..]);
        assert_eq!(buf.as_slice(), Some(&[10, 11, 12, 13, 14][..]));
    }

    #[test]
    fn capture_buffers_are_lazily_allocated_and_clamped() {
        match CaptureBuffer::capped(usize::MAX) {
            CaptureBuffer::Capped(vec, limit) => {
                assert_eq!(limit, MAX_CAPTURE_BYTES);
                assert_eq!(vec.capacity(), 0);
            }
            _ => panic!("expected capped buffer"),
        }

        match CaptureBuffer::ring(usize::MAX) {
            CaptureBuffer::Ring(vec, limit) => {
                assert_eq!(limit, MAX_CAPTURE_BYTES);
                assert_eq!(vec.capacity(), 0);
            }
            _ => panic!("expected ring buffer"),
        }
    }

    #[test]
    fn head_tail_capture_limit_is_total_limit() {
        let captured = CapturedOutput::from(Some(CaptureMode::AtEnd {
            part: Some(CapturePart::HeadTail(usize::MAX)),
            format: None,
        }));

        match captured.head {
            CaptureBuffer::Capped(_, limit) => assert_eq!(limit, MAX_CAPTURE_BYTES.div_ceil(2)),
            _ => panic!("expected capped head"),
        }
        match captured.tail {
            CaptureBuffer::Ring(_, limit) => assert_eq!(limit, MAX_CAPTURE_BYTES / 2),
            _ => panic!("expected ring tail"),
        }
    }

    fn assert_default_capture_limit(captured: &CapturedOutput, stream: bool) {
        assert_eq!(captured.stream, stream);
        assert_eq!(captured.stream_remaining, None);
        match &captured.head {
            CaptureBuffer::Capped(vec, limit) => {
                assert_eq!(*limit, MAX_CAPTURE_BYTES);
                assert_eq!(vec.capacity(), 0);
            }
            _ => panic!("expected capped head"),
        }
        assert!(matches!(&captured.tail, CaptureBuffer::Discard));
    }

    #[test]
    fn no_limit_capture_modes_use_global_cap() {
        let at_end = CapturedOutput::from(Some(CaptureMode::AtEnd {
            part: None,
            format: None,
        }));
        assert_default_capture_limit(&at_end, false);

        let stream = CapturedOutput::from(Some(CaptureMode::Stream {
            limit: None,
            format: None,
        }));
        assert_default_capture_limit(&stream, true);

        let command_state = crate::state::CommandState::all();
        assert_default_capture_limit(&command_state.stdout, true);
        assert_default_capture_limit(&command_state.stderr, true);
    }

    #[test]
    fn unlimited_stream_continues_after_retention_cap() {
        let mut captured = CapturedOutput::from(Some(CaptureMode::Stream {
            limit: None,
            format: Some(CaptureFormat::Bin),
        }));
        captured.head.write(&vec![0; MAX_CAPTURE_BYTES]);

        assert_eq!(
            captured.write(&[1, 2, 3]),
            Some(CommandOutput::Bin(vec![1, 2, 3]))
        );
        assert_eq!(captured.head.as_slice().unwrap().len(), MAX_CAPTURE_BYTES);
    }

    #[test]
    fn explicit_stream_limit_is_preserved() {
        let mut captured = CapturedOutput::from(Some(CaptureMode::Stream {
            limit: Some(2),
            format: Some(CaptureFormat::Bin),
        }));

        assert_eq!(
            captured.write(&[1, 2, 3]),
            Some(CommandOutput::Bin(vec![1, 2]))
        );
        assert_eq!(captured.write(&[4]), None);
        assert_eq!(captured.output(), Some(CommandOutput::Bin(vec![1, 2])));
    }

    #[test]
    fn streamed_text_keeps_characters_split_between_writes() {
        let mut captured = CapturedOutput::from(Some(CaptureMode::Stream {
            limit: None,
            format: Some(CaptureFormat::Str),
        }));
        let text = "zażółć €😀";
        let bytes = text.as_bytes();
        let mut streamed = String::new();
        for chunk in bytes.chunks(3) {
            if let Some(CommandOutput::Str(s)) = captured.write(chunk) {
                assert!(!s.contains('\u{FFFD}'), "character broken in {:?}", s);
                streamed.push_str(&s);
            }
        }
        assert_eq!(captured.flush(), None);
        assert_eq!(streamed, text);
        assert_eq!(captured.output_string().as_deref(), Some(text));
    }

    #[test]
    fn incomplete_character_at_the_end_is_flushed() {
        let mut captured = CapturedOutput::from(Some(CaptureMode::Stream {
            limit: None,
            format: Some(CaptureFormat::Str),
        }));
        assert_eq!(
            captured.write(&[b'a', 0xE2, 0x82]),
            Some(CommandOutput::Str("a".into()))
        );
        assert_eq!(
            captured.flush(),
            Some(CommandOutput::Str("\u{FFFD}".into()))
        );
        assert_eq!(captured.flush(), None);
        // Invalid bytes in the middle are replaced as before.
        assert_eq!(
            captured.write(&[b'x', 0xFF, b'y']),
            Some(CommandOutput::Str("x\u{FFFD}y".into()))
        );
    }
}
