//! Wire format of data streams.
//!
//! A data stream is a golem-p2p application stream. Its opener writes the
//! [`PREAMBLE`] once, then both sides exchange frames:
//!
//! ```text
//! frame = len:u32be kind:u8 payload[len-1]     (len counts kind and payload)
//!
//! kind  name    direction            payload        limit
//! 0x01  OPEN    opener -> acceptor   JSON Open      16 KiB, first frame, once
//! 0x02  ACCEPT  acceptor -> opener   JSON Accept    16 KiB, first frame back
//! 0x03  DATA    sender of the bytes  raw bytes      1 B to 1 MiB
//! 0x04  END     sender of the bytes  JSON End       1 KiB, after the last DATA
//! 0x05  ERROR   either               JSON Error     2 KiB, ends the stream
//! 0x06  DONE    acceptor -> opener   JSON Done      1 KiB (uploads)
//! ```
//!
//! `Get`: the opener sends `PREAMBLE OPEN FIN`, the acceptor answers
//! `ACCEPT DATA* END FIN` or `ERROR FIN`. Header frames are JSON so that
//! fields can be added with `#[serde(default)]`; `DATA` is raw.

use std::io;

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use golem_p2p::iroh::endpoint::{ReadError, VarInt, WriteError};
use golem_p2p::NodeId;

/// `0xD7 'G' 'D' version`. A yagna GSB stream starts with a big-endian frame
/// length of at most 64 MiB, so its first byte is never above `0x04`: an
/// endpoint that reads only GSB streams (the ExeUnit's, [`crate::exeunit`])
/// resets a data stream instead of misreading it.
pub const PREAMBLE: [u8; 4] = [0xD7, b'G', b'D', 0x01];
pub const PROTOCOL_VERSION: u16 = 1;
pub const MAX_HEADER_FRAME: usize = 16 * 1024;
pub const MAX_DATA_FRAME: usize = 1024 * 1024;
pub const DEFAULT_DATA_FRAME: usize = 256 * 1024;
const MAX_END_FRAME: usize = 1024;
const MAX_ERROR_FRAME: usize = 2048;
const MAX_DONE_FRAME: usize = 1024;
/// Longest text of an `ERROR` frame.
pub const MAX_ERROR_MESSAGE: usize = 1024;
/// gftp names: a SHA3-256 hex digest, or 65 random characters for uploads.
pub const MAX_NAME_LEN: usize = 128;

pub const KIND_OPEN: u8 = 0x01;
pub const KIND_ACCEPT: u8 = 0x02;
pub const KIND_DATA: u8 = 0x03;
pub const KIND_END: u8 = 0x04;
pub const KIND_ERROR: u8 = 0x05;
pub const KIND_DONE: u8 = 0x06;

/// QUIC application error codes used to reset data streams: golem-p2p's
/// where they fit, data channel codes from 0x100.
pub mod codes {
    use golem_p2p::iroh::endpoint::VarInt;
    pub use golem_p2p::wire::codes::{CANCELLED, PROTOCOL, TIMED_OUT};

    pub const NOT_ADMITTED: VarInt = VarInt::from_u32(0x100);
    pub const BUSY: VarInt = VarInt::from_u32(0x101);
}

/// `node` as `0x…` hex in JSON.
mod node_hex {
    use golem_p2p::NodeId;
    use serde::{de::Error, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(id: &NodeId, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&id.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<NodeId, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(D::Error::custom)
    }
}

/// What the opener asks for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case")]
pub enum Open {
    /// Read the gftp-published file `name` of node `node`.
    Get {
        #[serde(with = "node_hex")]
        node: NodeId,
        name: String,
        #[serde(default)]
        offset: u64,
        /// `None`: to the end.
        #[serde(default)]
        length: Option<u64>,
    },
    /// Write to the gftp upload `name` of node `node` (not served yet).
    Put {
        #[serde(with = "node_hex")]
        node: NodeId,
        name: String,
        #[serde(default)]
        size: Option<u64>,
    },
}

const KNOWN_OPS: &[&str] = &["get", "put"];

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Accept {
    /// Get: the whole file's size.
    #[serde(default)]
    pub size: Option<u64>,
    /// Get: the first byte sent.
    #[serde(default)]
    pub offset: u64,
    /// Get: how many bytes follow.
    #[serde(default)]
    pub length: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct End {
    pub bytes: u64,
    /// Hex SHA3-256 over the `DATA` bytes of this stream.
    pub sha3_256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Done {
    pub bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ErrorCode {
    Unsupported,
    NotAdmitted,
    NotFound,
    BadRequest,
    Busy,
    Integrity,
    Io,
    ActivityEnded,
    Timeout,
    Internal,
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorFrame {
    pub code: ErrorCode,
    pub message: String,
}

impl ErrorFrame {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        let mut message = message.into();
        if message.len() > MAX_ERROR_MESSAGE {
            let mut end = MAX_ERROR_MESSAGE;
            while !message.is_char_boundary(end) {
                end -= 1;
            }
            message.truncate(end);
        }
        ErrorFrame { code, message }
    }
}

impl std::fmt::Display for ErrorFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}: {}", self.code, self.message)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    Open(Open),
    Accept(Accept),
    Data(Bytes),
    End(End),
    Error(ErrorFrame),
    Done(Done),
}

#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("stream error: {0}")]
    Io(io::Error),
    #[error("stream ended in the middle of a frame")]
    Truncated,
    #[error("empty frame")]
    Empty,
    #[error("unknown frame kind {0:#04x}")]
    UnknownKind(u8),
    #[error("frame of kind {kind:#04x} with {len} B exceeds its limit")]
    TooLarge { kind: u8, len: usize },
    #[error("malformed frame: {0}")]
    Malformed(String),
    /// An `OPEN` this side does not know; answered with `ERROR unsupported`.
    #[error("unsupported request {0:?}")]
    UnsupportedOp(String),
}

impl FrameError {
    /// The code the peer reset or stopped the stream with, if it did.
    pub fn reset_code(&self) -> Option<VarInt> {
        match self {
            FrameError::Io(e) => reset_code(e),
            _ => None,
        }
    }
}

impl From<io::Error> for FrameError {
    fn from(e: io::Error) -> Self {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            FrameError::Truncated
        } else {
            FrameError::Io(e)
        }
    }
}

/// The code of a stream reset (read side) or stop (write side) in an I/O
/// error of a golem-p2p stream.
pub fn reset_code(e: &io::Error) -> Option<VarInt> {
    let inner = e.get_ref()?;
    if let Some(ReadError::Reset(code)) = inner.downcast_ref::<ReadError>() {
        return Some(*code);
    }
    if let Some(WriteError::Stopped(code)) = inner.downcast_ref::<WriteError>() {
        return Some(*code);
    }
    None
}

/// Whether `name` can be a gftp name: 1 to 128 ASCII letters and digits.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn limit(kind: u8) -> Result<usize, FrameError> {
    Ok(match kind {
        KIND_OPEN | KIND_ACCEPT => MAX_HEADER_FRAME,
        KIND_DATA => MAX_DATA_FRAME,
        KIND_END => MAX_END_FRAME,
        KIND_ERROR => MAX_ERROR_FRAME,
        KIND_DONE => MAX_DONE_FRAME,
        other => return Err(FrameError::UnknownKind(other)),
    })
}

fn json<T: serde::de::DeserializeOwned>(payload: &[u8]) -> Result<T, FrameError> {
    serde_json::from_slice(payload).map_err(|e| FrameError::Malformed(e.to_string()))
}

fn decode_open(payload: &[u8]) -> Result<Open, FrameError> {
    // An op this side does not know is not malformed: a newer peer may ask
    // for it, and gets `ERROR unsupported`.
    let value: serde_json::Value = json(payload)?;
    match value.get("op").and_then(|op| op.as_str()) {
        Some(op) if !KNOWN_OPS.contains(&op) => {
            return Err(FrameError::UnsupportedOp(op.chars().take(64).collect()))
        }
        _ => {}
    }
    serde_json::from_value(value).map_err(|e| FrameError::Malformed(e.to_string()))
}

impl Frame {
    fn decode(kind: u8, payload: Bytes) -> Result<Frame, FrameError> {
        Ok(match kind {
            KIND_OPEN => Frame::Open(decode_open(&payload)?),
            KIND_ACCEPT => Frame::Accept(json(&payload)?),
            KIND_DATA => Frame::Data(payload),
            KIND_END => Frame::End(json(&payload)?),
            KIND_ERROR => Frame::Error(json(&payload)?),
            KIND_DONE => Frame::Done(json(&payload)?),
            other => return Err(FrameError::UnknownKind(other)),
        })
    }

    fn kind(&self) -> u8 {
        match self {
            Frame::Open(_) => KIND_OPEN,
            Frame::Accept(_) => KIND_ACCEPT,
            Frame::Data(_) => KIND_DATA,
            Frame::End(_) => KIND_END,
            Frame::Error(_) => KIND_ERROR,
            Frame::Done(_) => KIND_DONE,
        }
    }

    fn payload(&self) -> Bytes {
        let json = match self {
            Frame::Data(bytes) => return bytes.clone(),
            Frame::Open(v) => serde_json::to_vec(v),
            Frame::Accept(v) => serde_json::to_vec(v),
            Frame::End(v) => serde_json::to_vec(v),
            Frame::Error(v) => serde_json::to_vec(v),
            Frame::Done(v) => serde_json::to_vec(v),
        };
        // Plain structs with string keys: encoding cannot fail.
        Bytes::from(json.expect("frame encoding"))
    }
}

/// Reads one frame. `None` if the stream ended cleanly before a frame
/// started. The buffer is allocated for what the length prefix claims, which
/// is checked against the kind's limit (at most 1 MiB) first.
pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<Frame>, FrameError> {
    let mut len = [0u8; 4];
    if r.read(&mut len[..1]).await.map_err(FrameError::Io)? == 0 {
        return Ok(None);
    }
    r.read_exact(&mut len[1..]).await?;
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 {
        return Err(FrameError::Empty);
    }
    let kind = r.read_u8().await?;
    let payload_len = len - 1;
    if payload_len > limit(kind)? {
        return Err(FrameError::TooLarge {
            kind,
            len: payload_len,
        });
    }
    if kind == KIND_DATA && payload_len == 0 {
        return Err(FrameError::Malformed("empty DATA frame".into()));
    }
    let mut payload = vec![0u8; payload_len];
    r.read_exact(&mut payload).await?;
    Frame::decode(kind, Bytes::from(payload)).map(Some)
}

fn header(kind: u8, payload_len: usize) -> [u8; 5] {
    let len = (payload_len as u32 + 1).to_be_bytes();
    [len[0], len[1], len[2], len[3], kind]
}

/// Writes one frame. Refuses (`InvalidInput`) a frame over its limit.
pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, frame: &Frame) -> io::Result<()> {
    let kind = frame.kind();
    let payload = frame.payload();
    let over = limit(kind).map(|max| payload.len() > max).unwrap_or(true);
    if over || (kind == KIND_DATA && payload.is_empty()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("frame of kind {kind:#04x} with {} B", payload.len()),
        ));
    }
    w.write_all(&header(kind, payload.len())).await?;
    w.write_all(&payload).await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The ExeUnit's endpoint refuses GSB frames above 64 MiB
    /// (`crate::exeunit`, `MAX_GSB_FRAME`).
    #[test]
    fn preamble_is_never_a_gsb_length() {
        assert!(u32::from_be_bytes(PREAMBLE) as usize > 64 * 1024 * 1024);
    }

    fn node() -> NodeId {
        NodeId::from_bytes([0xab; 20])
    }

    async fn round_trip(frame: Frame) -> Frame {
        let (mut a, mut b) = tokio::io::duplex(4 * 1024 * 1024);
        write_frame(&mut a, &frame).await.unwrap();
        drop(a);
        let back = read_frame(&mut b).await.unwrap().unwrap();
        assert!(read_frame(&mut b).await.unwrap().is_none());
        back
    }

    #[tokio::test]
    async fn frames_round_trip() {
        let frames = vec![
            Frame::Open(Open::Get {
                node: node(),
                name: "abc".into(),
                offset: 5,
                length: Some(7),
            }),
            Frame::Open(Open::Put {
                node: node(),
                name: "x".into(),
                size: None,
            }),
            Frame::Accept(Accept {
                size: Some(10),
                offset: 0,
                length: Some(10),
            }),
            Frame::Data(Bytes::from(vec![1u8; MAX_DATA_FRAME])),
            Frame::End(End {
                bytes: 10,
                sha3_256: "00".repeat(32),
            }),
            Frame::Error(ErrorFrame::new(ErrorCode::NotFound, "no such file")),
            Frame::Done(Done { bytes: 3 }),
        ];
        for frame in frames {
            assert_eq!(round_trip(frame.clone()).await, frame);
        }
    }

    #[test]
    fn open_json() {
        let open = Open::Get {
            node: node(),
            name: "abc".into(),
            offset: 0,
            length: None,
        };
        let json = serde_json::to_string(&open).unwrap();
        assert_eq!(
            json,
            format!(
                r#"{{"op":"get","node":"{}","name":"abc","offset":0,"length":null}}"#,
                node()
            )
        );
        // Defaults and unknown fields.
        let with_extra = format!(
            r#"{{"op":"get","node":"{}","name":"abc","future":[1,2]}}"#,
            node()
        );
        assert_eq!(decode_open(with_extra.as_bytes()).unwrap(), open);
        // A request kind of a later version.
        let later = r#"{"op":"batch-events","activityId":"a"}"#;
        assert!(matches!(
            decode_open(later.as_bytes()),
            Err(FrameError::UnsupportedOp(op)) if op == "batch-events"
        ));
        // Malformed.
        for bad in [
            r#"{"op":"get"}"#,
            r#"{"node":"0x00","name":"a"}"#,
            r#"{"op":"get","node":"zz","name":"a"}"#,
            "not json",
        ] {
            assert!(
                matches!(decode_open(bad.as_bytes()), Err(FrameError::Malformed(_))),
                "{bad}"
            );
        }
        // Unknown error codes of a later version.
        let e: ErrorFrame = serde_json::from_str(r#"{"code":"quota","message":"x"}"#).unwrap();
        assert_eq!(e.code, ErrorCode::Unknown);
    }

    async fn read_raw(bytes: Vec<u8>) -> Result<Option<Frame>, FrameError> {
        let (mut a, mut b) = tokio::io::duplex(4 * 1024 * 1024);
        a.write_all(&bytes).await.unwrap();
        drop(a);
        read_frame(&mut b).await
    }

    fn raw(kind: u8, payload_len: usize) -> Vec<u8> {
        let mut v = header(kind, payload_len).to_vec();
        v.resize(5 + payload_len, b' ');
        v
    }

    #[tokio::test]
    async fn frame_limits() {
        for (kind, max) in [
            (KIND_OPEN, MAX_HEADER_FRAME),
            (KIND_ACCEPT, MAX_HEADER_FRAME),
            (KIND_DATA, MAX_DATA_FRAME),
            (KIND_END, MAX_END_FRAME),
            (KIND_ERROR, MAX_ERROR_FRAME),
            (KIND_DONE, MAX_DONE_FRAME),
        ] {
            // Only the prefix is sent: the limit is checked before the payload.
            let over = header(kind, max + 1).to_vec();
            assert!(
                matches!(read_raw(over).await, Err(FrameError::TooLarge { len, .. }) if len == max + 1),
                "kind {kind}"
            );
        }
        // A DATA frame at the limit is read.
        assert!(matches!(
            read_raw(raw(KIND_DATA, MAX_DATA_FRAME)).await,
            Ok(Some(Frame::Data(d))) if d.len() == MAX_DATA_FRAME
        ));
        // Writing over the limit is refused.
        let (mut a, _b) = tokio::io::duplex(64);
        let big = Frame::Data(Bytes::from(vec![0u8; MAX_DATA_FRAME + 1]));
        assert!(write_frame(&mut a, &big).await.is_err());
        assert!(write_frame(&mut a, &Frame::Data(Bytes::new()))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn bad_frames() {
        assert!(matches!(
            read_raw(raw(0x07, 1)).await,
            Err(FrameError::UnknownKind(0x07))
        ));
        assert!(matches!(
            read_raw(raw(0x00, 1)).await,
            Err(FrameError::UnknownKind(0x00))
        ));
        assert!(matches!(
            read_raw(vec![0, 0, 0, 0]).await,
            Err(FrameError::Empty)
        ));
        assert!(matches!(
            read_raw(header(KIND_DATA, 0).to_vec()).await,
            Err(FrameError::Malformed(_))
        ));
        // Truncated: in the prefix, before the kind, in the payload.
        for bytes in [vec![0, 0], vec![0, 0, 0, 9], {
            let mut v = raw(KIND_DATA, 100);
            v.truncate(50);
            v
        }] {
            assert!(matches!(read_raw(bytes).await, Err(FrameError::Truncated)));
        }
        // Clean end before a frame.
        assert!(read_raw(vec![]).await.unwrap().is_none());
    }

    #[test]
    fn names() {
        assert!(valid_name(&"a1".repeat(32)));
        assert!(valid_name(&"Z".repeat(MAX_NAME_LEN)));
        for bad in ["", "a/b", "../x", "a b", "ä", "a.b"] {
            assert!(!valid_name(bad), "{bad}");
        }
        assert!(!valid_name(&"a".repeat(MAX_NAME_LEN + 1)));
    }

    #[test]
    fn error_message_is_bounded() {
        let e = ErrorFrame::new(ErrorCode::Io, "é".repeat(MAX_ERROR_MESSAGE));
        assert!(e.message.len() <= MAX_ERROR_MESSAGE);
        assert!(serde_json::to_vec(&e).unwrap().len() <= MAX_ERROR_FRAME);
    }
}
