//! Last hop of the VPN TCP proxy: the runtime connects to a TCP port inside
//! the VM and hands over the bytes on a Unix socket (`VPN_CONNECT`).
//!
//! Wire format (ya-runtime-vm `experimental/vpn-connect`): one Unix
//! connection per TCP connection. The client sends one `ProxyOpen` frame,
//! the runtime answers one `ProxyResult` frame, then raw bytes flow both
//! ways. A frame is `len: u32 LE`, postcard bytes, CRC-32C of the postcard
//! bytes as `u32 LE`; `len` counts the postcard and CRC bytes.
//!
//! After `Connected`: `shutdown(SHUT_WR)` is a FIN to the VM side;
//! `shutdown(SHUT_RDWR)` or `close()` before reading EOF resets it. EOF is
//! the VM side's FIN, or its reset if the runtime then closes the socket
//! (a zero-length send fails, see [`hung_up`]).

use std::convert::TryFrom;
use std::net::{IpAddr, Shutdown};
use std::path::{Path, PathBuf};
use std::time::Duration;

use socket2::SockRef;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

use ya_core_model::activity::VpnTcpError;
use ya_runtime_api::deploy::ContainerEndpoint;
use ya_runtime_api::server::{CreateNetwork, NetworkInterface, RuntimeService};

const VERSION: u32 = 1;
/// `ProxyOpen.iface`: the VPN interface.
const IFACE_VPN: u32 = 0;
/// Largest `ProxyResult` frame (after the length prefix) taken.
const MAX_RESULT_LEN: usize = 64;
/// How long the runtime may take beyond the connect timeout to answer.
const ANSWER_MARGIN: Duration = Duration::from_secs(5);

/// Asks the runtime for the socket that connects inside the VM.
pub(crate) async fn socket<R: RuntimeService>(service: &R) -> Result<PathBuf, String> {
    let response = service
        .create_network(CreateNetwork {
            networks: Vec::new(),
            hosts: Default::default(),
            interface: NetworkInterface::VpnConnect as i32,
        })
        .await
        .map_err(|e| e.message)?;
    match response.endpoint.as_ref().map(ContainerEndpoint::try_from) {
        Some(Ok(ContainerEndpoint::UnixStream(path))) => Ok(path),
        other => Err(format!("not a Unix stream socket: {other:?}")),
    }
}

/// Connects to `ip:port` inside the VM through the runtime's socket at
/// `path`. Returns the port the VM sees the connection come from, and the
/// stream that carries the bytes.
pub(crate) async fn connect(
    path: &Path,
    ip: IpAddr,
    port: u16,
    timeout: Duration,
) -> Result<(u16, UnixStream), VpnTcpError> {
    let open = async {
        let mut stream = UnixStream::connect(path)
            .await
            .map_err(|e| internal("connecting to the runtime", e))?;
        stream
            .write_all(&open_frame(ip, port, timeout))
            .await
            .map_err(|e| internal("sending ProxyOpen", e))?;
        match read_result(&mut stream).await? {
            ProxyResult::Connected { local_port } => Ok((local_port, stream)),
            ProxyResult::Failed { errno } => Err(errno_error(errno)),
        }
    };
    tokio::time::timeout(timeout + ANSWER_MARGIN, open)
        .await
        .unwrap_or(Err(VpnTcpError::Timeout))
}

/// Reads up to `buf.len()` bytes; 0 at EOF.
pub(crate) async fn read(stream: &UnixStream, buf: &mut [u8]) -> std::io::Result<usize> {
    loop {
        stream.readable().await?;
        match stream.try_read(buf) {
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            result => return result,
        }
    }
}

/// Returns once `data` is in the socket's buffer.
pub(crate) async fn write_all(stream: &UnixStream, mut data: &[u8]) -> std::io::Result<()> {
    while !data.is_empty() {
        stream.writable().await?;
        match stream.try_write(data) {
            Ok(n) => data = &data[n..],
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// FIN to the VM side.
pub(crate) fn finish(stream: &UnixStream) -> std::io::Result<()> {
    SockRef::from(stream).shutdown(Shutdown::Write)
}

/// Resets the VM side, if it has not sent its FIN yet (else closes).
pub(crate) fn abort(stream: &UnixStream) {
    let _ = SockRef::from(stream).shutdown(Shutdown::Both);
}

/// Whether the runtime closed the socket. Before our own FIN, that tells a
/// reset of the VM side from its FIN: a zero-length send fails only when
/// the peer is gone.
pub(crate) fn hung_up(stream: &UnixStream) -> bool {
    SockRef::from(stream).send(&[]).is_err()
}

#[derive(Debug, PartialEq, Eq)]
enum ProxyResult {
    Connected { local_port: u16 },
    Failed { errno: u32 },
}

fn open_frame(ip: IpAddr, port: u16, timeout: Duration) -> Vec<u8> {
    let addr = match ip {
        IpAddr::V4(ip) => ip.to_ipv6_mapped(),
        IpAddr::V6(ip) => ip,
    };
    let mut body = Vec::with_capacity(32);
    put_varint(&mut body, VERSION);
    put_varint(&mut body, IFACE_VPN);
    body.extend_from_slice(&addr.octets());
    put_varint(&mut body, port.into());
    put_varint(&mut body, timeout.as_millis().min(u32::MAX as u128) as u32);
    frame(body)
}

fn frame(body: Vec<u8>) -> Vec<u8> {
    let crc = crc32c(&body);
    let mut frame = Vec::with_capacity(body.len() + 8);
    frame.extend_from_slice(&(body.len() as u32 + 4).to_le_bytes());
    frame.extend_from_slice(&body);
    frame.extend_from_slice(&crc.to_le_bytes());
    frame
}

async fn read_result(stream: &mut UnixStream) -> Result<ProxyResult, VpnTcpError> {
    // EOF before a complete answer: the VM stopped or its agent is gone.
    let mut len = [0u8; 4];
    stream
        .read_exact(&mut len)
        .await
        .map_err(|e| internal("reading ProxyResult", e))?;
    let len = u32::from_le_bytes(len) as usize;
    if !(5..=MAX_RESULT_LEN).contains(&len) {
        return Err(VpnTcpError::Internal(format!("ProxyResult of {len} B")));
    }
    let mut bytes = vec![0u8; len];
    stream
        .read_exact(&mut bytes)
        .await
        .map_err(|e| internal("reading ProxyResult", e))?;
    decode_result(&bytes).ok_or_else(|| VpnTcpError::Internal("invalid ProxyResult".into()))
}

/// Decodes a frame after its length prefix.
fn decode_result(bytes: &[u8]) -> Option<ProxyResult> {
    let (mut body, crc) = bytes.split_at(bytes.len().checked_sub(4)?);
    if crc32c(body).to_le_bytes() != crc {
        return None;
    }
    let result = match take_varint(&mut body)? {
        0 => ProxyResult::Connected {
            local_port: u16::try_from(take_varint(&mut body)?).ok()?,
        },
        1 => ProxyResult::Failed {
            errno: take_varint(&mut body)?,
        },
        _ => return None,
    };
    body.is_empty().then_some(result)
}

/// Linux errno numbers, as the runtime passes them on.
fn errno_error(errno: u32) -> VpnTcpError {
    match errno {
        111 => VpnTcpError::Refused,
        110 => VpnTcpError::Timeout,
        113 | 101 => VpnTcpError::Unreachable,
        13 => VpnTcpError::Forbidden,
        // EAGAIN (the runtime's or agent's connection limit), EMFILE,
        // ENFILE, ENOMEM, ENOBUFS.
        11 | 24 | 23 | 12 | 105 => VpnTcpError::Busy,
        errno => VpnTcpError::Internal(format!("connect failed in the VM, errno {errno}")),
    }
}

fn internal(what: &str, e: std::io::Error) -> VpnTcpError {
    VpnTcpError::Internal(format!("{what}: {e}"))
}

/// Unsigned LEB128, as postcard writes integers.
fn put_varint(buf: &mut Vec<u8>, mut value: u32) {
    while value >= 0x80 {
        buf.push(value as u8 | 0x80);
        value >>= 7;
    }
    buf.push(value as u8);
}

fn take_varint(bytes: &mut &[u8]) -> Option<u32> {
    let mut value = 0u32;
    for i in 0..5 {
        let (&byte, rest) = bytes.split_first()?;
        *bytes = rest;
        value |= u32::from(byte & 0x7f).checked_shl(7 * i)?;
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

/// CRC-32C (Castagnoli), bitwise: frames are a few dozen bytes.
fn crc32c(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0x82F6_3B78
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// The runtime's side of the socket, for tests: what the guest agent does,
/// with the target application chosen by port.
#[cfg(test)]
pub(crate) mod fake_agent {
    use super::*;
    use futures::channel::mpsc;
    use sha3::{Digest, Sha3_256};
    use std::cell::Cell;
    use std::rc::Rc;
    use tokio::net::UnixListener;

    pub const REFUSED: u16 = 1;
    pub const TIMEOUT: u16 = 2;
    pub const DENIED: u16 = 3;
    /// Closes the socket without an answer, as when the VM is gone.
    pub const HANG_UP: u16 = 4;
    /// Sends back what it gets; FIN after the client's FIN.
    pub const ECHO: u16 = 7;
    /// Sends `BANNER` and its FIN at once, then reads until the client's FIN.
    pub const BANNER: u16 = 8;
    /// Sends `b"x"`, then resets: the runtime closes the socket.
    pub const RESET: u16 = 9;
    /// Sends `BULK_LEN` bytes of [`pattern`] while reading, then FIN.
    pub const BULK: u16 = 10;
    /// Reads nothing for `HOLD`, then resets: the runtime closes the socket.
    pub const HOLD_RESET: u16 = 11;

    pub const HOLD: Duration = Duration::from_millis(500);

    pub const BANNER_BYTES: &[u8] = b"SSH-2.0-fake\r\n";
    pub const BULK_LEN: usize = 64 * 1024 * 1024;

    /// How a connection to a target application ended.
    #[derive(Debug)]
    pub struct Done {
        pub port: u16,
        pub received: usize,
        pub sha3: Vec<u8>,
        /// The client closed both ways before its FIN (a reset).
        pub aborted: bool,
    }

    pub fn pattern(offset: usize, buf: &mut [u8]) {
        for (i, b) in buf.iter_mut().enumerate() {
            let n = offset + i;
            *b = (n ^ (n >> 11)) as u8;
        }
    }

    pub fn sha3(data: &[u8]) -> Vec<u8> {
        Sha3_256::digest(data).to_vec()
    }

    /// Serves `listener` until the test ends.
    pub fn start(listener: UnixListener) -> mpsc::UnboundedReceiver<Done> {
        let (tx, rx) = mpsc::unbounded();
        tokio::task::spawn_local(async move {
            let mut local_port = 40000;
            while let Ok((stream, _)) = listener.accept().await {
                local_port += 1;
                tokio::task::spawn_local(serve(stream, local_port, tx.clone()));
            }
        });
        rx
    }

    fn answer(result: ProxyResult) -> Vec<u8> {
        let mut body = Vec::new();
        match result {
            ProxyResult::Connected { local_port } => {
                put_varint(&mut body, 0);
                put_varint(&mut body, local_port.into());
            }
            ProxyResult::Failed { errno } => {
                put_varint(&mut body, 1);
                put_varint(&mut body, errno);
            }
        }
        frame(body)
    }

    /// The port of a `ProxyOpen`; checks the rest of it.
    async fn read_open(stream: &mut UnixStream) -> u16 {
        let mut len = [0u8; 4];
        stream.read_exact(&mut len).await.unwrap();
        let mut bytes = vec![0u8; u32::from_le_bytes(len) as usize];
        stream.read_exact(&mut bytes).await.unwrap();
        let (mut body, crc) = bytes.split_at(bytes.len() - 4);
        assert_eq!(crc32c(body).to_le_bytes(), crc);
        assert_eq!(take_varint(&mut body), Some(VERSION));
        assert_eq!(take_varint(&mut body), Some(IFACE_VPN));
        let (addr, mut body) = body.split_at(16);
        assert_eq!(
            addr,
            &"::ffff:10.0.0.2"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets()
        );
        let port = take_varint(&mut body).unwrap() as u16;
        let timeout = take_varint(&mut body).unwrap();
        assert!((1..=30_000).contains(&timeout), "timeout {}", timeout);
        assert!(body.is_empty());
        port
    }

    async fn serve(mut stream: UnixStream, local_port: u16, done: mpsc::UnboundedSender<Done>) {
        let port = read_open(&mut stream).await;
        let failed = |errno| answer(ProxyResult::Failed { errno });
        let reply = match port {
            REFUSED => failed(111),
            TIMEOUT => failed(110),
            DENIED => failed(13),
            HANG_UP => return,
            _ => answer(ProxyResult::Connected { local_port }),
        };
        stream.write_all(&reply).await.unwrap();
        if matches!(port, REFUSED | TIMEOUT | DENIED) {
            return;
        }

        let stream = Rc::new(stream);
        // After our own FIN a close and a reset look the same.
        let fin_sent = Rc::new(Cell::new(false));
        match port {
            BANNER => {
                write_all(&stream, BANNER_BYTES).await.unwrap();
                finish(&stream).unwrap();
                fin_sent.set(true);
            }
            RESET => {
                write_all(&stream, b"x").await.unwrap();
                return;
            }
            HOLD_RESET => {
                tokio::time::sleep(HOLD).await;
                return;
            }
            BULK => {
                let (stream, fin_sent) = (stream.clone(), fin_sent.clone());
                tokio::task::spawn_local(async move {
                    let mut buf = vec![0u8; 64 * 1024];
                    let mut sent = 0;
                    while sent < BULK_LEN {
                        pattern(sent, &mut buf);
                        if write_all(&stream, &buf).await.is_err() {
                            return;
                        }
                        sent += buf.len();
                    }
                    let _ = finish(&stream);
                    fin_sent.set(true);
                });
            }
            _ => (),
        }

        let mut hasher = Sha3_256::new();
        let mut received = 0;
        let mut buf = vec![0u8; 64 * 1024];
        let aborted = loop {
            match read(&stream, &mut buf).await {
                Ok(0) => break !fin_sent.get() && hung_up(&stream),
                Ok(n) => {
                    hasher.update(&buf[..n]);
                    received += n;
                    if port == ECHO && write_all(&stream, &buf[..n]).await.is_err() {
                        break true;
                    }
                }
                Err(_) => break true,
            }
        };
        if port == ECHO && !aborted {
            finish(&stream).unwrap();
        }
        let _ = done.unbounded_send(Done {
            port,
            received,
            sha3: hasher.finalize().to_vec(),
            aborted,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn crc32c_check_value() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    }

    /// The worked examples of the wire document.
    #[test]
    fn frames_match_the_wire_document() {
        let open = open_frame(
            "10.71.0.2".parse().unwrap(),
            8080,
            Duration::from_millis(5000),
        );
        assert_eq!(
            hex(&open),
            "1a000000010000000000000000000000ffff0a470002903f8827947b5323"
        );

        let connected = unhex("0800000000c0b80268e787c3");
        assert_eq!(
            decode_result(&connected[4..]),
            Some(ProxyResult::Connected { local_port: 40000 })
        );
        let failed = unhex("06000000010d76a3eb5d");
        assert_eq!(
            decode_result(&failed[4..]),
            Some(ProxyResult::Failed { errno: 13 })
        );
    }

    #[test]
    fn invalid_results_are_refused() {
        let mut connected = unhex("0800000000c0b80268e787c3")[4..].to_vec();
        connected[1] ^= 1;
        assert_eq!(decode_result(&connected), None);
        // A port above u16, a CRC that fits it.
        assert_eq!(decode_result(&frame(vec![0, 0x80, 0x80, 0x04])[4..]), None);
        // Bytes left over.
        assert_eq!(decode_result(&frame(vec![1, 13, 0])[4..]), None);
        assert_eq!(decode_result(&frame(vec![2, 0])[4..]), None);
        assert_eq!(decode_result(&[1, 2, 3]), None);
    }
}
