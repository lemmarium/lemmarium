//! `/lemmarium/wire/1` framed stream I/O (`SPEC-01 §0.3–§0.4`).
//!
//! Strict anti-OOM invariant: reads `u32_be(body_len) || u8(msg_tag)` FIRST and enforces
//! `max_frame_bytes(msg_tag)` BEFORE allocating the CBOR payload buffer.

use std::fmt;
use std::time::Duration;

use iroh::endpoint::{RecvStream, SendStream};
use lemmarium_protocol::cbor::{CanonicalCbor, CborError, CborValue, decode_strict_cbor};
use lemmarium_protocol::types::{FrameError, StreamStatus, WireFrame, max_frame_bytes};

pub const DEFAULT_STREAM_IO_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug)]
pub enum WireIoError {
    Timeout,
    StreamRead(String),
    StreamWrite(String),
    Frame(FrameError),
    Cbor(CborError),
    UnexpectedTag { expected: u8, actual: u8 },
    InvalidStatus(u8),
}

impl fmt::Display for WireIoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for WireIoError {}

impl From<FrameError> for WireIoError {
    fn from(e: FrameError) -> Self {
        Self::Frame(e)
    }
}

impl From<CborError> for WireIoError {
    fn from(e: CborError) -> Self {
        Self::Cbor(e)
    }
}

/// Write a raw framed `/lemmarium/wire/1` packet: `u32_be(body_len) || u8(msg_tag) || cbor`.
/// Applies RFC 9218 stream priority AND non-incremental FIFO scheduling (`set_incremental(false)`)
/// automatically so Lane 0 BFT/control frames (`<= 16 KiB`, prio `+10`) strictly preempt bulk S2d
/// shards (`0x79`, prio `0`) and monolithic `0x74/0x75` fallback transfers (prio `-5`), and each
/// `256 KiB` shard completes at full wire rate instead of round-robin interleaving to timeout!
pub async fn write_frame(
    send: &mut SendStream,
    msg_tag: u8,
    payload_cbor: Vec<u8>,
) -> Result<(), WireIoError> {
    write_frame_timeout(send, msg_tag, payload_cbor, DEFAULT_STREAM_IO_TIMEOUT).await
}

/// Write a raw framed `/lemmarium/wire/1` packet with an explicit write timeout (e.g. `25s` for
/// `3-4 MiB` `0x61 BLOCK_PROPOSE` across `1000ms` intercontinental WAN links).
pub async fn write_frame_timeout(
    send: &mut SendStream,
    msg_tag: u8,
    payload_cbor: Vec<u8>,
    timeout: Duration,
) -> Result<(), WireIoError> {
    let encoded = WireFrame {
        msg_tag,
        payload_cbor,
    }
    .encode()?;
    let prio = if encoded.len() <= 16 * 1024 {
        10
    } else if msg_tag == lemmarium_protocol::types::TAG_BLOCK_RESPONSE {
        -5
    } else {
        0
    };
    let _ = send.set_priority(prio);
    // Non-incremental FIFO for Lane 0 control frames (`prio > 0`) & `0x74` fallback (`prio < 0`);
    // bulk `256 KiB` S2d shards (`prio == 0`) remain incremental so a Wave-1 push never starves
    // an incoming `WantShard` status header on the same connection (`max_per_peer = 1` prevents
    // intra-connection shard multiplexing anyway).
    let _ = send.set_incremental(prio == 0);
    tokio::time::timeout(timeout, send.write_all(&encoded))
        .await
        .map_err(|_| WireIoError::Timeout)?
        .map_err(|e| WireIoError::StreamWrite(e.to_string()))
}

/// Encode and write a typed `CanonicalCbor` frame.
pub async fn write_typed_frame<T: CanonicalCbor>(
    send: &mut SendStream,
    msg_tag: u8,
    value: &T,
) -> Result<(), WireIoError> {
    write_frame_timeout(
        send,
        msg_tag,
        value.encode_canonical(),
        DEFAULT_STREAM_IO_TIMEOUT,
    )
    .await
}

/// Encode and write a typed `CanonicalCbor` frame with an explicit timeout.
pub async fn write_typed_frame_timeout<T: CanonicalCbor>(
    send: &mut SendStream,
    msg_tag: u8,
    value: &T,
    timeout: Duration,
) -> Result<(), WireIoError> {
    write_frame_timeout(send, msg_tag, value.encode_canonical(), timeout).await
}

/// Write a single 1-byte transport status code (`0x00..0x04`).
pub async fn write_status(send: &mut SendStream, status: StreamStatus) -> Result<(), WireIoError> {
    let _ = send.set_priority(10);
    let _ = send.set_incremental(false);
    tokio::time::timeout(DEFAULT_STREAM_IO_TIMEOUT, send.write_all(&[status as u8]))
        .await
        .map_err(|_| WireIoError::Timeout)?
        .map_err(|e| WireIoError::StreamWrite(e.to_string()))
}

/// Write `0x00 (Ok) || Frame(msg_tag, payload_cbor)` in one request/response reply.
pub async fn write_status_and_frame(
    send: &mut SendStream,
    msg_tag: u8,
    payload_cbor: Vec<u8>,
) -> Result<(), WireIoError> {
    write_status_and_frame_timeout(send, msg_tag, payload_cbor, DEFAULT_STREAM_IO_TIMEOUT).await
}

/// Write `0x00 (Ok) || Frame(msg_tag, payload_cbor)` with an explicit write timeout.
pub async fn write_status_and_frame_timeout(
    send: &mut SendStream,
    msg_tag: u8,
    payload_cbor: Vec<u8>,
    timeout: Duration,
) -> Result<(), WireIoError> {
    let encoded = WireFrame {
        msg_tag,
        payload_cbor,
    }
    .encode()?;
    let prio = if encoded.len() <= 16 * 1024 {
        10
    } else if msg_tag == lemmarium_protocol::types::TAG_BLOCK_RESPONSE {
        -5
    } else {
        0
    };
    let _ = send.set_priority(prio);
    let _ = send.set_incremental(prio == 0);
    let mut buf = Vec::with_capacity(1 + encoded.len());
    buf.push(StreamStatus::Ok as u8);
    buf.extend_from_slice(&encoded);
    tokio::time::timeout(timeout, send.write_all(&buf))
        .await
        .map_err(|_| WireIoError::Timeout)?
        .map_err(|e| WireIoError::StreamWrite(e.to_string()))
}

/// Read one framed `/lemmarium/wire/1` packet with strict pre-allocation `MAX_FRAME_BYTES` check.
pub async fn read_frame(
    recv: &mut RecvStream,
    timeout: Duration,
) -> Result<(WireFrame, CborValue), WireIoError> {
    tokio::time::timeout(timeout, async {
        let mut hdr = [0u8; 5];
        recv.read_exact(&mut hdr)
            .await
            .map_err(|e| WireIoError::StreamRead(e.to_string()))?;
        let body_len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        if body_len == 0 {
            return Err(WireIoError::Frame(FrameError::EmptyBody));
        }
        let msg_tag = hdr[4];
        let max = max_frame_bytes(msg_tag).ok_or(WireIoError::Frame(FrameError::UnknownTag(msg_tag)))?;
        if body_len > max {
            return Err(WireIoError::Frame(FrameError::ExceedsMaxFrameBytes {
                tag: msg_tag,
                len: body_len,
                max,
            }));
        }
        let cbor_len = body_len - 1;
        let mut payload_cbor = vec![0u8; cbor_len];
        recv.read_exact(&mut payload_cbor)
            .await
            .map_err(|e| WireIoError::StreamRead(e.to_string()))?;
        let val = decode_strict_cbor(&payload_cbor).map_err(FrameError::Cbor)?;
        Ok((
            WireFrame {
                msg_tag,
                payload_cbor,
            },
            val,
        ))
    })
    .await
    .map_err(|_| WireIoError::Timeout)?
}

/// Read a single 1-byte transport status code.
pub async fn read_status(recv: &mut RecvStream, timeout: Duration) -> Result<StreamStatus, WireIoError> {
    tokio::time::timeout(timeout, async {
        let mut b = [0u8; 1];
        recv.read_exact(&mut b)
            .await
            .map_err(|e| WireIoError::StreamRead(e.to_string()))?;
        StreamStatus::try_from(b[0]).map_err(|_| WireIoError::InvalidStatus(b[0]))
    })
    .await
    .map_err(|_| WireIoError::Timeout)?
}

/// Read `status || (if Ok => Frame(expected_tag))` from a request/response stream.
pub async fn read_status_and_frame(
    recv: &mut RecvStream,
    expected_tag: u8,
    timeout: Duration,
) -> Result<Result<(WireFrame, CborValue), StreamStatus>, WireIoError> {
    let status = read_status(recv, timeout).await?;
    if status != StreamStatus::Ok {
        return Ok(Err(status));
    }
    let (frame, val) = read_frame(recv, timeout).await?;
    if frame.msg_tag != expected_tag {
        return Err(WireIoError::UnexpectedTag {
            expected: expected_tag,
            actual: frame.msg_tag,
        });
    }
    Ok(Ok((frame, val)))
}
