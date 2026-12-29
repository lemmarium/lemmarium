//! `/lemmarium/wire/1` framed stream I/O (`SPEC-01 §0.3–§0.4`).
//!
//! Strict anti-OOM invariant: reads `u32_be(body_len) || u8(msg_tag)` FIRST and enforces
//! `max_frame_bytes(msg_tag)` BEFORE allocating the CBOR payload buffer.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::{RecvStream, SendStream};
use lemmarium_protocol::cbor::{CanonicalCbor, CborError, CborValue, decode_strict_cbor};
use lemmarium_protocol::types::{
    FrameError, StreamStatus, TAG_WANT_BLOCK, TAG_WANT_SOURCE, TAG_WANT_TX_RECORD, WireFrame,
    max_frame_bytes,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub const DEFAULT_STREAM_IO_TIMEOUT: Duration = Duration::from_secs(10);
/// Initial per-frame buffer cap (`64 KiB`, `F-06`) — never pre-allocate `body_len` upfront.
pub const READ_INITIAL_CAP_BYTES: usize = 64 * 1024;
/// Incremental read chunk size (`16 KiB`, `F-06`).
pub const READ_CHUNK_BYTES: usize = 16 * 1024;
/// Granularity of the global inbound byte-budget semaphore (`1 KiB` per permit).
pub const INBOUND_BUDGET_UNIT_BYTES: usize = 1024;
/// Global inbound RAM budget across all concurrent wire streams (`128 MiB`, `F-06`).
pub const GLOBAL_INBOUND_BUDGET_KIB: usize = 128 * 1024;

/// Tightened node-side `MAX_FRAME_BYTES` per tag (`F-06`):
/// clamps small request frames (`0x70 <= 8 KiB`, `0x72 <= 1 KiB`, `0x74 <= 1 KiB`)
/// while retaining `lemmarium_protocol::types::max_frame_bytes` for all other tags.
pub const fn effective_max_frame_bytes(msg_tag: u8) -> Option<usize> {
    match msg_tag {
        TAG_WANT_TX_RECORD => Some(8 * 1024),
        TAG_WANT_SOURCE => Some(1024),
        TAG_WANT_BLOCK => Some(1024),
        _ => max_frame_bytes(msg_tag),
    }
}

/// RAII guard holding global inbound RAM byte-budget permits (`1 KiB` each) while a decoded
/// wire frame is in flight (`F-06`).
#[derive(Debug, Default)]
pub struct InboundByteBudgetGuard {
    _permits: Vec<OwnedSemaphorePermit>,
}

/// Validate a 5-byte `/lemmarium/wire/1` frame header (`u32_be(body_len) || u8(msg_tag)`).
/// Returns `(msg_tag, cbor_len)`.
pub fn validate_frame_header(hdr: [u8; 5]) -> Result<(u8, usize), WireIoError> {
    let body_len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
    if body_len == 0 {
        return Err(WireIoError::Frame(FrameError::EmptyBody));
    }
    let msg_tag = hdr[4];
    let max = effective_max_frame_bytes(msg_tag)
        .ok_or(WireIoError::Frame(FrameError::UnknownTag(msg_tag)))?;
    if body_len > max {
        return Err(WireIoError::Frame(FrameError::ExceedsMaxFrameBytes {
            tag: msg_tag,
            len: body_len,
            max,
        }));
    }
    Ok((msg_tag, body_len - 1))
}

trait ChunkReader {
    async fn read_chunk(&mut self, buf: &mut [u8]) -> Result<Option<usize>, String>;
}

impl ChunkReader for RecvStream {
    async fn read_chunk(&mut self, buf: &mut [u8]) -> Result<Option<usize>, String> {
        self.read(buf).await.map_err(|e| e.to_string())
    }
}

async fn read_frame_from_reader<R: ChunkReader>(
    reader: &mut R,
    byte_budget_kib: Option<&Arc<Semaphore>>,
) -> Result<(WireFrame, CborValue, InboundByteBudgetGuard), WireIoError> {
    let mut hdr = [0u8; 5];
    let mut hdr_read = 0usize;
    while hdr_read < 5 {
        let Some(n) = reader
            .read_chunk(&mut hdr[hdr_read..])
            .await
            .map_err(WireIoError::StreamRead)?
        else {
            return Err(WireIoError::StreamRead(
                "unexpected EOF while reading wire frame header".into(),
            ));
        };
        if n == 0 {
            return Err(WireIoError::StreamRead(
                "zero-byte read while reading wire frame header".into(),
            ));
        }
        hdr_read += n;
    }

    let (msg_tag, cbor_len) = validate_frame_header(hdr)?;

    // F-06: NEVER pre-allocate `vec![0u8; cbor_len]` upfront! Start bounded at `<= 64 KiB`
    // and grow incrementally only as real bytes arrive from the transport stream.
    let mut payload_cbor = Vec::with_capacity(cbor_len.min(READ_INITIAL_CAP_BYTES));
    let mut scratch = [0u8; READ_CHUNK_BYTES];
    let mut guard = InboundByteBudgetGuard::default();
    let mut accounted_kib = 0usize;

    while payload_cbor.len() < cbor_len {
        let want = (cbor_len - payload_cbor.len()).min(READ_CHUNK_BYTES);
        let Some(n) = reader
            .read_chunk(&mut scratch[..want])
            .await
            .map_err(WireIoError::StreamRead)?
        else {
            return Err(WireIoError::StreamRead(
                "unexpected EOF before wire frame body complete".into(),
            ));
        };
        if n == 0 {
            return Err(WireIoError::StreamRead(
                "zero-byte read while reading wire frame body".into(),
            ));
        }
        let next_len = payload_cbor.len() + n;
        if let Some(sem) = byte_budget_kib {
            let needed_kib = next_len.div_ceil(INBOUND_BUDGET_UNIT_BYTES);
            if needed_kib > accounted_kib {
                let delta = (needed_kib - accounted_kib) as u32;
                let permit = sem
                    .clone()
                    .acquire_many_owned(delta)
                    .await
                    .map_err(|_| WireIoError::StreamRead("inbound byte budget closed".into()))?;
                guard._permits.push(permit);
                accounted_kib = needed_kib;
            }
        }
        if next_len > payload_cbor.capacity() {
            let target_cap = next_len
                .max(payload_cbor.capacity().saturating_add(READ_INITIAL_CAP_BYTES))
                .min(cbor_len);
            payload_cbor.reserve_exact(target_cap.saturating_sub(payload_cbor.len()));
        }
        payload_cbor.extend_from_slice(&scratch[..n]);
    }

    let val = decode_strict_cbor(&payload_cbor).map_err(FrameError::Cbor)?;
    Ok((
        WireFrame {
            msg_tag,
            payload_cbor,
        },
        val,
        guard,
    ))
}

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

/// Apply RFC 9218 stream priority and incremental scheduling:
/// - Lane 0 BFT/control frames (`<= 16 KiB`): priority `+10`, non-incremental FIFO (`set_incremental(false)`)
/// - Monolithic `0x74/0x75` fallback transfers (`TAG_BLOCK_RESPONSE`): priority `-5`, non-incremental FIFO
/// - Bulk `256 KiB` S2d shards (`prio == 0`): incremental (`set_incremental(true)`) so a Wave-1 push
///   never starves an incoming `WantShard` status header on the same connection (`max_per_peer = 1`
///   prevents intra-connection shard multiplexing anyway).
fn apply_stream_priority(send: &mut SendStream, msg_tag: u8, encoded_len: usize) {
    let prio = if encoded_len <= 16 * 1024 {
        10
    } else if msg_tag == lemmarium_protocol::types::TAG_BLOCK_RESPONSE {
        -5
    } else {
        0
    };
    let _ = send.set_priority(prio);
    let _ = send.set_incremental(prio == 0);
}

/// Write a raw framed `/lemmarium/wire/1` packet (`u32_be(body_len) || u8(msg_tag) || cbor`)
/// with RFC 9218 stream priority and an explicit write timeout (e.g. `25s` for `3-4 MiB`
/// `0x61 BLOCK_PROPOSE` across `1000ms` intercontinental WAN links).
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
    apply_stream_priority(send, msg_tag, encoded.len());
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
    apply_stream_priority(send, msg_tag, encoded.len());
    let mut buf = Vec::with_capacity(1 + encoded.len());
    buf.push(StreamStatus::Ok as u8);
    buf.extend_from_slice(&encoded);
    tokio::time::timeout(timeout, send.write_all(&buf))
        .await
        .map_err(|_| WireIoError::Timeout)?
        .map_err(|e| WireIoError::StreamWrite(e.to_string()))
}

/// Read one framed `/lemmarium/wire/1` packet incrementally in bounded chunks (`<= 64 KiB`
/// initial capacity, `F-06`) with strict tightened `effective_max_frame_bytes` enforcement.
pub async fn read_frame(
    recv: &mut RecvStream,
    timeout: Duration,
) -> Result<(WireFrame, CborValue), WireIoError> {
    let (frame, val, _guard) = tokio::time::timeout(timeout, read_frame_from_reader(recv, None))
        .await
        .map_err(|_| WireIoError::Timeout)??;
    Ok((frame, val))
}

/// Read one framed `/lemmarium/wire/1` packet incrementally while charging bytes as they arrive
/// against the global inbound byte-budget semaphore (`128 MiB`, `F-06`).
pub async fn read_frame_budgeted(
    recv: &mut RecvStream,
    timeout: Duration,
    byte_budget_kib: &Arc<Semaphore>,
) -> Result<(WireFrame, CborValue, InboundByteBudgetGuard), WireIoError> {
    tokio::time::timeout(
        timeout,
        read_frame_from_reader(recv, Some(byte_budget_kib)),
    )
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

#[cfg(test)]
mod tests {
    use super::*;
    use lemmarium_protocol::cbor::encode_cbor;
    use lemmarium_protocol::types::{TAG_BLOCK_PROPOSE, TAG_PEER_HELLO};

    struct SliceReader {
        data: Vec<u8>,
        pos: usize,
        max_step: usize,
    }

    impl ChunkReader for SliceReader {
        async fn read_chunk(&mut self, buf: &mut [u8]) -> Result<Option<usize>, String> {
            if self.pos >= self.data.len() {
                return Ok(None);
            }
            let n = (self.data.len() - self.pos).min(buf.len()).min(self.max_step);
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(Some(n))
        }
    }

    #[test]
    fn tightened_request_frame_caps_enforced() {
        assert_eq!(effective_max_frame_bytes(TAG_WANT_TX_RECORD), Some(8 * 1024));
        assert_eq!(effective_max_frame_bytes(TAG_WANT_SOURCE), Some(1024));
        assert_eq!(effective_max_frame_bytes(TAG_WANT_BLOCK), Some(1024));
        assert_eq!(
            effective_max_frame_bytes(TAG_BLOCK_PROPOSE),
            max_frame_bytes(TAG_BLOCK_PROPOSE)
        );

        // Exceeding 1 KiB on TAG_WANT_BLOCK fails header validation immediately
        let mut hdr = [0u8; 5];
        hdr[0..4].copy_from_slice(&(1025u32).to_be_bytes());
        hdr[4] = TAG_WANT_BLOCK;
        assert!(matches!(
            validate_frame_header(hdr),
            Err(WireIoError::Frame(FrameError::ExceedsMaxFrameBytes {
                tag: TAG_WANT_BLOCK,
                len: 1025,
                max: 1024,
            }))
        ));

        // Body len 0 rejected
        let mut zero_hdr = [0u8; 5];
        zero_hdr[4] = TAG_PEER_HELLO;
        assert!(matches!(
            validate_frame_header(zero_hdr),
            Err(WireIoError::Frame(FrameError::EmptyBody))
        ));
    }

    #[tokio::test]
    async fn incremental_reader_rejects_truncated_large_claim_and_enforces_byte_budget() {
        // Malicious peer claims 8 MiB TAG_BLOCK_PROPOSE but sends only 12 bytes before EOF.
        // With a tiny 4 KiB budget semaphore, this MUST NOT block or allocate 8 MiB!
        let mut raw = Vec::new();
        raw.extend_from_slice(&(8u32 * 1024 * 1024).to_be_bytes());
        raw.push(TAG_BLOCK_PROPOSE);
        raw.extend_from_slice(&[0xAA; 12]);

        let sem = Arc::new(Semaphore::new(4));
        let mut reader = SliceReader {
            data: raw,
            pos: 0,
            max_step: 7,
        };
        let err = read_frame_from_reader(&mut reader, Some(&sem))
            .await
            .expect_err("truncated 8 MiB claim must fail");
        assert!(matches!(err, WireIoError::StreamRead(_)));
        // Budget permits must be fully released on error!
        assert_eq!(sem.available_permits(), 4);

        // Valid multi-chunk frame succeeds and holds budget permits until guard drops
        let payload = encode_cbor(&CborValue::bytes(vec![0x5A; 3000]));
        let mut ok_wire = Vec::new();
        ok_wire.extend_from_slice(&((1 + payload.len()) as u32).to_be_bytes());
        ok_wire.push(TAG_PEER_HELLO);
        ok_wire.extend_from_slice(&payload);

        let mut ok_reader = SliceReader {
            data: ok_wire,
            pos: 0,
            max_step: 512,
        };
        let (frame, val, guard) = read_frame_from_reader(&mut ok_reader, Some(&sem))
            .await
            .expect("valid frame");
        assert_eq!(frame.msg_tag, TAG_PEER_HELLO);
        assert_eq!(val.as_bytes().unwrap().len(), 3000);
        assert!(sem.available_permits() < 4);
        drop(guard);
        assert_eq!(sem.available_permits(), 4);
    }
}
