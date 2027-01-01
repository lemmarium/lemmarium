//! `/lemmarium/wire/1` framed stream I/O (`SPEC-01 §0.3–§0.4`).
//!
//! Strict anti-OOM invariant: reads `u32_be(body_len) || u8(msg_tag)` FIRST and enforces
//! `max_frame_bytes(msg_tag)` BEFORE allocating the CBOR payload buffer.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::{RecvStream, SendStream};
use lemmarium_protocol::cbor::{
    CanonicalCbor, CborError, CborValue, MAX_CBOR_DEPTH, MAX_CBOR_ITEMS,
    decode_strict_cbor_with_limits,
};
use lemmarium_protocol::types::{
    FrameError, StreamStatus, TAG_WANT_BLOCK, TAG_WANT_SOURCE, TAG_WANT_TX_RECORD, WireFrame,
    max_frame_bytes,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, TryAcquireError};

pub const DEFAULT_STREAM_IO_TIMEOUT: Duration = Duration::from_secs(10);
/// Initial per-frame buffer cap (`64 KiB`, `F-06`) — never pre-allocate `body_len` upfront.
pub const READ_INITIAL_CAP_BYTES: usize = 64 * 1024;
/// Incremental read chunk size (`16 KiB`, `F-06`).
pub const READ_CHUNK_BYTES: usize = 16 * 1024;
/// Granularity of the inbound byte-budget semaphores (`1 KiB` per permit).
pub const INBOUND_BUDGET_UNIT_BYTES: usize = 1024;
/// Global inbound RAM budget across all concurrent wire streams (`128 MiB`, `F-06`).
pub const GLOBAL_INBOUND_BUDGET_KIB: usize = 128 * 1024;
/// Isolated Roster global inbound byte budget (`112 MiB`, `R2A-03`).
pub const ROSTER_INBOUND_BUDGET_KIB: usize = 112 * 1024;
/// Isolated Unbonded global inbound byte budget (`16 MiB`, `R2A-03`).
pub const UNBONDED_INBOUND_BUDGET_KIB: usize = 16 * 1024;
/// Per-peer inbound byte budget for on-chain Roster peers (`8 MiB`, `SPEC-03 §1.2`, `R2A-03`).
pub const ROSTER_PEER_INBOUND_BUDGET_KIB: usize = 8 * 1024;
/// Per-peer inbound byte budget for unbonded peers (`2 MiB`, `SPEC-03 §1.2`, `R2A-03`).
pub const UNBONDED_PEER_INBOUND_BUDGET_KIB: usize = 2 * 1024;
/// Maximum wait when reserving upfront byte-budget permits before replying `BusyOrFull` (`R2A-03`).
pub const BUDGET_ACQUIRE_TIMEOUT: Duration = Duration::from_millis(500);

/// Anti-amplification decoded CBOR item ceiling proportional to wire payload length (`C2`):
/// prevents 1-byte CBOR primitives (e.g. `0xf6` nulls) from expanding ~32x on the heap while
/// keeping ample headroom for all valid Lemmarium protocol frames.
pub const fn max_wire_cbor_items(cbor_len: usize) -> usize {
    let scaled = cbor_len / 4;
    if scaled < 256 {
        256
    } else if scaled > MAX_CBOR_ITEMS {
        MAX_CBOR_ITEMS
    } else {
        scaled
    }
}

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

/// RAII guard holding per-peer and pool inbound RAM byte-budget permits (`1 KiB` each) while a
/// wire frame is being received and decoded (`F-06`, `R2A-03`).
#[derive(Debug, Default)]
pub struct InboundByteBudgetGuard {
    _peer_permit: Option<OwnedSemaphorePermit>,
    _pool_permit: Option<OwnedSemaphorePermit>,
}

/// Alias for `InboundByteBudgetGuard` exported for `R3A-01` budgeted tag-checked frame readers.
pub type InboundByteGuard = InboundByteBudgetGuard;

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

async fn acquire_budget_kib(
    sem: &Arc<Semaphore>,
    needed_kib: u32,
) -> Result<OwnedSemaphorePermit, WireIoError> {
    match sem.clone().try_acquire_many_owned(needed_kib) {
        Ok(permit) => Ok(permit),
        Err(TryAcquireError::NoPermits) => tokio::time::timeout(
            BUDGET_ACQUIRE_TIMEOUT,
            sem.clone().acquire_many_owned(needed_kib),
        )
        .await
        .map_err(|_| WireIoError::BudgetExhausted)?
        .map_err(|_| WireIoError::BudgetExhausted),
        Err(TryAcquireError::Closed) => Err(WireIoError::BudgetExhausted),
    }
}

async fn read_frame_from_reader_checked<R, F>(
    reader: &mut R,
    peer_budget_kib: Option<&Arc<Semaphore>>,
    pool_budget_kib: Option<&Arc<Semaphore>>,
    validate_header: F,
) -> Result<(WireFrame, CborValue, InboundByteBudgetGuard), WireIoError>
where
    R: ChunkReader,
    F: FnOnce(u8, usize) -> Result<(), StreamStatus>,
{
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
    let body_len = cbor_len + 1;
    // R2A-03: Pre-validate tag & role/size policy on the 5-byte header BEFORE reserving permits
    // or allocating/reading payload bytes!
    validate_header(msg_tag, body_len).map_err(WireIoError::RejectedByHeader)?;

    // R2A-03: Single-shot upfront permit reservation (strict hierarchy: per-peer -> pool, bounded
    // 500ms wait) eliminates incremental hold-and-wait deadlocks across concurrent streams!
    let needed_kib = body_len.div_ceil(INBOUND_BUDGET_UNIT_BYTES).max(1) as u32;
    let peer_permit = if let Some(sem) = peer_budget_kib {
        Some(acquire_budget_kib(sem, needed_kib).await?)
    } else {
        None
    };
    let pool_permit = if let Some(sem) = pool_budget_kib {
        Some(acquire_budget_kib(sem, needed_kib).await?)
    } else {
        None
    };
    let guard = InboundByteBudgetGuard {
        _peer_permit: peer_permit,
        _pool_permit: pool_permit,
    };

    // F-06: NEVER pre-allocate `vec![0u8; cbor_len]` upfront! Start bounded at `<= 64 KiB`
    // and grow incrementally only as real bytes arrive from the transport stream.
    let mut payload_cbor = Vec::with_capacity(cbor_len.min(READ_INITIAL_CAP_BYTES));
    let mut scratch = [0u8; READ_CHUNK_BYTES];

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
        if next_len > payload_cbor.capacity() {
            let target_cap = next_len
                .max(payload_cbor.capacity().saturating_add(READ_INITIAL_CAP_BYTES))
                .min(cbor_len);
            payload_cbor.reserve_exact(target_cap.saturating_sub(payload_cbor.len()));
        }
        payload_cbor.extend_from_slice(&scratch[..n]);
    }

    let max_items = max_wire_cbor_items(payload_cbor.len());
    let val = decode_strict_cbor_with_limits(&payload_cbor, MAX_CBOR_DEPTH, max_items)
        .map_err(FrameError::Cbor)?;
    Ok((
        WireFrame {
            msg_tag,
            payload_cbor,
        },
        val,
        guard,
    ))
}

async fn read_frame_from_reader_expected_tag<R: ChunkReader>(
    reader: &mut R,
    expected_tag: u8,
    pool_budget_kib: Option<&Arc<Semaphore>>,
) -> Result<(WireFrame, CborValue, InboundByteGuard), WireIoError> {
    let mut actual_tag = expected_tag;
    let res = read_frame_from_reader_checked(reader, None, pool_budget_kib, |msg_tag, _body_len| {
        if msg_tag != expected_tag {
            actual_tag = msg_tag;
            return Err(StreamStatus::InvalidMsg);
        }
        Ok(())
    })
    .await;
    res.map_err(|e| match e {
        WireIoError::RejectedByHeader(_) => WireIoError::UnexpectedTag {
            expected: expected_tag,
            actual: actual_tag,
        },
        other => other,
    })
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
    RejectedByHeader(StreamStatus),
    BudgetExhausted,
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
    let (frame, val, _guard) = tokio::time::timeout(
        timeout,
        read_frame_from_reader_checked(recv, None, None, |_, _| Ok(())),
    )
    .await
    .map_err(|_| WireIoError::Timeout)??;
    Ok((frame, val))
}

/// Read one framed `/lemmarium/wire/1` packet with upfront non-deadlocking byte-budget reservation
/// against a single semaphore.
pub async fn read_frame_budgeted(
    recv: &mut RecvStream,
    timeout: Duration,
    byte_budget_kib: &Arc<Semaphore>,
) -> Result<(WireFrame, CborValue, InboundByteBudgetGuard), WireIoError> {
    tokio::time::timeout(
        timeout,
        read_frame_from_reader_checked(recv, None, Some(byte_budget_kib), |_, _| Ok(())),
    )
    .await
    .map_err(|_| WireIoError::Timeout)?
}

/// Read one framed `/lemmarium/wire/1` packet with 5-byte header policy validation BEFORE payload
/// allocation/reads AND single-shot upfront per-peer + pool byte-budget reservation (`R2A-03`).
pub async fn read_frame_budgeted_checked<F>(
    recv: &mut RecvStream,
    timeout: Duration,
    peer_budget_kib: &Arc<Semaphore>,
    pool_budget_kib: &Arc<Semaphore>,
    validate_header: F,
) -> Result<(WireFrame, CborValue, InboundByteBudgetGuard), WireIoError>
where
    F: FnOnce(u8, usize) -> Result<(), StreamStatus>,
{
    tokio::time::timeout(
        timeout,
        read_frame_from_reader_checked(
            recv,
            Some(peer_budget_kib),
            Some(pool_budget_kib),
            validate_header,
        ),
    )
    .await
    .map_err(|_| WireIoError::Timeout)?
}

/// Read one framed `/lemmarium/wire/1` packet, enforcing `msg_tag == expected_tag` in the 5-byte
/// header callback BEFORE allocating or reading any payload bytes (`R3A-01`).
pub async fn read_frame_expected_tag(
    recv: &mut RecvStream,
    expected_tag: u8,
    timeout: Duration,
) -> Result<(WireFrame, CborValue), WireIoError> {
    let (frame, val, _guard) = tokio::time::timeout(
        timeout,
        read_frame_from_reader_expected_tag(recv, expected_tag, None),
    )
    .await
    .map_err(|_| WireIoError::Timeout)??;
    Ok((frame, val))
}

/// Read one framed `/lemmarium/wire/1` packet, enforcing BOTH `msg_tag == expected_tag` in the
/// 5-byte header callback AND upfront byte reservation from `pool_budget_kib` BEFORE allocating
/// or reading any payload bytes (`R3A-01`).
pub async fn read_frame_expected_tag_budgeted(
    recv: &mut RecvStream,
    expected_tag: u8,
    timeout: Duration,
    pool_budget_kib: &Arc<Semaphore>,
) -> Result<(WireFrame, CborValue, InboundByteGuard), WireIoError> {
    tokio::time::timeout(
        timeout,
        read_frame_from_reader_expected_tag(recv, expected_tag, Some(pool_budget_kib)),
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

/// Read `status || (if Ok => Frame(expected_tag))` from a request/response stream, enforcing
/// `expected_tag` on the 5-byte header before reading payload bytes (`R3A-01`).
pub async fn read_status_and_frame(
    recv: &mut RecvStream,
    expected_tag: u8,
    timeout: Duration,
) -> Result<Result<(WireFrame, CborValue), StreamStatus>, WireIoError> {
    let status = read_status(recv, timeout).await?;
    if status != StreamStatus::Ok {
        return Ok(Err(status));
    }
    let (frame, val) = read_frame_expected_tag(recv, expected_tag, timeout).await?;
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
        // 1. Oversized claim exceeding available budget fails upfront with `BudgetExhausted`
        //    without reading payload bytes or allocating 8 MiB!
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
        let err = read_frame_from_reader_checked(&mut reader, None, Some(&sem), |_, _| Ok(()))
            .await
            .expect_err("oversized 8 MiB claim against 4 KiB budget must fail upfront");
        assert!(matches!(err, WireIoError::BudgetExhausted));
        assert_eq!(reader.pos, 5, "must not read payload bytes when budget exhausted");
        assert_eq!(sem.available_permits(), 4);

        // 2. Truncated claim within budget fails with `StreamRead` and releases permits cleanly
        let mut trunc = Vec::new();
        trunc.extend_from_slice(&(3000u32).to_be_bytes());
        trunc.push(TAG_PEER_HELLO);
        trunc.extend_from_slice(&[0xAA; 12]);
        let mut trunc_reader = SliceReader {
            data: trunc,
            pos: 0,
            max_step: 7,
        };
        let err2 =
            read_frame_from_reader_checked(&mut trunc_reader, None, Some(&sem), |_, _| Ok(()))
                .await
                .expect_err("truncated body must fail");
        assert!(matches!(err2, WireIoError::StreamRead(_)));
        assert_eq!(sem.available_permits(), 4);

        // 3. Valid multi-chunk frame succeeds and holds upfront permits until guard drops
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
        let (frame, val, guard) =
            read_frame_from_reader_checked(&mut ok_reader, None, Some(&sem), |_, _| Ok(()))
                .await
                .expect("valid frame");
        assert_eq!(frame.msg_tag, TAG_PEER_HELLO);
        assert_eq!(val.as_bytes().unwrap().len(), 3000);
        assert_eq!(sem.available_permits(), 1);
        drop(guard);
        assert_eq!(sem.available_permits(), 4);
    }

    #[tokio::test]
    async fn header_callback_rejects_before_payload_or_budget_r2a03() {
        let mut raw = Vec::new();
        raw.extend_from_slice(&(100_000u32).to_be_bytes());
        raw.push(TAG_BLOCK_PROPOSE);
        raw.extend_from_slice(&[0xBB; 64]);

        // Even with 0 available permits, header rejection fires BEFORE budget acquisition!
        let peer_sem = Arc::new(Semaphore::new(0));
        let pool_sem = Arc::new(Semaphore::new(0));
        let mut reader = SliceReader {
            data: raw,
            pos: 0,
            max_step: 16,
        };
        let err = read_frame_from_reader_checked(
            &mut reader,
            Some(&peer_sem),
            Some(&pool_sem),
            |tag, body_len| {
                assert_eq!(tag, TAG_BLOCK_PROPOSE);
                assert_eq!(body_len, 100_000);
                Err(StreamStatus::InvalidMsg)
            },
        )
        .await
        .expect_err("header callback must reject immediately");
        assert!(matches!(
            err,
            WireIoError::RejectedByHeader(StreamStatus::InvalidMsg)
        ));
        assert_eq!(reader.pos, 5, "zero payload bytes read before header rejection");
    }

    #[tokio::test]
    async fn upfront_reservation_prevents_hold_and_wait_deadlock_r2a03() {
        let pool_sem = Arc::new(Semaphore::new(4));
        let peer_a = Arc::new(Semaphore::new(4));
        let peer_b = Arc::new(Semaphore::new(4));

        // Hold 3 KiB of the 4 KiB pool; a second concurrent 3 KiB frame must NOT deadlock and
        // must fail cleanly with `BudgetExhausted` without leaking `peer_b` permits!
        let held = pool_sem.clone().acquire_many_owned(3).await.unwrap();
        let payload = encode_cbor(&CborValue::bytes(vec![0x3C; 2500]));
        let mut wire = Vec::new();
        wire.extend_from_slice(&((1 + payload.len()) as u32).to_be_bytes());
        wire.push(TAG_PEER_HELLO);
        wire.extend_from_slice(&payload);

        let mut reader = SliceReader {
            data: wire,
            pos: 0,
            max_step: 256,
        };
        let err = read_frame_from_reader_checked(
            &mut reader,
            Some(&peer_b),
            Some(&pool_sem),
            |_, _| Ok(()),
        )
        .await
        .expect_err("contention beyond timeout must return BudgetExhausted");
        assert!(matches!(err, WireIoError::BudgetExhausted));
        assert_eq!(peer_b.available_permits(), 4, "peer permit released on pool failure");
        assert_eq!(peer_a.available_permits(), 4);
        drop(held);
        assert_eq!(pool_sem.available_permits(), 4);
    }

    #[tokio::test]
    async fn r3a01_read_frame_expected_tag_rejects_wrong_tag_on_5byte_header_before_body() {
        // 1. An 8 MiB `TAG_BLOCK_PROPOSE` frame sent where `TAG_PEER_HELLO` is expected MUST be
        //    rejected immediately on the 5-byte header BEFORE reserving budget or reading body bytes!
        let mut raw_wrong = Vec::new();
        raw_wrong.extend_from_slice(&(8u32 * 1024 * 1024).to_be_bytes());
        raw_wrong.push(TAG_BLOCK_PROPOSE);
        raw_wrong.extend_from_slice(&[0xEE; 64]);

        let zero_budget = Arc::new(Semaphore::new(0));
        let mut wrong_reader = SliceReader {
            data: raw_wrong,
            pos: 0,
            max_step: 16,
        };
        let err = read_frame_from_reader_expected_tag(
            &mut wrong_reader,
            TAG_PEER_HELLO,
            Some(&zero_budget),
        )
        .await
        .expect_err("wrong tag must fail immediately on 5-byte header");
        assert!(matches!(
            err,
            WireIoError::UnexpectedTag {
                expected: TAG_PEER_HELLO,
                actual: TAG_BLOCK_PROPOSE,
            }
        ));
        assert_eq!(
            wrong_reader.pos, 5,
            "zero body bytes may be read after wrong-tag 5-byte header rejection"
        );

        // 2. Matching `TAG_PEER_HELLO` whose claimed size exceeds pool budget fails upfront at byte 5
        let mut raw_over_budget = Vec::new();
        raw_over_budget.extend_from_slice(&(4096u32).to_be_bytes());
        raw_over_budget.push(TAG_PEER_HELLO);
        raw_over_budget.extend_from_slice(&[0xDD; 64]);

        let tiny_budget = Arc::new(Semaphore::new(1));
        let mut over_reader = SliceReader {
            data: raw_over_budget,
            pos: 0,
            max_step: 16,
        };
        let err_budget = read_frame_from_reader_expected_tag(
            &mut over_reader,
            TAG_PEER_HELLO,
            Some(&tiny_budget),
        )
        .await
        .expect_err("matching tag over pool budget must fail upfront");
        assert!(matches!(err_budget, WireIoError::BudgetExhausted));
        assert_eq!(over_reader.pos, 5, "zero body bytes read on budget exhaustion");
        assert_eq!(tiny_budget.available_permits(), 1);

        // 3. Matching `TAG_PEER_HELLO` within pool budget succeeds and releases permits on guard drop
        let payload = encode_cbor(&CborValue::bytes(vec![0x7C; 2500]));
        let mut ok_wire = Vec::new();
        ok_wire.extend_from_slice(&((1 + payload.len()) as u32).to_be_bytes());
        ok_wire.push(TAG_PEER_HELLO);
        ok_wire.extend_from_slice(&payload);

        let ok_budget = Arc::new(Semaphore::new(4));
        let mut ok_reader = SliceReader {
            data: ok_wire,
            pos: 0,
            max_step: 256,
        };
        let (frame, val, guard): (WireFrame, CborValue, InboundByteGuard) =
            read_frame_from_reader_expected_tag(&mut ok_reader, TAG_PEER_HELLO, Some(&ok_budget))
                .await
                .expect("expected tag within budget must succeed");
        assert_eq!(frame.msg_tag, TAG_PEER_HELLO);
        assert_eq!(val.as_bytes().unwrap().len(), 2500);
        assert_eq!(ok_budget.available_permits(), 1);
        drop(guard);
        assert_eq!(ok_budget.available_permits(), 4);
    }

    #[tokio::test]
    async fn c2_rejects_320kib_cbor_null_array_heap_amplification() {
        // 320 KiB canonical CBOR array of 1-byte `0xf6` nulls:
        // 5-byte major-4 header (0x9a || u32_be(count)) + count * 0xf6 = 327_679 B (+ 1 B tag = 320 KiB).
        let count: usize = 320 * 1024 - 1 - 5;
        let mut payload = Vec::with_capacity(5 + count);
        payload.push(0x9a);
        payload.extend_from_slice(&(count as u32).to_be_bytes());
        payload.resize(5 + count, 0xf6);

        let mut wire = Vec::with_capacity(5 + payload.len());
        wire.extend_from_slice(&((1 + payload.len()) as u32).to_be_bytes());
        wire.push(TAG_BLOCK_PROPOSE);
        wire.extend_from_slice(&payload);

        let mut reader = SliceReader {
            data: wire,
            pos: 0,
            max_step: 16 * 1024,
        };
        let err = read_frame_from_reader_checked(&mut reader, None, None, |_, _| Ok(()))
            .await
            .expect_err("320 KiB CBOR array of nulls MUST be rejected by bounded item limit");
        assert!(
            matches!(
                err,
                WireIoError::Frame(FrameError::Cbor(CborError::ItemBudgetExceeded(limit)))
                    if limit == max_wire_cbor_items(payload.len())
            ),
            "expected ItemBudgetExceeded, got {err:?}"
        );

        // Small valid array (128 uints < 256 floor) still decodes cleanly
        let small_arr = CborValue::Array((0u64..128).map(CborValue::uint).collect());
        let small_payload = encode_cbor(&small_arr);
        let mut small_wire = Vec::with_capacity(5 + small_payload.len());
        small_wire.extend_from_slice(&((1 + small_payload.len()) as u32).to_be_bytes());
        small_wire.push(TAG_PEER_HELLO);
        small_wire.extend_from_slice(&small_payload);
        let mut small_reader = SliceReader {
            data: small_wire,
            pos: 0,
            max_step: 256,
        };
        let (_, decoded, _) =
            read_frame_from_reader_checked(&mut small_reader, None, None, |_, _| Ok(()))
                .await
                .expect("valid small CBOR array must decode cleanly");
        assert_eq!(decoded.as_array().unwrap().len(), 128);
    }
}
