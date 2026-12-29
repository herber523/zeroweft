//! Bounded-memory handshake chunk reassembler with stale message eviction.

use std::collections::BTreeMap;

use crate::wire::HandshakeChunk;

/// Maximum number of concurrent in-flight handshake messages buffered.
pub const MAX_PENDING_MESSAGES: usize = 16;

/// Maximum number of chunks allowed per reassembled message.
pub const MAX_CHUNKS_PER_MSG: usize = 8;

/// Default stale message eviction threshold (caller-supplied monotonic milliseconds).
pub const DEFAULT_STALE_MS: u64 = 5_000;

struct PendingMessage {
    total: u8,
    received: usize,
    created_at_ms: u64,
    chunks: Vec<Option<Vec<u8>>>,
}

/// Reassembles fragmented `HandshakeChunk` datagrams in arrival order.
pub struct ChunkReassembler {
    pending: BTreeMap<u16, PendingMessage>,
    stale_ms: u64,
}

impl Default for ChunkReassembler {
    fn default() -> Self {
        Self::new(DEFAULT_STALE_MS)
    }
}

impl ChunkReassembler {
    pub fn new(stale_ms: u64) -> Self {
        Self {
            pending: BTreeMap::new(),
            stale_ms,
        }
    }

    /// Number of currently buffered incomplete messages.
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Evicts any buffered messages older than `stale_ms` relative to `now_ms`.
    pub fn evict_stale(&mut self, now_ms: u64) {
        let stale_ms = self.stale_ms;
        self.pending
            .retain(|_, msg| now_ms.saturating_sub(msg.created_at_ms) < stale_ms);
    }

    /// Inserts a validated chunk and returns the complete reassembled message once all chunks arrive.
    pub fn insert(&mut self, chunk: HandshakeChunk<'_>, now_ms: u64) -> Option<Vec<u8>> {
        self.evict_stale(now_ms);

        let total = chunk.total as usize;
        if total == 0 || total > MAX_CHUNKS_PER_MSG || chunk.idx >= chunk.total {
            return None;
        }

        if !self.pending.contains_key(&chunk.msg_id) {
            if self.pending.len() >= MAX_PENDING_MESSAGES {
                self.evict_oldest();
            }
            self.pending.insert(
                chunk.msg_id,
                PendingMessage {
                    total: chunk.total,
                    received: 0,
                    created_at_ms: now_ms,
                    chunks: vec![None; total],
                },
            );
        }

        let entry = self.pending.get_mut(&chunk.msg_id)?;
        if entry.total != chunk.total {
            return None;
        }
        let slot = &mut entry.chunks[chunk.idx as usize];
        if slot.is_none() {
            *slot = Some(chunk.payload.to_vec());
            entry.received += 1;
        }

        if entry.received == usize::from(entry.total) {
            let done = self.pending.remove(&chunk.msg_id)?;
            let total_len: usize = done
                .chunks
                .iter()
                .filter_map(|c| c.as_ref().map(Vec::len))
                .sum();
            let mut out = Vec::with_capacity(total_len);
            for part in done.chunks.into_iter().flatten() {
                out.extend_from_slice(&part);
            }
            return Some(out);
        }

        None
    }

    fn evict_oldest(&mut self) {
        if let Some((&oldest_id, _)) = self
            .pending
            .iter()
            .min_by_key(|(_, msg)| msg.created_at_ms)
        {
            self.pending.remove(&oldest_id);
        }
    }
}
