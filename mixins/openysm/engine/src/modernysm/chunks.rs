//! Model chunk packet (inner id 5) decoding and out-of-order reassembly.
//!
//! The server splits one cache buffer into at most [`crate::modernysm::MAX_CHUNK_BYTES`]
//! byte pieces; chunks may arrive in any order, so the reassembler keys parts
//! by the model hash pair and validates offsets, bounds and overlap before
//! concatenating the completed buffer.

use super::codec::{Reader, Writer};
use std::collections::HashMap;

/// One received model chunk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModelChunk {
    pub hash1: u64,
    pub hash2: u64,
    pub total_size: usize,
    pub offset: usize,
    pub payload: Vec<u8>,
}

impl ModelChunk {
    /// Decodes a chunk body; the garbage header is consumed here.
    pub fn decode(buffer: &[u8]) -> Result<Self, String> {
        let mut reader = Reader::new(buffer);
        reader.skip_garbage_header()?;
        let id = reader.read_var_int()?;
        if id != super::inner::MODEL_CHUNK as i32 {
            return Err(format!(
                "expected model chunk packet {}, got {id}",
                super::inner::MODEL_CHUNK
            ));
        }
        let hash1 = reader.read_var_long()?;
        let hash2 = reader.read_var_long()?;
        let total_size = reader.read_var_int()?;
        let offset = reader.read_var_int()?;
        let size = reader.read_var_int()?;
        if size < 0 || offset < 0 || total_size < 0 {
            return Err("chunk offsets must be non-negative".into());
        }
        let payload = reader.take(size as usize)?.to_vec();
        Ok(Self {
            hash1,
            hash2,
            total_size: total_size as usize,
            offset: offset as usize,
            payload,
        })
    }

    /// Encodes a chunk body with the supplied random garbage bytes.
    pub fn encode(&self, garbage: &[u8]) -> Vec<u8> {
        let mut writer = Writer::new();
        writer.write_garbage_header(garbage);
        writer.write_var_int(super::inner::MODEL_CHUNK as i32);
        writer.write_var_long(self.hash1);
        writer.write_var_long(self.hash2);
        writer.write_var_int(self.total_size as i32);
        writer.write_var_int(self.offset as i32);
        writer.write_var_int(self.payload.len() as i32);
        writer.extend(&self.payload);
        writer.into_vec()
    }
}

struct InProgress {
    total: usize,
    received: usize,
    parts: Vec<(usize, Vec<u8>)>,
}

/// Collects chunks for several models and returns a buffer when one completes.
pub struct ChunkReassembler {
    parts: HashMap<(u64, u64), InProgress>,
}

impl Default for ChunkReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl ChunkReassembler {
    pub fn new() -> Self {
        Self {
            parts: HashMap::new(),
        }
    }

    /// Adds a chunk. Returns the reassembled buffer when this model is complete.
    pub fn push(&mut self, chunk: ModelChunk) -> Result<Option<Vec<u8>>, String> {
        let key = (chunk.hash1, chunk.hash2);
        let end = chunk
            .offset
            .checked_add(chunk.payload.len())
            .ok_or("chunk range overflow")?;
        if end > chunk.total_size {
            return Err("chunk exceeds the model total size".into());
        }

        let progress = self.parts.entry(key).or_insert(InProgress {
            total: chunk.total_size,
            received: 0,
            parts: Vec::new(),
        });

        if progress.total != chunk.total_size {
            return Err("chunk total size disagrees with earlier parts".into());
        }
        for (existing_offset, existing_payload) in &progress.parts {
            let existing_end = existing_offset + existing_payload.len();
            let overlap = chunk.offset < existing_end && *existing_offset < end;
            if overlap {
                return Err("overlapping model chunks".into());
            }
        }

        progress.received += chunk.payload.len();
        progress.parts.push((chunk.offset, chunk.payload));

        if progress.received < progress.total {
            return Ok(None);
        }

        let mut parts = std::mem::take(&mut progress.parts);
        parts.sort_by_key(|(offset, _)| *offset);
        let mut assembled = Vec::with_capacity(progress.total);
        let mut cursor = 0;
        for (offset, payload) in parts {
            if offset != cursor {
                return Err("gap in reassembled model chunks".into());
            }
            assembled.extend_from_slice(&payload);
            cursor += payload.len();
        }
        if assembled.len() != progress.total {
            return Err("reassembled model size mismatch".into());
        }
        self.parts.remove(&key);
        Ok(Some(assembled))
    }

    /// Whether a model hash pair still has outstanding chunks.
    pub fn is_pending(&self, hash1: u64, hash2: u64) -> bool {
        self.parts.contains_key(&(hash1, hash2))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn split(data: &[u8], size: usize, hash1: u64, hash2: u64) -> Vec<ModelChunk> {
        let mut chunks = Vec::new();
        let mut offset = 0;
        while offset < data.len() {
            let end = (offset + size).min(data.len());
            chunks.push(ModelChunk {
                hash1,
                hash2,
                total_size: data.len(),
                offset,
                payload: data[offset..end].to_vec(),
            });
            offset = end;
        }
        chunks
    }

    #[test]
    fn reassembles_chunks_in_arrival_order() {
        let data: Vec<u8> = (0..1000).map(|i| (i % 251) as u8).collect();
        let chunks = split(&data, 400, 7, 9);

        let mut reassembler = ChunkReassembler::new();
        // Deliver the middle chunk first.
        let middle = chunks[1].clone();
        assert!(reassembler.push(middle).unwrap().is_none());
        assert!(reassembler.push(chunks[0].clone()).unwrap().is_none());
        let restored = reassembler.push(chunks[2].clone()).unwrap().unwrap();
        assert_eq!(restored, data);
        assert!(!reassembler.is_pending(7, 9));
    }

    #[test]
    fn chunk_roundtrip() {
        let chunk = ModelChunk {
            hash1: 1,
            hash2: 2,
            total_size: 12,
            offset: 4,
            payload: vec![9, 8, 7, 6],
        };
        let encoded = chunk.encode(&[1u8; 16]);
        let decoded = ModelChunk::decode(&encoded).unwrap();
        assert_eq!(decoded, chunk);
    }

    #[test]
    fn rejects_chunk_past_total() {
        let chunk = ModelChunk {
            hash1: 1,
            hash2: 2,
            total_size: 8,
            offset: 6,
            payload: vec![1, 2, 3, 4],
        };
        let mut reassembler = ChunkReassembler::new();
        assert!(reassembler.push(chunk).is_err());
    }

    #[test]
    fn rejects_overlapping_chunks() {
        let first = ModelChunk {
            hash1: 3,
            hash2: 4,
            total_size: 10,
            offset: 0,
            payload: vec![1, 2, 3, 4],
        };
        let overlapping = ModelChunk {
            hash1: 3,
            hash2: 4,
            total_size: 10,
            offset: 2,
            payload: vec![5, 6],
        };
        let mut reassembler = ChunkReassembler::new();
        assert!(reassembler.push(first).unwrap().is_none());
        assert!(reassembler.push(overlapping).is_err());
    }
}
