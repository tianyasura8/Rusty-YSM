//! Server-cache payload decoding: Zstandard decompression followed by model
//! bundle assembly.
//!
//! A downloaded model cache holds the plain serialized YSM binary model after
//! the cache padding and encryption layer; only the Zstandard frame remains to
//! decompress here. Bundle parsing itself lives in [`crate::bundle`].

use crate::bundle::ModelBundle;
use crate::package::PackageLimits;
use std::io::Read;

/// Decompresses a Zstandard cache frame, enforcing `max_output` bytes.
pub fn decompress_cache_frame(frame: &[u8], max_output: usize) -> Result<Vec<u8>, String> {
    let decoder = ruzstd::decoding::StreamingDecoder::new(frame)
        .map_err(|error| format!("invalid zstd frame: {error}"))?;
    let mut output = Vec::new();
    decoder
        .take(max_output as u64 + 1)
        .read_to_end(&mut output)
        .map_err(|error| format!("zstd decompress failed: {error}"))?;
    if output.len() > max_output {
        return Err("decompressed model exceeds the byte budget".into());
    }
    Ok(output)
}

/// Builds a [`ModelBundle`] from a decompressed server-cache frame.
pub fn model_from_cache_frame(frame: &[u8], limits: PackageLimits) -> Result<ModelBundle, String> {
    let payload = decompress_cache_frame(frame, limits.max_total_bytes)?;
    ModelBundle::from_serialized_model(&payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_frame() {
        assert!(decompress_cache_frame(&[], 1024).is_err());
    }

    #[test]
    fn rejects_garbage_frame() {
        let garbage: Vec<u8> = (0..64).map(|i| (i * 13) as u8).collect();
        assert!(decompress_cache_frame(&garbage, 1024).is_err());
    }
}
