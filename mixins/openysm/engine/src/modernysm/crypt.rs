//! Session packet crypto and server-cache transcode, ported from the plugin's
//! `rip.ysm.security.YsmCrypt`, `rip.ysm.algorithms.CityHash`, `MT19937`
//! and `XChaCha20`.
//!
//! This module is intentionally free of any game-network dependency: it works
//! on plain byte buffers so the session layer, catalog and chunk reassembly
//! stages can be tested offline.
//!
//! Note: the `.ysm` file crypto in `crate::ysm` uses a modified CityHash and
//! modified round schedule; it must not be reused here. The protocol layer
//! keeps the original OpenYSM algorithms below.

use crate::modernysm::codec::Reader;

// ---------------------------------------------------------------------------
// CityHash64 with the original OpenYSM constants.
// ---------------------------------------------------------------------------
mod city {
    const K0: u64 = (-1974711737804740073i64) as u64;
    const K1: u64 = (-7949116674594363995i64) as u64;
    const K2: u64 = (-5824897630240908857i64) as u64;
    const K_MUL: u64 = (-2445614161672295535i64) as u64;

    fn fetch64(s: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(s[at..at + 8].try_into().unwrap())
    }

    fn fetch32(s: &[u8], at: usize) -> u64 {
        u32::from_le_bytes(s[at..at + 4].try_into().unwrap()) as u64
    }

    fn rotate(v: u64, shift: u32) -> u64 {
        v.rotate_right(shift)
    }

    fn shift_mix(v: u64) -> u64 {
        v ^ (v >> 47)
    }

    fn hash_len16_mul(u: u64, v: u64, mul: u64) -> u64 {
        let mut a = (u ^ v).wrapping_mul(mul);
        a ^= a >> 47;
        let mut b = (v ^ a).wrapping_mul(mul);
        b ^= b >> 47;
        b.wrapping_mul(mul)
    }

    fn hash_len16(u: u64, v: u64) -> u64 {
        let term1 = (u ^ v).wrapping_mul(K_MUL);
        let term2 = (shift_mix(term1) ^ u).wrapping_mul(K_MUL);
        K_MUL.wrapping_mul(shift_mix(term2))
    }

    pub fn hash64(bytes: &[u8]) -> u64 {
        let len = bytes.len();
        let n = len as u64;
        let mul = K2.wrapping_add(n.wrapping_mul(2));

        if len <= 16 {
            if len >= 8 {
                let a = fetch64(bytes, 0).wrapping_add(K2);
                let b = fetch64(bytes, len - 8);
                let c = rotate(b, 37).wrapping_mul(mul).wrapping_add(a);
                let d = (rotate(a, 25).wrapping_add(b)).wrapping_mul(mul);
                return hash_len16_mul(c, d, mul);
            }
            if len >= 4 {
                let a = fetch32(bytes, 0);
                return hash_len16_mul(n.wrapping_add(a << 3), fetch32(bytes, len - 4), mul);
            }
            if len > 0 {
                let a = u64::from(bytes[0]);
                let b = u64::from(bytes[len >> 1]);
                let c = u64::from(bytes[len - 1]);
                let y = a + (b << 8);
                let z = n + (c << 2);
                return shift_mix(y.wrapping_mul(K2) ^ z.wrapping_mul(K0)).wrapping_mul(K2);
            }
            return K2;
        }

        if len <= 32 {
            let a = fetch64(bytes, 0).wrapping_mul(K1);
            let b = fetch64(bytes, 8);
            let c = fetch64(bytes, len - 8).wrapping_mul(mul);
            let d = fetch64(bytes, len - 16).wrapping_mul(K2);
            return hash_len16_mul(
                rotate(a.wrapping_add(b), 43)
                    .wrapping_add(rotate(c, 30))
                    .wrapping_add(d),
                a.wrapping_add(rotate(b.wrapping_add(K2), 18))
                    .wrapping_add(c),
                mul,
            );
        }

        if len <= 64 {
            let a = fetch64(bytes, 0).wrapping_mul(K2);
            let b = fetch64(bytes, 8);
            let c = fetch64(bytes, len - 24);
            let d = fetch64(bytes, len - 32);
            let e = fetch64(bytes, 16).wrapping_mul(K2);
            let f = fetch64(bytes, 24).wrapping_mul(9);
            let g = fetch64(bytes, len - 8);
            let h = fetch64(bytes, len - 16).wrapping_mul(mul);
            let u = rotate(a.wrapping_add(g), 43)
                .wrapping_add(rotate(b, 30).wrapping_add(c).wrapping_mul(9));
            let v = (a.wrapping_add(g) ^ d).wrapping_add(f).wrapping_add(1);
            let w = (u.wrapping_add(v)).swap_bytes().wrapping_add(h);
            let x = rotate(e.wrapping_add(f), 42).wrapping_add(c);
            let y = ((v.wrapping_add(w)).swap_bytes().wrapping_add(g)).wrapping_mul(mul);
            let z = e.wrapping_add(f).wrapping_add(c);
            let a = (x.wrapping_add(z))
                .wrapping_mul(mul)
                .wrapping_add(y)
                .swap_bytes()
                .wrapping_add(b);
            let b = shift_mix(
                z.wrapping_add(a)
                    .wrapping_mul(mul)
                    .wrapping_add(d)
                    .wrapping_add(h),
            )
            .wrapping_mul(mul);
            return b.wrapping_add(x);
        }

        let mut x = fetch64(bytes, len - 40);
        let mut y = fetch64(bytes, len - 16).wrapping_add(fetch64(bytes, len - 56));
        let mut z = hash_len16(
            fetch64(bytes, len - 48).wrapping_add(n),
            fetch64(bytes, len - 24),
        );
        let w0 = fetch64(bytes, len - 64);
        let x0 = fetch64(bytes, len - 56);
        let y0 = fetch64(bytes, len - 48);
        let z0 = fetch64(bytes, len - 40);
        let mut a = n.wrapping_add(w0);
        let b = rotate(z.wrapping_add(a).wrapping_add(z0), 21);
        let c = a;
        a = a.wrapping_add(x0);
        let mut v_low = a.wrapping_add(z0);
        let mut v_high = (b.wrapping_add(rotate(a.wrapping_add(y0), 44))).wrapping_add(c);

        let w02 = fetch64(bytes, len - 32);
        let x02 = fetch64(bytes, len - 24);
        let y02 = fetch64(bytes, len - 16);
        let z02 = fetch64(bytes, len - 8);
        let mut a2 = y.wrapping_add(K1).wrapping_add(w02);
        let b2 = rotate(x.wrapping_add(a2).wrapping_add(z02), 21);
        let c2 = a2;
        a2 = a2.wrapping_add(x02);
        let mut w_low = a2.wrapping_add(z02);
        let mut w_high = (b2.wrapping_add(rotate(a2.wrapping_add(y02), 44))).wrapping_add(c2);

        x = x.wrapping_mul(K1).wrapping_add(fetch64(bytes, 0));
        let mut remaining = (len - 1) & !63;
        let mut pos = 0;
        while remaining != 0 {
            x = rotate(
                x.wrapping_add(y)
                    .wrapping_add(v_low)
                    .wrapping_add(fetch64(bytes, pos + 8)),
                37,
            )
            .wrapping_mul(K1);
            y = rotate(
                y.wrapping_add(v_high)
                    .wrapping_add(fetch64(bytes, pos + 48)),
                42,
            )
            .wrapping_mul(K1);
            x ^= w_high;
            y = y.wrapping_add(v_low).wrapping_add(fetch64(bytes, pos + 40));
            z = rotate(z.wrapping_add(w_low), 33).wrapping_mul(K1);

            let w03 = fetch64(bytes, pos);
            let x03 = fetch64(bytes, pos + 8);
            let y03 = fetch64(bytes, pos + 16);
            let z03 = fetch64(bytes, pos + 24);
            let mut a3 = v_high.wrapping_mul(K1).wrapping_add(w03);
            let b3 = rotate(x.wrapping_add(w_low).wrapping_add(a3).wrapping_add(z03), 21);
            let c3 = a3;
            a3 = a3.wrapping_add(x03);
            v_low = a3.wrapping_add(z03);
            v_high = b3
                .wrapping_add(rotate(a3.wrapping_add(y03), 44))
                .wrapping_add(c3);

            let w04 = fetch64(bytes, pos + 32);
            let x04 = fetch64(bytes, pos + 40);
            let y04 = fetch64(bytes, pos + 48);
            let z04 = fetch64(bytes, pos + 56);
            a3 = z.wrapping_add(w_high).wrapping_add(w04);
            let b3 = rotate(
                y.wrapping_add(fetch64(bytes, pos + 16))
                    .wrapping_add(a3)
                    .wrapping_add(z04),
                21,
            );
            let c3 = a3;
            a3 = a3.wrapping_add(x04);
            w_low = a3.wrapping_add(z04);
            w_high = b3
                .wrapping_add(rotate(a3.wrapping_add(y04), 44))
                .wrapping_add(c3);

            std::mem::swap(&mut x, &mut z);
            pos += 64;
            remaining -= 64;
        }

        hash_len16(
            hash_len16(v_low, w_low)
                .wrapping_add(shift_mix(y).wrapping_mul(K1))
                .wrapping_add(z),
            hash_len16(v_high, w_high).wrapping_add(x),
        )
    }

    /// `hash64WithSeed`: `hashLen16(hash64(raw) - K2, seed)`.
    pub fn hash64_with_seed(bytes: &[u8], seed: u64) -> u64 {
        hash_len16(hash64(bytes).wrapping_sub(K2), seed)
    }
}

// ---------------------------------------------------------------------------
// MT19937-64 keystream mask.
// ---------------------------------------------------------------------------
struct Mt {
    state: [u64; 312],
    index: usize,
}

impl Mt {
    fn new(seed: u64) -> Self {
        let mut state = [0u64; 312];
        state[0] = seed;
        for i in 1..312 {
            let previous = state[i - 1];
            state[i] = 6_364_136_223_846_793_005u64
                .wrapping_mul(previous ^ (previous >> 62))
                .wrapping_add(i as u64);
        }
        Self { state, index: 312 }
    }

    fn next(&mut self) -> u64 {
        if self.index >= 312 {
            for i in 0..312 {
                let x = (self.state[i] & 0xFFFF_FFFF_8000_0000)
                    | (self.state[(i + 1) % 312] & 0x7FFF_FFFF);
                let mut twisted = x >> 1;
                if x & 1 != 0 {
                    twisted ^= 0xB502_6F5A_A966_19E9;
                }
                self.state[i] = self.state[(i + 156) % 312] ^ twisted;
            }
            self.index = 0;
        }
        let mut y = self.state[self.index];
        self.index += 1;
        y ^= (y >> 29) & 0x5555_5555_5555_5555;
        y ^= (y << 17) & 0x71D6_7FFF_EDA6_0000;
        y ^= (y << 37) & 0xFFF7_EEE0_0000_0000;
        y ^ (y >> 43)
    }
}

/// Seeds the MT from the 56-byte key/nonce with the derivation seed and
/// XORs the output keystream over `data` in place.
fn mt_xor_in_place(data: &mut [u8], key_iv: &[u8], derivation_seed: u64) {
    let mt_seed = city::hash64_with_seed(key_iv, derivation_seed);
    let mut mt = Mt::new(mt_seed);
    for chunk in data.chunks_mut(8) {
        let rnd = mt.next();
        for (byte, key) in chunk.iter_mut().zip(rnd.to_le_bytes()) {
            *byte ^= key;
        }
    }
}

// ---------------------------------------------------------------------------
// XChaCha20 matching the OpenYSM `XChaCha20` class.
// ---------------------------------------------------------------------------
const SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

fn quarter_round(x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    x[a] = x[a].wrapping_add(x[b]);
    x[d] = (x[d] ^ x[a]).rotate_left(16);
    x[c] = x[c].wrapping_add(x[d]);
    x[b] = (x[b] ^ x[c]).rotate_left(12);
    x[a] = x[a].wrapping_add(x[b]);
    x[d] = (x[d] ^ x[a]).rotate_left(8);
    x[c] = x[c].wrapping_add(x[d]);
    x[b] = (x[b] ^ x[c]).rotate_left(7);
}

fn shuffle_state(x: &mut [u32; 16], rounds: u32) {
    for _ in 0..rounds / 2 {
        quarter_round(x, 0, 4, 8, 12);
        quarter_round(x, 1, 5, 9, 13);
        quarter_round(x, 2, 6, 10, 14);
        quarter_round(x, 3, 7, 11, 15);
        quarter_round(x, 0, 5, 10, 15);
        quarter_round(x, 1, 6, 11, 12);
        quarter_round(x, 2, 7, 8, 13);
        quarter_round(x, 3, 4, 9, 14);
    }
}

struct ChaCha {
    state: [u32; 16],
    rounds: u32,
}

impl ChaCha {
    fn new(key: &[u8], nonce: &[u8], rounds: u32) -> Self {
        let key_word = |i: usize| u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
        let nonce_word = |i: usize| u32::from_le_bytes(nonce[i * 4..i * 4 + 4].try_into().unwrap());

        let mut x = [0u32; 16];
        x[..4].copy_from_slice(&SIGMA);
        for i in 0..8 {
            x[4 + i] = key_word(i);
        }
        x[12] = nonce_word(0);
        x[13] = nonce_word(1);
        x[14] = nonce_word(2);
        x[15] = nonce_word(3);
        shuffle_state(&mut x, rounds);

        let subkey = [x[0], x[1], x[2], x[3], x[12], x[13], x[14], x[15]];
        let mut state = [0u32; 16];
        state[..4].copy_from_slice(&SIGMA);
        state[4..12].copy_from_slice(&subkey);
        state[12] = 0;
        state[13] = 0;
        state[14] = nonce_word(4);
        state[15] = nonce_word(5);
        Self { state, rounds }
    }

    fn apply(&mut self, data: &mut [u8]) {
        for chunk in data.chunks_mut(64) {
            let mut block = self.state;
            shuffle_state(&mut block, self.rounds);
            for (i, word) in block.iter_mut().enumerate() {
                *word = word.wrapping_add(self.state[i]);
            }
            for (offset, word) in block.iter().enumerate() {
                let key = word.to_le_bytes();
                for (byte, key) in chunk.iter_mut().skip(offset * 4).zip(key) {
                    *byte ^= key;
                }
            }
            self.state[12] = self.state[12].wrapping_add(1);
            if self.state[12] == 0 {
                self.state[13] = self.state[13].wrapping_add(1);
            }
        }
    }

    /// Mixes the chunk hash into the state and returns the next chunk length.
    fn update_state_ysm(&mut self, hash: u64) -> usize {
        let hash_mod = (hash % 3) as u32;
        self.rounds = 10 * hash_mod + 10;
        let lo = hash as u32;
        let hi = (hash >> 32) as u32;
        for i in 4..16 {
            self.state[i] ^= if i % 2 == 0 { lo } else { hi };
        }
        (((hash & 0x3F) | 0x40) << 6) as usize
    }
}

/// Modified ChaCha: chunk sizes and round counts are derived from the chunk
/// hash, matching `modifiedChaChaEncrypt` / `modifiedChaChaDecrypt`.
fn modified_chacha(data: &[u8], key: &[u8], iv: &[u8], seed: u64, encrypt: bool) -> Vec<u8> {
    let mut key_iv = [0u8; 56];
    key_iv[..32].copy_from_slice(key);
    key_iv[32..].copy_from_slice(iv);

    let hash2 = city::hash64_with_seed(&key_iv, seed);
    let mut chunk_len = (((hash2 & 0x3F) | 0x40) << 6) as usize;
    let rounds = 10 * (hash2 % 3) as u32 + 10;
    let mut ctx = ChaCha::new(key, iv, rounds);

    let mut result = vec![0u8; data.len()];
    let mut at = 0;
    while at < data.len() {
        let end = (at + chunk_len).min(data.len());
        result[at..end].copy_from_slice(&data[at..end]);
        ctx.apply(&mut result[at..end]);
        if end < data.len() {
            // Encrypt hashes the plaintext chunk; decrypt hashes the result.
            let hash_source = if encrypt {
                &data[at..end]
            } else {
                &result[at..end]
            };
            let res_hash = city::hash64_with_seed(hash_source, seed);
            chunk_len = ctx.update_state_ysm(res_hash);
        }
        at = end;
    }
    result
}

// ---------------------------------------------------------------------------
// Public protocol constants and API.
// ---------------------------------------------------------------------------

/// Fixed session/key size used everywhere by OpenYSM.
pub const KEY_LENGTH: usize = 56;

pub const SEED_PACKET_VERIFICATION: u64 = (-1265610187884210309i64) as u64;
pub const SEED_KEY_DERIVATION: u64 = (-3452066587562134143i64) as u64;
#[allow(dead_code)]
pub const SEED_FILE_VERIFICATION: u64 = (-7037549674659152855i64) as u64;
#[allow(dead_code)]
pub const SEED_RES_VERIFICATION: u64 = (-6473051262001337405i64) as u64;
pub const SEED_CACHE_DECRYPTION: u64 = (-3331588602762529493i64) as u64;
pub const SEED_CACHE_VERIFICATION: u64 = (-916969477568847263i64) as u64;

/// Server-side public key exchanged in packet inner id 0x01.
pub static PUBLIC_KEY: [u8; KEY_LENGTH] = [
    15,
    (-57i8) as u8,
    126,
    (-13i8) as u8,
    (-12i8) as u8,
    (-72i8) as u8,
    53,
    58,
    (-94i8) as u8,
    (-70i8) as u8,
    127,
    (-45i8) as u8,
    23,
    121,
    70,
    (-114i8) as u8,
    101,
    66,
    (-48i8) as u8,
    (-104i8) as u8,
    (-118i8) as u8,
    (-101i8) as u8,
    (-80i8) as u8,
    25,
    (-128i8) as u8,
    79,
    (-127i8) as u8,
    86,
    54,
    106,
    18,
    98,
    (-66i8) as u8,
    14,
    (-27i8) as u8,
    (-83i8) as u8,
    71,
    1,
    (-44i8) as u8,
    94,
    (-28i8) as u8,
    (-21i8) as u8,
    (-5i8) as u8,
    54,
    (-53i8) as u8,
    71,
    66,
    (-104i8) as u8,
    (-7i8) as u8,
    (-27i8) as u8,
    122,
    92,
    60,
    (-37i8) as u8,
    44,
    118,
];

/// Session key returned by [`packet_encrypt`] when `append_next_key` is set.
pub struct EncryptedPacket {
    pub data: Vec<u8>,
    pub next_key: Option<[u8; KEY_LENGTH]>,
}

/// Deterministic replacement for the session random key. The P2 network
/// layer swaps this for the OS secure RNG; the offline tests rely on the
/// stable bytes.
fn fallback_next_key() -> [u8; KEY_LENGTH] {
    let mut mt = Mt::new(SEED_KEY_DERIVATION);
    let mut out = [0u8; KEY_LENGTH];
    let mut i = 0;
    while i < KEY_LENGTH {
        let rnd = mt.next();
        for byte in rnd.to_le_bytes() {
            if i < KEY_LENGTH {
                out[i] = byte;
                i += 1;
            }
        }
    }
    out
}

/// Reconstructs the client cache key from the fixed OpenYSM seed, matching
/// `java.util.Random(114514L).nextBytes(...)`.
pub fn client_key() -> [u8; KEY_LENGTH] {
    const MULT: u64 = 0x5DEECE66D;
    const ADD: u64 = 0xB;
    const MASK: u64 = (1 << 48) - 1;

    let mut seed = (114514u64 ^ MULT) & MASK;
    let mut out = [0u8; KEY_LENGTH];
    let mut i = 0;
    while i < KEY_LENGTH {
        seed = seed.wrapping_mul(MULT).wrapping_add(ADD) & MASK;
        let mut value = (seed >> 16) as i32;
        let count = (KEY_LENGTH - i).min(4);
        for _ in 0..count {
            out[i] = (value & 0xFF) as u8;
            value >>= 8;
            i += 1;
        }
    }
    out
}

/// Derives the two cache-file hashes for a model id, matching
/// `calculateModelHashes`.
pub fn calculate_model_hashes(model_id: &str, server_key: &[u8; KEY_LENGTH]) -> (u64, u64) {
    let mut xored = model_id.as_bytes().to_vec();
    mt_xor_in_place(&mut xored, server_key, SEED_KEY_DERIVATION);
    let hash1 = city::hash64_with_seed(&xored, SEED_CACHE_VERIFICATION);
    let hash2 = city::hash64_with_seed(&xored, SEED_CACHE_DECRYPTION);
    (hash1, hash2)
}

/// Encrypts a session packet. When `append_next_key` is set, the trailing
/// 56 bytes of the plaintext are the next session key and are returned in
/// [`EncryptedPacket::next_key`].
pub fn packet_encrypt(
    plain: &[u8],
    key: &[u8; KEY_LENGTH],
    append_next_key: bool,
) -> EncryptedPacket {
    let mut full = plain.to_vec();
    let next_key = if append_next_key {
        let next = fallback_next_key();
        full.extend_from_slice(&next);
        Some(next)
    } else {
        None
    };

    let mut ctx = ChaCha::new(&key[..32], &key[32..], 30);
    ctx.apply(&mut full);
    mt_xor_in_place(&mut full, key, SEED_KEY_DERIVATION);

    let hash = city::hash64_with_seed(&full, SEED_PACKET_VERIFICATION);
    full.extend_from_slice(&hash.to_le_bytes());
    EncryptedPacket {
        data: full,
        next_key,
    }
}

/// Decrypts a session packet and verifies the trailing integrity hash.
pub fn packet_decrypt(packet: &[u8], key: &[u8; KEY_LENGTH]) -> Result<Vec<u8>, String> {
    if packet.len() <= 11 {
        return Err("packet too short".into());
    }
    let payload_len = packet.len() - 8;
    let stored = u64::from_le_bytes(packet[payload_len..].try_into().unwrap());
    let calculated = city::hash64_with_seed(&packet[..payload_len], SEED_PACKET_VERIFICATION);
    if calculated != stored {
        return Err("packet integrity mismatch".into());
    }

    let mut xored = packet[..payload_len].to_vec();
    mt_xor_in_place(&mut xored, key, SEED_KEY_DERIVATION);
    let mut ctx = ChaCha::new(&key[..32], &key[32..], 30);
    ctx.apply(&mut xored);
    Ok(xored)
}

fn skip_cache_header(reader: &mut Reader) -> Result<(), String> {
    for _ in 0..9 {
        reader.read_var_int()?;
    }
    Ok(())
}

/// Checks the trailing cache signature against the two model hashes.
pub fn verify_server_cache(data: &[u8], hash1: u64, hash2: u64) -> bool {
    if data.len() < 8 {
        return false;
    }
    let payload_end = data.len() - 8;
    let signature = u64::from_le_bytes(data[payload_end..].try_into().unwrap());
    let calculated = city::hash64_with_seed(&data[..payload_end], SEED_CACHE_VERIFICATION);
    signature == calculated ^ hash1 ^ hash2
}

/// Converts a server-side cache buffer into a client-side cache buffer,
/// re-encrypting the payload with the client key.
pub fn transcode_server_to_client(
    server: &[u8],
    server_key: &[u8; KEY_LENGTH],
    client_key: &[u8; KEY_LENGTH],
    hash1: u64,
    hash2: u64,
) -> Result<Vec<u8>, String> {
    let mut reader = Reader::new(server);
    skip_cache_header(&mut reader)?;
    let header_end = reader.pos;
    let payload_end = server.len() - 8;
    if payload_end <= header_end {
        return Err("invalid server payload size".into());
    }

    let header = server[..header_end].to_vec();
    let mut plain = modified_chacha(
        &server[header_end..payload_end],
        &server_key[..32],
        &server_key[32..],
        SEED_CACHE_DECRYPTION,
        false,
    );
    mt_xor_in_place(&mut plain, server_key, SEED_KEY_DERIVATION);
    mt_xor_in_place(&mut plain, client_key, SEED_KEY_DERIVATION);

    let client_encrypted = modified_chacha(
        &plain,
        &client_key[..32],
        &client_key[32..],
        SEED_CACHE_DECRYPTION,
        true,
    );

    let mut out = header;
    out.extend_from_slice(&client_encrypted);
    let final_len = out.len();
    let calculated = city::hash64_with_seed(&out[..final_len], SEED_CACHE_VERIFICATION);
    out.extend_from_slice(&(calculated ^ hash1 ^ hash2).to_le_bytes());
    Ok(out)
}

/// Decrypts a client cache buffer and strips the random padding. Returns the
/// Zstandard frame bytes; decompression itself belongs to the bundle stage.
pub fn read_client_cache_frame(
    cache: &[u8],
    client_key: &[u8; KEY_LENGTH],
) -> Result<Vec<u8>, String> {
    let mut reader = Reader::new(cache);
    skip_cache_header(&mut reader)?;
    let header_end = reader.pos;
    let payload_end = cache.len() - 8;
    if payload_end <= header_end {
        return Err("cache file too small or corrupted".into());
    }

    let mut plain = modified_chacha(
        &cache[header_end..payload_end],
        &client_key[..32],
        &client_key[32..],
        SEED_CACHE_DECRYPTION,
        false,
    );
    mt_xor_in_place(&mut plain, client_key, SEED_KEY_DERIVATION);

    if plain.len() < 2 {
        return Err("cache plaintext too short".into());
    }
    let padding = (u16::from_le_bytes([plain[0], plain[1]]) & 0x3FF) as usize;
    let zstd_offset = 2 + padding;
    if zstd_offset > plain.len() {
        return Err("cache padding out of range".into());
    }
    Ok(plain[zstd_offset..].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modernysm::codec::Writer;

    #[test]
    fn client_key_is_deterministic_and_fixed_size() {
        let first = client_key();
        let second = client_key();
        assert_eq!(first, second);
        assert_eq!(first.len(), KEY_LENGTH);
        // The fixed seed must not produce an all-zero key.
        assert!(first.iter().any(|&b| b != 0));
    }

    #[test]
    fn packet_roundtrip_without_next_key() {
        let key = fallback_next_key();
        let plain = b"modernysm session payload";
        let encrypted = packet_encrypt(plain, &key, false);
        assert!(encrypted.next_key.is_none());
        let decrypted = packet_decrypt(&encrypted.data, &key).unwrap();
        assert_eq!(decrypted, plain);
    }

    #[test]
    fn packet_roundtrip_with_next_key() {
        let key = fallback_next_key();
        let plain = b"hello from the client";
        let encrypted = packet_encrypt(plain, &key, true);
        let next = encrypted.next_key.unwrap();
        let decrypted = packet_decrypt(&encrypted.data, &key).unwrap();
        // The trailing 56 bytes are the next key, preserved after decryption.
        assert_eq!(&decrypted[..plain.len()], plain);
        assert_eq!(&decrypted[plain.len()..], next.as_slice());
    }

    #[test]
    fn packet_rejects_tampered_ciphertext() {
        let key = fallback_next_key();
        let plain = b"integrity sensitive payload";
        let encrypted = packet_encrypt(plain, &key, false).data;

        let mut tampered = encrypted.clone();
        tampered[encrypted.len() - 9] ^= 0xFF;
        assert!(packet_decrypt(&tampered, &key).is_err());

        let mut middle = encrypted.clone();
        let middle_index = middle.len() / 2;
        middle[middle_index] ^= 0x01;
        assert!(packet_decrypt(&middle, &key).is_err());
    }

    #[test]
    fn model_hashes_are_stable_and_distinct() {
        let key = fallback_next_key();
        let (h1, h2) = calculate_model_hashes("bedwars:skeleton", &key);
        let (again1, again2) = calculate_model_hashes("bedwars:skeleton", &key);
        assert_eq!((h1, h2), (again1, again2));

        let (other1, other2) = calculate_model_hashes("skywars:guard", &key);
        assert_ne!((h1, h2), (other1, other2));
        assert_ne!(h1, h2);
    }

    /// Builds a server cache buffer with the same plaintext layout as the
    /// plugin, then exercises transcode and client read end to end.
    fn build_server_cache(
        frame: &[u8],
        server_key: &[u8; KEY_LENGTH],
        h1: u64,
        h2: u64,
    ) -> Vec<u8> {
        const PADDING: usize = 4;
        let mut plain = Vec::new();
        plain.extend_from_slice(&(PADDING as u16).to_le_bytes());
        plain.extend_from_slice(&[0u8; PADDING]);
        plain.extend_from_slice(frame);

        mt_xor_in_place(&mut plain, server_key, SEED_KEY_DERIVATION);
        let encrypted = modified_chacha(
            &plain,
            &server_key[..32],
            &server_key[32..],
            SEED_CACHE_DECRYPTION,
            true,
        );

        let mut writer = Writer::new();
        for value in [1, 0, 0, 0, 32, 0, 0, 0, 0] {
            writer.write_var_int(value);
        }
        let mut out = writer.into_vec();
        out.extend_from_slice(&encrypted);
        let calculated = city::hash64_with_seed(&out, SEED_CACHE_VERIFICATION);
        out.extend_from_slice(&(calculated ^ h1 ^ h2).to_le_bytes());
        out
    }

    #[test]
    fn server_cache_transcode_and_client_read() {
        let server_key = fallback_next_key();
        let client_key = client_key();
        let frame = b"\x28\xb5\x2f\xfdzstd-frame-bytes";
        let (h1, h2) = calculate_model_hashes("cache:roundtrip", &server_key);

        let server_cache = build_server_cache(frame, &server_key, h1, h2);
        assert!(verify_server_cache(&server_cache, h1, h2));
        assert!(!verify_server_cache(&server_cache, h1, h2 ^ 1));

        let client_cache =
            transcode_server_to_client(&server_cache, &server_key, &client_key, h1, h2).unwrap();
        let restored = read_client_cache_frame(&client_cache, &client_key).unwrap();
        assert_eq!(restored, frame);
    }

    #[test]
    fn cache_rejects_too_short_buffer() {
        let key = client_key();
        assert!(read_client_cache_frame(&[0u8; 4], &key).is_err());
        assert!(!verify_server_cache(&[0u8; 4], 1, 2));
    }
}
